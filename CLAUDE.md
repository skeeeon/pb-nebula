# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`pb-nebula` is a **Go library**, not a standalone application. It's imported into a PocketBase app (via `pbnebula.Setup(app, options)`) and layers three collections plus event hooks onto PocketBase to turn it into a Nebula mesh VPN certificate authority and host configuration manager. All crypto is delegated to `github.com/slackhq/nebula/cert` — this codebase does not reimplement Nebula primitives.

Certificates are issued at **version 2**, matching the current default of `nebula-cert ca`, so **every host on the mesh needs Nebula v1.10+** — older builds cannot validate a v2 certificate and simply never handshake. Don't drop to v1 to widen compatibility without deciding that deliberately: v2 is what carries multiple networks and IPv6.

## Build / run

The library itself has no main. The `examples/basic` app is the driver used during development:

```bash
go mod download
go build ./...                      # compile-check everything
go vet ./...                        # static checks
go build -o basic ./examples/basic  # build the example server
./basic serve                       # run PocketBase with pb-nebula on :8090
```

Admin UI at `http://127.0.0.1:8090/_/`. Data is written to `./pb_data` by default (see `examples/basic/main.go` `init()` — it sets `PB_DATA_DIR` if unset).

`go test ./...` runs the test suite — the pure packages (`internal/cert`, `internal/ipam`, `internal/config`, `internal/types`, root options) are covered. Hook behavior is mostly not, so **tier and fan-out changes have to be verified by hand against `examples/basic`**. That gap is not theoretical: a missing config-only tier entry for `is_relay` was caught only by driving the running app.

The exceptions are the root-package tests that boot PocketBase. `inactive_host_test.go` boots a real PocketBase against `t.TempDir()` (about a quarter of a second, skipped under `-short`) and drives the host hooks through `app.Save` and through the record API's router. It is the pattern to copy for the next hook behavior worth pinning. Two habits it depends on: **reload the record before every update**, because `Original()` is the state at the last read and a record saved twice in memory never presents a `renew` false -> true edge; and **pair each "certificate unchanged" with a "certificate changed" on the same host**, or the assertion passes against a hook that never ran.

DB-backed validators keep their rules in a pure unexported half (`validateUnsafeNetworks`, `validateUnsafeRoutes`) with the exported method doing only the record lookup, so the rules stay testable.

`gofmt -l .` should print nothing before committing — but on a Windows checkout with `core.autocrlf=true` it flags **every** file, because the working tree is CRLF while gofmt wants LF. Git normalizes on commit, so the repo is fine; to actually check formatting there, copy the tree through `tr -d '\r'` and run `gofmt -l` on the copy. Note also that gofmt rewrites multi-line `// -` doc bullets into `//   - ` form; the codebase uses single-line bullets with prose underneath, so keep bullets to one line.

## Architecture

### Initialization order matters
`Setup()` (nebula.go) registers a single `OnBootstrap` hook. On bootstrap, `initializeComponents()` wires everything in this fixed order because later components depend on earlier ones:

1. **collections.Manager** — creates `nebula_ca`, `nebula_networks`, `nebula_hosts` (must run first; other components query these by name).
2. **cert.Manager** — stateless wrapper over `slackhq/nebula/cert` for CA + host cert generation.
3. **config.Generator** — stateless; renders Nebula YAML.
4. **ipam.Manager** — needs the app handle to look up networks for CIDR/IP validation.
5. **sync.Manager** — owns all the PocketBase record hooks and orchestrates the other four.

Do not reorder or move initialization out of the `OnBootstrap` callback — collections must exist in the DB before hooks that reference them fire.

### The three collections
- `nebula_ca` — base collection, admin-only, `private_key` is `Hidden: true` (not exposed via API). Unique index on `name`. **Multiple CAs are supported** — each CA roots its own independent mesh and can serve multiple networks.
- `nebula_networks` — base collection. Unique per CA: composite indexes on `(ca_id, name)` and `(ca_id, cidr_range)`. The `ca_id` relation is added in a **second save** after the collection exists, because PocketBase relation fields need a target collection ID. If you add a new relation field, follow this same two-phase pattern (see `createNetworksCollection` and `createHostsCollection`).
- `nebula_hosts` — **auth collection** (PocketBase email/password). A host can read its own record and write nothing: `groups` and `unsafe_networks` are signed into its certificate, so a self-update rule lets it promote itself. Before v0.9.0 the write rules on hosts and networks were open by default; `OpenRules` reports an install that still has them, and never changes it. Unique per network: composite indexes on `(network_id, overlay_ip)` and `(network_id, hostname)`.

**`nebula_networks` is a pb-nebula construct — Nebula has no such object.** Knowing what it is and is not decides where new settings go:

- What it *is*: an **IPAM scope** (`cidr_range` validates host IPs, bounds `unsafe_networks`, requires `unsafe_routes.via` to be an overlay address, and supplies the certificate mask), a **uniqueness scope** (`overlay_ip`, `hostname`), a **peer group** (whose lighthouses and relays each host renders, and the fan-out unit), and a **pointer to a CA**.
- What it is **not**: a trust boundary. Nebula's trust boundary is the **CA** — every host carrying a CA in `pki.ca` verifies anything that CA signed, across every network under it. One CA serving several networks is supported, and those networks are not isolated from each other.

The test for a new setting is "is this true of the overlay peer group?" Almost nothing passes it. `cipher` would have to be CA-wide (trust boundary again); firewall rules are deliberately host-based; lighthouse and relay membership is derived from hosts. `preferred_ranges` fails outright — it describes the **underlay**, so it is a host column. Anything that follows a signature, like the revocation blocklist, is **CA**-scoped rather than network-scoped.

**Fields migrate; indexes do not.** `InitializeCollections` is idempotent: it creates a collection that does not exist, and for one that does it *adds any declared field it is missing* (`addMissingFields`). It never removes, retypes, or narrows an existing field, and it never touches indexes or access rules.

The declaration is therefore shared — `caFields()`, `networkFields()` and `hostFields()` are read by both the create path and the migration, so a field added to one of them cannot reach a fresh database and miss an existing one. **Add new fields there, not inline in `create*Collection`.** Relation fields (`ca_id`, `network_id`) are the exception: they need their target collection's ID resolved at runtime, stay in the two-phase create path, and are excluded from the migration because they exist on every deployment that has the collection at all.

Index changes still only apply to fresh databases and need manual migration on existing deployments. Adding a column is safe on a populated table; adding a UNIQUE index to one with violating rows fails the save and takes the rest of initialization with it.

Fields whose zero value means "inherit the default" (`mtu`, `tun_device`) rely on PocketBase short-circuiting validation on `0` / `""` before checking `Min` / `Pattern`, so the bounds can be declared without a special case.

### Tiered regeneration (do not break this)
The update hook in `internal/sync/manager.go` (`setupHostHooks`) distinguishes what *has* to be regenerated:

- **Cert regeneration (expensive)** when `hostname`, `overlay_ip`, `groups`, `unsafe_networks`, or `validity_years` change — these are embedded in the certificate. Every re-issue this hook makes **revokes** the certificate it replaces and so fans out across the **CA**, like an `active` flip (see **A replaced certificate is still valid**).
- **Config-only regeneration (cheap)** when `is_lighthouse`, `is_relay`, `public_host_port`, `additional_host_ports`, `firewall_outbound`, `firewall_inbound`, `mtu`, `tun_device`, `unsafe_routes`, `preferred_ranges`, `advertise_addrs`, or `local_allow_list` change — these are config-only.
- **Peer fan-out** (`regenerateNetworkHostConfigs`) when a lighthouse-relevant field changes on a host that is or was a lighthouse (`is_lighthouse`, `active`, `public_host_port`, `additional_host_ports`, `overlay_ip`) — peers embed lighthouse data in their `static_host_map`/`lighthouse` sections. The same applies to relays (`is_relay`, `active`, `overlay_ip` — but *not* `public_host_port`, since peers carry only a relay's overlay IP, not its endpoint). Fan-out also fires on active lighthouse/relay create and delete, and on network `cidr_range` change. `advertise_addrs` and `local_allow_list` are deliberately absent: a host reports those at runtime over the mesh rather than through any peer's config file.

  `regenerateNetworkHostConfigs` loads the network-level state — trust bundle, lighthouses, relays, blocklist — **once** into a `networkConfigContext` and reuses it for every host, because nothing in the loop can change any of it (the loop writes `config_yaml` and nothing else). Rebuilding it per host meant one deactivation in a 200-host network re-parsed every inactive certificate 200 times. Single-host callers still use `generateHostConfig`, which loads a context for one host; the shared renderer is `generateHostConfigWith`.

  **A fan-out field almost always needs a config-only entry too.** `regenerateNetworkHostConfigs` deliberately excludes the record that changed, so a field that only appears in the fan-out list updates every host *except* the one that was edited. This shipped briefly for `is_relay`: clearing the flag left `am_relay: true` in the host's own config, so it kept relaying for peers that had already dropped it.
- **`active` on ANY host** — lighthouse or not — triggers both the peer fan-out *and* that host's own config regeneration. Deactivating a host revokes its certificate, and Nebula revocation lives in every OTHER host's `pki.blocklist` (see **Revocation** below), so an active flip makes every config in the network stale. The host's own config is regenerated separately because the fan-out deliberately excludes the record that changed.
- **`renew` (action field)** forces a cert regeneration regardless of remaining lifetime, then resets itself. **Refused on a host the save leaves inactive.** See **Renewal** below.
- **Nothing re-signs an inactive host.** After all the triggers are computed, the update hook downgrades a pending cert regeneration to a config refresh when the record it is saving has `active = false`. Keyed on the state the save *leaves*, so one save that deactivates a host and edits `groups` revokes the certificate the device holds rather than a fresh one. The edit itself is stored and lands when reactivation re-issues. Any new cert trigger is covered by that gate without touching it, as long as it is set above the gate rather than after it.
- **Reactivation** (`active` false→true) forces a cert regeneration — a host parked across a CA rotation is never re-signed by the commit sweep, so it comes back on a CA that may have been retired. See **CA rotation** below.
- **No regeneration** for `email`, `password`, or anything else.
- **Device-held keys have two guards, not one** (`internal/sync/device_keys.go`). Signing: `generateHostCertAndConfig` returns nil for a `device_key` host with no `public_key`, and otherwise signs the stored key (`HostCertParams.PublicKeyPEM`) and stores no private key. Rendering: `generateHostConfigWith` writes no `config_yaml` for a host with no certificate, because the peer fan-out and config-only edits reach it without going near signing. `public_key` is in `certFields` (it changes only from empty, so it signs the first certificate and never re-signs), and the renewal sweep skips its key-pairing check for a device host. **A re-sign is byte-identical inside the same second** (same key, same validity, deterministic signature), so `replaceCertificate` is skipped when the new certificate equals the current one; without that, `renew` straight after enrollment revoked the certificate the host still held (`TestARenewInTheSameSecondDoesNotRevokeTheHost`). The invariants (`device_key` frozen, `public_key` write-once and only on a device host, X25519 PEM only, no private key) are checked at the model layer and returned as `router.NewBadRequestError(msg, err)` so `errors.Is` still matches; internal saves skip them because the create hook's record has a blank `Original()`

If you add a new host field, decide which tier it belongs in and **add it to `certFields` or `configFields`** at the top of `internal/sync/manager.go`. `changedFields` diffs a tier through `GetString`, which renders bools and numbers uniformly, so the tables are the whole edit — there is no matching `if` to write. `TestTiersAreDisjointAndComplete` keeps a second copy of the membership and fails when it drifts, so a field cannot be half-added. Otherwise the field will silently never trigger regeneration, or will trigger an expensive cert regen it doesn't need.

`validity_years` stays out of the tables on purpose: clearing it to `0` means "use the configured default", which is a request to keep the current lifetime rather than to re-issue. `renew`, `active` and the fan-out rules stay explicit too — each is a transition or a condition, not a plain diff.

### Revocation is a fan-out, not a record

**Nebula has no CRL and no OCSP.** The only way to refuse a certificate the CA already signed is `pki.blocklist`: a list of certificate fingerprints carried by every *other* host, loaded into the CA pool at startup and again on SIGHUP (`nebula/pki.go`, `loadCAPoolFromConfig` / `reloadCAPool`). Revocation is therefore a property of the whole network that every member config has to restate — the opposite shape from NATS, where a revocation list lives inside the signed account JWT and one write reaches every server.

Consequences worth keeping:

- `getBlocklist(caID)` (`internal/sync/manager.go`) returns, for every host **under a CA**, the fingerprints of its revoked certificates and, if it has `active = false`, of everything it holds or held — **sorted**, because unsorted, map iteration order would make every regeneration look like a change.
- **The blocklist is scoped to the CA, not the network, because trust is.** A network-scoped blocklist revoked a host from its own peers and left it verifiable by every sibling network under the same CA: those hosts carry the same `pki.ca` and none of them carried the fingerprint. Deactivation has to reach as far as the signature does, or it is not revocation. Consequently an `active` flip fans out across the **whole CA** (`regenerateCAHostConfigs`), while lighthouse and relay changes stay **network**-scoped — no host renders another network's lighthouses.
- The fingerprint is **derived from the stored certificate** (`cert.FingerprintFromPEM`), not cached in a column. That was originally forced — `InitializeCollections` could not add a field to an existing deployment — but it is still the right shape now that it can: a cached fingerprint is a second copy of something the certificate already states, and the two can disagree after any re-issue. Derive, don't cache. (`rotation_state` is absent from `nebula_ca` for the same reason.)
- An empty blocklist is **omitted** from the config rather than written as an empty list, so a network with nothing revoked renders exactly the config it did before this feature.
- `pki.disconnect_invalid: true` is the **one Nebula default the generator restates** rather than omits, because it is the one that is not knowable: the docs say it defaults to `false`, `interface.go` defaults it to `true` in 1.10, 1.11 and 1.12 alike, and upstream's own example config shows it commented as `true`. Revocation does not need it — a blocklisted certificate skips the check and disconnects regardless (`connection_manager.go`) — but an expired certificate and a finished CA rotation both do: without it a host still holding a certificate from the dropped CA keeps its established tunnels open indefinitely. Everything else that matches a Nebula default stays omitted (`use_relays`, the relay section, `static_host_map` on a lighthouse).
- A failure to build the blocklist is **logged, never fatal**. A config without a blocklist is the config this library generated for years; failing would stop a host getting any config at all.

**A host is born active.** PocketBase bools have no schema-level default, so a create that omits `active` lands as false -- and every host minted through the API omits it. That was nearly harmless while `active` only gated `getLighthouses`; it stopped being harmless once `active` drove `pki.blocklist`, because a freshly issued certificate would be blocklisted by every peer from the moment it was created. `setupHostHooks` therefore forces `active = true` on create. It is forced rather than defaulted-if-absent because by the time a hook sees the record, "field omitted" and "explicitly false" are indistinguishable; creating an already-revoked host is not a meaningful operation, and deactivation is an update.

### A replaced certificate is still valid

A re-issue does not stop the old certificate working; only expiry or the blocklist does. `getBlocklist` used to read only the **stored** certificate of inactive hosts, so a host taken out of a group kept the group in the certificate its device still held, and reactivating a host that had been deactivated after a leak took the leaked certificate off every blocklist.

`generateHostCertAndConfig` now keeps the certificate it replaces, as PEM, in one of two host columns (`internal/sync/replaced.go`):

- **`revoked_certificates`** — listed whatever the host's state. Every re-issue the **update hook** makes goes here, together with everything retired before it (same name, same groups): a certificate field, `validity_years`, `renew`, reactivation. Those are changes someone asked for, so the hook fans out across the CA. The price is that the host is cut off from each peer that redeploys before it fetches its own new config; that is what `renew` after a leak is for.
- **`retired_certificates`** — listed only while the host is inactive. The **renewal sweep and the CA rotation sweep** go here. Revoking there would make every nightly renewal a cut-over and would defeat rotation, whose whole point is that the outgoing certificate keeps working until `finish`. Recorded anyway, because the device may still hold it when someone deactivates the host.

`stillAccepted` drops a certificate that has expired **or whose issuer is no longer in the CA bundle** — Nebula refuses both already, and every entry costs ~75 bytes of every `config_yaml` under the CA. The issuer half is what bounds the list: a finished rotation drops everything the old CA signed. It is safe because the bundle and the blocklist travel in the same `config_yaml`, so no host holds the shorter list while still trusting the old CA. The same predicate prunes both columns at write time. `getBlocklist` warns past 400 entries (`blocklistWarnEntries`), because a config over the 50000 cap cannot be saved and every regeneration under the CA would then fail, revocations included. Rotation is the remedy.

`getBlocklist` now loads **every** host under the CA, not just inactive ones, with no SQL over the JSON columns: a filter that missed a row would drop a revocation silently, which is the failure this whole section exists to prevent.

The older rule that nothing re-signs an inactive host still stands, but its old reason (re-signing would un-revoke the held certificate) no longer applies: a re-signed inactive host would keep its old certificate listed. The reason now is that its new certificate would be revoked from birth.

Certificates replaced **before** this shipped were never stored and cannot be listed. They stay valid until they expire, or until a CA rotation finishes.

**Deactivate to revoke; do not delete.** A deleted host record takes its certificate with it, and a fingerprint that is not in the database cannot be blocklisted — so deleting a host leaves its certificate valid until it expires. Deletion is for hosts you are content to leave trusted.

**The config is not the delivery.** Regenerating `config_yaml` updates the database; it does not push anything to a device. Revocation takes effect when each peer's config is redeployed and the process reloads. That boundary is deliberate and matches the NATS side, where the platform mints a credential and does not care what connects with it — but it means "revoked" here means "revoked in the material we hand out", not "already off the mesh".

`internal/config/blocklist_honoured_test.go` is the test that earns this: it reproduces `loadCAPoolFromConfig` with Nebula's own `cert` package and asserts the blocklisted certificate actually fails `VerifyCertificate`, paired with one that still passes. A YAML assertion cannot catch a fingerprint computed the wrong way — Nebula compares the string opaquely, so a wrong-but-plausible hex value blocks nothing and reports no error.

### Recursion prevention (saveInternal — do not bypass)
Saves issued by pb-nebula itself re-fire the update hooks, and `e.Record.Original()` inside a re-fired hook still holds the **pre-request** snapshot — so any field-diff that triggered once would trigger again, looping forever (this exact loop shipped in the pre-`saveInternal` code: changing `public_host_port` regenerated ~37k times until killed). All internal writes go through `sm.saveInternal(record)`, which marks the record ID in `internalSaves`; the host update hook skips marked events via `isInternalSave`. If you add a hook that saves records, use `saveInternal`, never `sm.app.Save` directly. The older "certificate empty → populated" guard is kept as defense in depth for the creation flow (commits `f9823fb`, `1780bff`).

### CA rotation takes three steps, and that is not negotiable

`internal/sync/rotation.go`. Driven by the `rotate` **text** action field on `nebula_ca`: `prepare` → `commit` → `finish`. Text rather than bool because there are three verbs and a stuck `true` is dangerous.

**Why three steps.** Nebula verification is **mutual** — each peer checks the other against its *own* local CA pool (`handshake_manager.go` builds the verifier as `pki.GetCAPool().VerifyCertificate`), with no chain and no fallback. Config distribution here is **pull-based**: a host reads `config_yaml` whenever it likes and nothing tells us when it did. So one write carrying both the new bundle *and* the new certificate splits the mesh — a host that fetched presents a new-CA cert to a host that hasn't, whose pool holds only the old CA, and the handshake fails in **both** directions until propagation finishes. Publishing trust first and switching issuance second removes the window. The wait between them is operator judgment and cannot be designed away, only made visible.

- **`prepare`** mints the incoming CA into `next_certificate`/`next_private_key` and fans out **config-only**. `certificate`, `private_key` and `expires_at` are untouched: issuance stays put, no host cert changes, no fingerprint moves, the blocklist is unaffected. Fully reversible.
- **`commit`** swaps the incoming CA in, then re-signs every **active** host. **Idempotent and resumable** — re-running it skips the swap and re-signs only hosts whose cert `Issuer()` still names the outgoing CA, so recovery from a partial sweep is the same verb, not a separate lever.
- **`finish`** drops the outgoing CA, and **refuses while any active host is still on it** (`assertAllHostsMigrated`). That interlock is what makes `finish` safe to expose: dropping the old CA early takes a host off the mesh silently.

**Rotation state is derived, never stored.** `next_certificate` set → prepared; `previous_certificate` set → rotated; neither → idle. A status column could only disagree with the certificates that already say this — same rule as blocklist fingerprints.

**The bundle content is identical in both phases** — `[old, new]` either way (`caBundle`) — which is precisely what lets a host fetch at any instant from `prepare` onward and still talk to every peer. It is read from the **CA record** on every generation, not denormalized onto hosts, which makes rotation self-healing: any regeneration hands out the current bundle, so `finish` and partial recovery need no re-signing. `host.ca_certificate` stays a single certificate.

**Inactive hosts are never re-signed.** Everything they hold or held is on every peer's blocklist, so a new certificate would be revoked from birth; their outgoing-CA certificate stops verifying at `finish`. Verified live across two rotations: the revoked host's fingerprint survived unchanged. **commit retires, never revokes** the certificates it replaces, or a host that has not fetched yet is cut off and the three steps buy nothing; a host deactivated between commit and finish still has its outgoing-CA certificate listed (`TestRotationRetiresAndFinishClearsTheList`).

**So reactivation must force a cert regeneration**, and that is why the `active` false→true branch sets `needsCertRegeneration`. A host parked across a rotation comes back holding a certificate from a CA that may since have been retired — off the blocklist, healthy-looking in the Admin UI, able to handshake with nobody.

**Rotation is validated at two layers, and the second is not redundant.** The
request hooks (`OnRecordCreateRequest`/`OnRecordUpdateRequest`) only fire for
writes arriving through the record API. A consumer driving rotation from its own
route calls `app.Save()` — which is the shape this library asks for, since a
rotation lever cannot be expressed as a PocketBase update rule — and for that
write no request hook runs, so validation was skipped while execution went ahead
regardless: `finish` on an idle CA, `commit` with nothing prepared. So
`checkCARotation` is bound to `OnRecordUpdate` as well, guarded by
`isInternalSave` (load-bearing there, not defensive: `rotatePrepare` saves a
record whose `next_certificate` it has just changed, exactly what the
"managed by pb-nebula" guard refuses from anyone else). The model hook returns
the **raw** error so a Go caller can `errors.Is` it against `ErrInvalidRotation`;
the request hook still owns the client-facing message.

**Validation errors are wrapped in `router.NewBadRequestError`, never returned plain** — `badRequest()` does it for the host and network request hooks, and `validateCARotation` for the CA ones.  PocketBase flattens a plain error from a request hook into a generic "Something went wrong while processing your request." 400, which discards the only thing that makes these messages worth writing — `finish` names the host blocking it, and `ValidatePreferredRanges` names the mask the operator probably meant. ApiError does not wrap, so the sentinel does not survive past the hook; nothing on the far side is Go code doing `errors.Is`, and the sentinels stay intact inside the validators themselves. Validation lives in the **request** hook (can refuse) and execution in **AfterUpdateSuccess** (cannot), keyed on the `rotate` *transition* so a crash between commit and hook doesn't re-fire on the next unrelated edit. The After hook checks `isInternalSave` first: the CA *create* hook calls `saveInternal`, which fires an update event, and without that guard creating a CA would enter the rotation path.

### Renewal is a cron, and the clamp is what makes it tricky

`internal/sync/renewal.go` re-issues host certificates that have burned through `HostRenewalThreshold` (default 0.20, i.e. renew once 80% of the lifetime is gone). Registered in `SetupCron` during `OnBootstrap`; PocketBase starts the cron on `OnServe`, so the job is scheduled in time **and only ever runs under `serve`** — no CLI invocation quietly re-issues certificates.

`shouldRenew` is pure and takes `now` as a parameter, so tests advance the clock instead of sleeping and the whole sweep evaluates every host against one instant.

**The clamp trap.** `GenerateHostCert` clamps `NotAfter` to the CA's own `NotAfter`. Once the CA's expiry is the binding constraint, a re-issued certificate carries the *same* `NotAfter` as the one it replaced — so it is still past the threshold and the host gets re-signed on **every sweep until the CA expires**. That is a nightly fingerprint change plus a full config fan-out, arriving exactly when the CA needs calm attention. `hostCertNeedsRenewal` therefore refuses to renew when `notAfter` is not before the CA's, and warns naming the real fix: rotate the CA. Verified — a clamped host warns on every tick and is never re-signed.

**Only active hosts are renewed.** An inactive host is revoked, so its new certificate would be revoked from birth. The CA rotation sweep skips them for the same reason. The sweep **retires** the certificate it replaces (see **A replaced certificate is still valid**), so it fans out nothing.

The **manual** `renew` lever did not, until v0.3.3: it re-signed an inactive host on request. It is now refused before the write, by `checkHostRenew`, at both layers the CA rotation check uses (request hook → `badRequest` with the reason; `OnRecordUpdate` → the raw `ErrHostInactive` for `app.Save` callers). Refused rather than silently skipped because a 200 that did nothing leaves the admin guessing, and the answer they need, "reactivate it instead", fits in the message. Edge-keyed (`renew` false → true against `Original()`), the same edge the executor acts on; a level check would also refuse a *deactivation* that happened to carry a `renew` left set by a failed regeneration, which is the one save that must never be refused.

**A CA gets its own warning, and renewal cannot silence it.** `WarnOnExpiringCAs` (`internal/sync/ca_expiry.go`) runs at bootstrap and on its own cron (`30 3 * * *`, registered *before* the `DisableHostCertRenewal` early return), warning `CAExpiryWarningDays` (default 90) ahead of a CA's `NotAfter`. A host certificate is renewable; a CA is not — the only remedy is rotation, which needs a wait in the middle that nothing can compress, which is why Nebula's guide asks for two to three months' notice. The clamp warning in `hostCertNeedsRenewal` is not a substitute: it fires only for hosts already past their own threshold and reports a symptom rather than the deadline. `classifyCAExpiry` is pure with `now` injected, like `shouldRenew`, and truncates days rather than rounding so a countdown never promises time the operator does not have. It deliberately does *not* warn about a half-finished rotation — a CA sitting in `prepared` is the documented procedure, and nothing here can tell that apart from neglect.

`DisableHostCertRenewal` is named negatively on purpose: `applyDefaultOptions` only fills zero values, so a bool defaulting to *true* is indistinguishable from unset (same reason `LogToConsole` is not defaulted). The zero value means renewal is on, which is the safe direction — a mesh that silently expires is worse than one that re-issues.

`renew` is an **action field**: set it true and the update hook re-issues immediately and resets it to false in the same save. Keyed on the false→true transition, and reset even when the event filter suppressed the work, so it can never stay pending. Same shape the CA rotation verbs use — a manual lever that needs no Go API and no HTTP route, so the platform drives it through the PocketBase client it already has.

### Gateway routing is two halves on two different hosts

`unsafe_networks` and `unsafe_routes` are the **provider** and **consumer** halves of the same feature, they live on *different* hosts, and neither derives the other. Both are required for traffic to flow.

- `unsafe_networks` (on the gateway) is signed **into the certificate**. Nebula authorizes routing on the certificate, not on config — a gateway whose cert omits the prefix silently refuses to route it, and the packet is dropped before any firewall rule runs. This is why it sits in the **cert regeneration** tier: editing it is completely inert until a new certificate is issued.
- `unsafe_routes` (on every host that wants to reach that subnet) is plain config: `[{route, via}]`, where `via` is the gateway's overlay IP. Config-only tier, **no fan-out** — no peer embeds another host's routes.

**Routes are not auto-derived, deliberately.** Two gateways can legitimately advertise the same prefix — two branch offices both on `192.168.1.0/24` is the common case — and inference would emit one route reachable through both.

Nebula does not resolve that arbitrarily: `via` accepts a **list of weighted gateways** and load-balances across them by packet hash, failing over when one goes away (ECMP, added in v1.10.0, so it is available on every version this library supports). That makes inference *worse* than a coin flip, not better. Two branch offices on the same prefix are two different LANs that merely share an address range, and multipath would send roughly half of every flow's packets to the wrong one — a failure that looks like intermittent packet loss rather than a routing mistake. Inference would also push a prefix over the mesh for a host already sitting on that LAN.

pb-nebula therefore emits the **single-gateway form** (`via: <overlay IP>`) and requires the operator to name the gateway. Nothing stops the weighted-list form being added later for a deliberate multipath setup; what it must never be is a guess.

What compensates for that is validation, in `internal/ipam`: host bits rejected, duplicates and overlaps rejected, and **overlap with the network's own CIDR rejected** — an unsafe network inside the overlay shadows real mesh peers, because Nebula builds one routing table from the certificate's networks and unsafe networks together. `via` must be an overlay IP inside the network, since a typo there is otherwise inert.

The cross-host half is a **warning, never a rejection** (`warnOnUnroutableUnsafeRoutes`). A route may legitimately be added before the gateway's certificate is updated, so rejecting would force an ordering — but staying silent leaves the operator with the failure this exists to surface: Nebula drops the packet with no log line, which reads like a peer or LAN outage rather than a config error.

### preferred_ranges is about the underlay, which is why it is a host column

`preferred_ranges` tells a host which **underlay** prefixes to favour when a peer advertises several addresses — typically the LAN it sits on, so two hosts in one rack use their private addresses instead of the public ones a lighthouse learned. Config-only tier, **no fan-out**: nothing about it is visible to a peer.

**It is a host column and not a network one** because it describes where the host physically is, not which overlay it belongs to. Two hosts in one pb-nebula network can sit in different datacenters; two hosts in different networks can share a rack. What it actually correlates with is *site*, which nothing here models — so if setting it per host ever becomes painful, the answer is a site or tag concept, not a `nebula_networks` column. A network-level default can be added later (fields migrate), but a network column can never be removed.

`ipam.ValidatePreferredRanges` is pure — no network lookup is needed or possible — and rejects unparseable CIDRs, host bits, duplicates, and more than `MaxPreferredRangesPerHost`. It validates because Nebula's own failure mode is silence: `hostmap.go` parses each entry with `netip.ParsePrefix` and, on error, logs a warning and **skips it**, so a typo costs the host its preference while the tunnel still forms over the public path.

**IPv6 is allowed here and nowhere else.** The rest of pb-nebula is IPv4-only, but that constrains the *overlay*; these are underlay prefixes, and Nebula ranks "IPv6 in preferred_ranges" at the top of its address priority list. Overlaps between entries are allowed too — Nebula matches an address against the set, so a broad range plus a narrow one inside it is coherent.

The rendered order is the operator's and is **not sorted**, unlike `getBlocklist` and `getRelays`. Those come from unordered queries and must be sorted to avoid spurious diffs; this arrives as stored JSON, so there is nothing to sort for. Order changes nothing at runtime either — `remote_list.go` sorts on `isPreferred()`, a boolean membership test, not on position.

### Relays are config-only; lighthouses are not the same shape

`is_relay` is pure config — nothing about relaying reaches the certificate, so toggling it never triggers a cert regeneration. That is the whole difference from a cert-bound field like `groups`.

`config.buildRelayConfig` emits `am_relay: true` for a relay and `relays: [...]` for everyone else, and **omits the section entirely** when a network has no relays, so existing deployments see no diff. It never emits `use_relays`: Nebula defaults it to true and forces `useRelays = use_relays && !amRelay` (`relay_manager.go`), and ignores `relay.relays` outright when `am_relay` is set (`lighthouse.go`) — so a relay can never route through another relay no matter what we write. Emitting only `am_relay` states that directly instead of restating Nebula's defaults in every config.

Relays are **not** added to `static_host_map` — unlike a lighthouse, a relay's address is learned through the lighthouse at runtime. But a relay does need `public_host_port`, because `extractPort` would otherwise give it `listen.port: 0` (ephemeral) while every peer is handed its overlay IP as a usable path. `validateHostRecord` rejects a relay without one rather than letting that fail silently.

### `public_host_port` is validated for shape, not just presence

Having the field is not the same as having a usable value, and this value goes two places at once: every *other* host in the network carries it verbatim as a `static_host_map` entry, and the host itself listens on its port. A malformed one therefore advertises a host to the whole network and makes it reachable from none of it. Two shapes used to get through — an address with the port left off rendered `listen.port: 0`, and a bare `2001:db8::1` rendered `listen.port: 1`, because `extractPort` split on the last colon and a comment claimed that "handles IPv6" (it handles the bracketed form, and only that).

`extractPort` now parses with `net.SplitHostPort`, which is the function Nebula itself parses `static_host_map` values with (`NewHostnameResults`, `remote_list.go`), so the two agree on what is well-formed. `ipam.ValidatePublicHostPort` refuses the malformed shapes at the API, wrapping `ErrInvalidPublicHostPort`. **Hostnames are allowed deliberately**: Nebula v1.11.0 treats a host half that does not parse as an IP as a DNS name and resolves it in a background goroutine on a cadence, so a lighthouse on a dynamic address can be addressed by name. What Nebula will not do is guess a port, so the port half is required of every value and must be in 1–65535 — `0` is precisely the ephemeral request a lighthouse must not make.

An **empty value stays valid**: the field is optional for an ordinary host, and the requirement that a lighthouse or relay have one is the separate presence check above, so existing records keep validating. `extractPort` still falls back to `0` rather than erroring, because it also runs over records written before this check existed and a regeneration sweep must not fail a whole network over one stale row.

The `TextField` declaration deliberately carries **no `Pattern`**. A regex that expresses the port bound is unreadable, so in practice it would be laxer than the Go check and let exactly these values through — a second, divergent definition of "valid" rather than a second line of defence. It would also be the weaker half where it is needed most: `addMissingFields` identifies a field by name and leaves an existing one alone, so a `Pattern` added now reaches only a fresh database, never a deployment that already has the column.

### A lighthouse has an address LIST, because `static_host_map`'s value is one

`static_host_map` maps an overlay IP to a **list** of underlay endpoints, and Nebula tries them. One address was never the shape of the feature, it was the shape of the column: `public_host_port` is a single `TextField`, and `buildStaticHostMap` wrapped it in a one-element slice. That made three ordinary deployments inexpressible — a dual-stack lighthouse (v4 *and* v6), one reachable over two internet paths, and split horizon, where the peers in a lighthouse's own rack should bootstrap via its LAN address while roaming peers use the public one.

The scalar **stays the primary** and a second column, `additional_host_ports`, carries the rest. Not because a list column would be worse, but because `addMissingFields` never retypes an existing field, so widening `public_host_port` in place is not something this library can do to a deployment that already has it — and keeping the scalar is also what guarantees an existing one-address host renders byte-identical config. `HostRecord.LighthouseAddresses()` is the single place the two are joined, primary first; nothing else should remember that ordering. `getLighthouses` calls it, and `types.LighthouseInfo.Addresses` carries the result.

**The order is the operator's and is not sorted** — same reasoning as `preferred_ranges`. It arrives from columns rather than from an unordered query, so there is nothing to sort for and re-ordering could only manufacture diffs.

`listen.port` still comes from `public_host_port` alone. A host listens on one port; the extra entries name other *addresses* it is reachable at, not other ports it binds.

`additional_host_ports` is in **both** the config-only tier and the lighthouse fan-out condition, which is the `is_relay` lesson applied in advance: every peer carries the whole list in its `static_host_map`, so a change has to reach them — and `regenerateNetworkHostConfigs` excludes the edited record, so without the config-tier entry the lighthouse's own config would be the one left stale.

**Extra addresses on a relay are stored and unused.** A relay's endpoint is learned through the lighthouse at runtime and never embedded in a peer config, so only a lighthouse's list reaches anyone else. That is the same asymmetry that keeps `public_host_port` out of the relay fan-out condition.

### `advertise_addrs` is what a host says about itself; `static_host_map` is what peers are told

These two look like duplicates and are not, and **behind NAT both are needed**. `static_host_map` is the **bootstrap** path: it lives in every *other* host's config and is how a peer finds this one before any handshake. `lighthouse.advertise_addrs` is what this host **reports** about itself once it is talking to a lighthouse, added to the addresses Nebula discovered on its own interfaces.

The case that needs both is cloud 1:1 NAT. A lighthouse in AWS or GCP sees only its private `10.x` address on the wire, so that is the address it reports to every peer that queries — while `static_host_map` is simultaneously, and correctly, pointing those peers at the public one. The peer ends up holding both and burning handshakes on the one that cannot work.

Format is `"ip:port"`, and **a port of `0` means "use the real listening port"** (Nebula substitutes `lh.nebulaPort`), which is what makes the setting usable on a host with `listen.port: 0`. That one rule is the whole reason `ValidateAdvertiseAddrs` exists separately from `ValidatePublicHostPort`, which refuses `0` — a peer reading a `static_host_map` entry has to dial the value as written.

**It applies to any host, not only a lighthouse**, so it is rendered in both branches of `buildLighthouseConfig`. Config-only tier, **no fan-out**: the reporting happens at runtime over the mesh, so nothing about it reaches a peer's config file.

**A DNS name is accepted here, but it is not the same bet as in `public_host_port`.** That column's names are resolved by `NewHostnameResults` in a background goroutine and re-resolved on a cadence, so a failure degrades one entry. These are resolved synchronously in `LightHouse.reload`, where a lookup error *and* an empty result both return a contextual error — which at startup reaches `main.go` and Nebula does not start. An unresolvable name costs a `static_host_map` entry its usefulness and costs an `advertise_addrs` host its next reboot. Only `addrs[0]` is used, so a name with several A records silently advertises one. It is still accepted, because the validator is pure and cannot tell a name that resolves at the edge from one that does not — refusing a shape Nebula accepts, on a condition we cannot evaluate, would be a guess rather than a check. The two doc comments sit side by side in `internal/ipam/manager.go` and must not be read as saying the same thing.

**Validated rather than warned about, unlike `preferred_ranges`.** Nebula skips an unparseable preferred range and carries on; `LightHouse.reload` returns a contextual error for an `advertise_addrs` entry it cannot split, resolve or read a port out of, and a config error at startup stops the process. A typo here does not cost a host an optimisation, it costs the host its next restart — which on an unattended edge is indistinguishable from the device being dead.

### `local_allow_list` exists because the platform's edges run in containers

Without it a host advertises **every** local interface address to the lighthouse: `docker0` at `172.17.0.1`, VM bridges, other tun devices. Peers then attempt handshakes against those and wait out a timeout each, so the symptom is slow tunnel establishment rather than anything that logs as an error. Nebula's own reference config uses blocking `tun0` and all docker interfaces as its example, which says how routine this is. The platform's edge agents run in containers, so it is a fair bet this is already happening in production.

The value is Nebula's own structure, stored as a JSON object and **rendered verbatim**: an optional `interfaces` sub-map of regex-to-bool matched against interface *names*, plus CIDR-to-bool entries matched against addresses. It is a generic map rather than a typed struct because the CIDR keys are data, not field names.

**`ValidateLocalAllowList` restates Nebula's acceptance rules, and that is not belt-and-braces.** `newAllowList` (`allow_list.go`) *refuses to start* on a list it cannot make sense of rather than skipping the bad entry, so the choice is a 400 at the API or an edge that does not come back from its next restart. Three constraints:

- every value is a bool, and every key that is not `interfaces` is a CIDR
- the interface rules must all carry the same true/false value
- if the CIDR rules of one address family mix true and false, that family needs an explicit default — `0.0.0.0/0` for v4, `::/0` for v6

The third is the one nobody expects: Nebula infers the default as the *inverse* of the rules when they agree and refuses outright when they do not. So blocking `172.17.0.0/16` alone is fine and allowing `10.0.0.0/8` alone is fine, but doing both at once without a default is a startup error. The two families are judged independently, exactly as Nebula judges them.

**Host bits are allowed here**, unlike `preferred_ranges`. Nebula masks the prefix itself, and a single-address rule written `172.17.0.1/32` is an ordinary thing to want; the `preferred_ranges` check refuses host bits because there a masked value silently means something broader than what was written.

Host column and config-only, **no fan-out**, for the `preferred_ranges` reason: it describes the machine's own interfaces, which the overlay knows nothing about.

**`remote_allow_list` is deliberately left out.** It is the inverse filter — which remote IPs this node will handshake *to* — and it would share this validator and this column shape, so adding it later is one column and no new concepts. It is out for now because nothing has asked for it, while `local_allow_list` fixes a defect that is probably live: a container advertising `docker0` is happening today, whereas refusing to handshake to a remote range is a tuning decision somebody has to want.

### Firewall rules are host-based, not network-based
This mirrors Nebula's own design. `nebula_networks` has no firewall fields. Every host carries `firewall_outbound` and `firewall_inbound` as JSON arrays in Nebula's native format. The config generator (`internal/config/generator.go`) applies Nebula-recommended defaults (allow-all outbound, ICMP-only inbound) when a host's rules are empty.

### The host cert's network mask is the network's, never /32

`GenerateHostCert` signs the host address at the **overlay network's** mask (`10.128.0.5/24`), taken from `nebula_networks.cidr_range` and passed in as `HostCertParams.NetworkCIDR`. It is required — there is no fallback, because the fallback is what was wrong.

Nebula does not read a certificate's network as "this host's address". It reads the prefix straight onto the tun device: `pki.go` fills `myVpnNetworks` from `crt.Networks()`, `main.go` hands that to the device factory, and `overlay/tun_linux.go` adds the interface address with `net.CIDRMask(prefix.Bits(), …)` and installs a link-scope route for `prefix.Masked()`. **The mask in the certificate is the host's route to the overlay.**

pb-nebula signed `/32` until this was fixed, which gives a host a route covering only itself. Nothing errors — the certificate verifies, the config renders, the handshake completes — but the kernel never hands peer traffic to the tun, so no packet crosses the mesh. It also breaks `unsafe_routes`, since Nebula only accepts a gateway that `isGatewayInVpnNetworks` finds inside the overlay.

Every `nebula-cert sign` example upstream uses the overlay mask (`-networks "192.168.100.10/24"`), and Nebula's own e2e suite signs `10.128.0.1/24`. `TestGenerateHostCertCarriesTheOverlayNetworkMask` guards it, asserting both the mask and the `Contains` predicate the kernel route and Nebula both evaluate.

`overlayPrefix` also rejects an address outside its network. That duplicates an ipam check on the request path on purpose: the rotation and renewal sweeps re-sign records written long before, and never pass through request validation.

**Existing deployments carry `/32` certificates until each host is re-signed, and nothing re-signs them automatically.** `AuditHostCertNetworkMasks` (`internal/sync/audit.go`) warns — at bootstrap for every network, and from the network hook when `cidr_range` changes — naming each active host whose certificate no longer matches its network, and telling the operator to set `renew`. It never writes.

That restraint is the point. Re-signing moves a certificate's fingerprint, and a fingerprint is what `pki.blocklist` revokes, so a sweep that re-signed on its own would churn every fingerprint and every peer config in a fleet on the strength of a library upgrade. **Inactive hosts are excluded** for the usual reason: they are revoked, and re-signing one would publish a new fingerprint while the old certificate stayed valid. `cert.HostCertNetworkIsStale` is the predicate, compared exactly rather than mask-only so an edited `overlay_ip` counts too.

`HostCertNetworkIsStale` is **re-exported from the root package** (`audit.go`)
for the same reason the error sentinels are: a consumer with a console needs to
badge the affected rows and offer the fix beside them, and a log line cannot do
that. Re-deriving it caller-side would mean a second copy of what "matches"
means, and a missing comparison is exactly how the /32 defect survived from the
first commit. `audit_test.go` pins the wiring, because a re-export that
swallowed its error would leave every consumer's badge dark with `internal/cert`
still green.

### A host key is an X25519 pair, and the renewal sweep repairs old ones

Only the CA signs, so only the CA key is Ed25519. A host key is an X25519 (Diffie-Hellman) pair, generated exactly as `nebula-cert` does (`hostKeyPair`, after `x25519Keypair` in `nebula/cmd/nebula-cert/sign.go`). Nebula checks `X25519(private key, basepoint)` against the certificate's public key before it starts and refuses a mismatch (`VerifyPrivateKey`, `nebula/pki.go`).

pb-nebula generated an Ed25519 pair for hosts through v0.5.0 and wrote the seed as the X25519 key, so **no host it issued could start**. Every other test passed, because nothing ran Nebula's pair check. `TestGenerateHostCertKeyPairsWithItsCertificate` and `TestNebulaStartsOnTheGeneratedCertificateAndKey` now do, the second on the generated `config_yaml` the way `blocklist_honoured_test.go` replays Nebula's CA pool. `cert.HostKeyPairs` is the predicate.

**The renewal sweep re-issues an active host whose key does not pair**, however young its certificate and past the clamp check. This is the one exception to the restraint above: re-signing moves a fingerprint and rewrites peer configs, but it cannot break a host that could not start. Inactive hosts are still skipped. `key_pair_repair_test.go` pins all three cases (broken is re-issued, healthy is left alone, revoked is left alone) by running the cron job against a real PocketBase.

### Host cert expiration is clamped
`cert.Manager.GenerateHostCert` caps host cert `NotAfter` at the **parsed CA certificate's own `NotAfter`** — not the `expires_at` value stored in the DB. Cert timestamps have whole-second precision; a stored timestamp with sub-second precision can land fractionally after the real `NotAfter`, and `nebula/cert` then rejects the signing ("certificate expires after signing certificate"). Don't remove the clamp and don't reintroduce an external expiry source — `TestGenerateHostCertClampsToCAExpiry` guards this.

### Options defaults
`DefaultOptions()` → `applyDefaultOptions()` → `validateOptions()`. `applyDefaultOptions` only fills zero/empty values, so partial `Options` structs work. `validateOptions` enforces that collection names are unique and `DefaultHostValidityYears <= DefaultCAValidityYears`.

### Optional at-rest encryption
`Options.EncryptionKey` (32 chars, validated at setup) turns on AES-256-GCM encryption for the CA `private_key` and host `private_key` columns. Helpers live in `internal/types/encryption.go`:

- `EncryptField` / `DecryptField` use an `enc::` prefix; values without the prefix pass through, so unencrypted records continue to work after the flag is enabled (backward-compat).
- `EncryptAndSet(record, field, value, key)` is the standard write path.

Call sites in `internal/sync/manager.go`:

- `generateCA` encrypts before writing.
- `generateHostCertAndConfig` decrypts the CA private key before signing, sets host private_key as **plaintext** temporarily so `generateHostConfig` can embed it into `config_yaml`, then encrypts the column at the end.
- `recordToHostModel` decrypts defensively. Call this anywhere you need a usable plaintext key from a record.

**Known limitation (call out to users):** `config_yaml` contains the host's private key inline because Nebula's PKI block requires it. That field is plaintext at rest — encryption only protects the standalone column. This mirrors how pb-nats handles `creds_file`.

If you add a new sensitive field, route writes through `EncryptAndSet` and reads through `DecryptField`. Don't bypass — silent plaintext leaks are the failure mode.

### EventFilter escape hatch
`Options.EventFilter func(collectionName, eventType string) bool` lets callers suppress specific regeneration events (e.g., skip `network_update` fan-out). Event type constants are in `internal/types/types.go` which a consumer cannot import: callers compare with the string. When adding a new event, add the constant in `types` and consult `EventFilter` at the appropriate hook site.

## Conventions worth matching

- Every package has a doc comment on the `package` line and on each exported type/function. Existing comments are verbose (multi-section: DESIGN, PARAMETERS, RETURNS, SIDE EFFECTS). New code in the same files should match the surrounding style; greenfield packages may use briefer docs.
- Errors are wrapped with `fmt.Errorf("...: %w", err)` or `WrapError`/`WrapErrorf` from `errors.go`. Sentinel errors live in `internal/types/errors.go` (so internal packages can wrap them without an import cycle) and are re-exported from the root `errors.go` for `errors.Is` matching by consumers. Wrap the matching sentinel at validation/lookup/generation sites.
- Logging goes through `internal/utils/logger.go`. Methods like `logger.Cert(...)`, `logger.Config(...)`, `logger.Success(...)` produce the emoji-prefixed output described in the README. Don't bypass with `fmt.Println`.
- The codebase uses the phrase "grug-brained" as shorthand for "keep it simple, no clever optimizations." When a change starts feeling clever, reconsider.
