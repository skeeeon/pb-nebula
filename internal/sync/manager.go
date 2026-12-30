// Package sync handles synchronization between PocketBase and Nebula config generation
package sync

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	stdsync "sync"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
	"github.com/skeeeon/pb-nebula/internal/cert"
	"github.com/skeeeon/pb-nebula/internal/config"
	"github.com/skeeeon/pb-nebula/internal/ipam"
	"github.com/skeeeon/pb-nebula/internal/types"
	"github.com/skeeeon/pb-nebula/internal/utils"
)

// Manager orchestrates real-time synchronization between PocketBase record changes
// and Nebula certificate/config generation.
//
// SYNCHRONIZATION STRATEGY:
//   - PocketBase Record Change → Certificate Generation → Config Generation
//   - Automatic generation on create/update
//   - Network CIDR changes trigger regeneration of all host configs
//   - Lighthouse changes trigger regeneration of peer host configs (their
//     static_host_map and lighthouse sections embed lighthouse data)
//
// RECURSION PREVENTION:
// Saves issued by pb-nebula itself (cert/config regeneration, peer fan-out)
// re-fire the update hooks, and e.Record.Original() inside those re-fired
// hooks still holds the PRE-REQUEST snapshot — so any field-diff check that
// triggered once would trigger again on the re-entry, looping forever. All
// internal writes therefore go through saveInternal, which marks the record
// ID in internalSaves; the update hook skips events for marked records.
//
// SERIALIZATION (generation mutex) — SECOND LOAD-BEARING INVARIANT:
// internalSaves is a set keyed by record ID and cleared by an unconditional
// defer, which is only safe while pb-nebula's own writes never overlap. The
// renewal cron broke that assumption: it writes host records on a schedule,
// concurrently with whatever an operator is doing. Three races follow — a
// dropped regeneration (the operator's hook sees the cron's mark and skips a
// real edit), a lost mark (the first defer clears while a second save for the
// same ID is still inside Save), and a lost update (the cron writes a record it
// loaded before the operator's edit).
//
// The generation mutex closes all three by serializing every generate-and-save
// sequence. This control plane does a handful of writes a minute, so the cost
// is nothing.
//
// The invariant: acquire it ONLY at top-level entry points (cron tick, the
// host/network/CA hooks), ALWAYS after the isInternalSave check, and NEVER
// inside saveInternal or anything it re-enters. Go mutexes are not reentrant,
// so a nested hook that reached Lock() would deadlock against its own caller.
// The isInternalSave guard is what stops that: a re-fired hook returns before
// it gets there.
type Manager struct {
	app           *pocketbase.PocketBase // PocketBase application instance
	certManager   *cert.Manager          // Certificate generation service
	configGen     *config.Generator      // Config generation service
	ipamManager   *ipam.Manager          // IP validation service
	options       types.Options          // Configuration options
	logger        *utils.Logger          // Logger for consistent output
	internalSaves stdsync.Map            // record IDs currently being saved by pb-nebula itself
	generation    stdsync.Mutex          // serializes generate-and-save sequences; see above
}

// saveInternal saves a record while marking it as a pb-nebula-initiated write,
// so the update hooks it re-fires are skipped (see RECURSION PREVENTION on
// Manager). PocketBase hooks run synchronously within Save, so the mark is
// guaranteed to still be set when the nested hook executes.
func (sm *Manager) saveInternal(record *core.Record) error {
	sm.internalSaves.Store(record.Id, struct{}{})
	defer sm.internalSaves.Delete(record.Id)
	return sm.app.Save(record)
}

// isInternalSave reports whether an event was triggered by saveInternal.
func (sm *Manager) isInternalSave(record *core.Record) bool {
	_, ok := sm.internalSaves.Load(record.Id)
	return ok
}

// NewManager creates a new sync manager with all required dependencies.
//
// PARAMETERS:
//   - app: PocketBase application instance
//   - certManager: Certificate manager for generating certificates
//   - configGen: Config generator for generating Nebula configs
//   - ipamManager: IPAM manager for IP validation
//   - options: Configuration options
//   - logger: Logger instance
//
// RETURNS:
// - Manager instance ready for hook setup
func NewManager(app *pocketbase.PocketBase, certManager *cert.Manager, configGen *config.Generator,
	ipamManager *ipam.Manager, options types.Options, logger *utils.Logger) *Manager {
	return &Manager{
		app:         app,
		certManager: certManager,
		configGen:   configGen,
		ipamManager: ipamManager,
		options:     options,
		logger:      logger,
	}
}

// SetupHooks registers PocketBase event hooks for real-time Nebula synchronization.
//
// HOOK CATEGORIES:
// - CA hooks: Handle CA creation
// - Network hooks: Handle network lifecycle and validation
// - Host hooks: Handle host lifecycle, certificate generation, and config generation
//
// RETURNS:
// - nil on successful hook registration
// - error if hook setup fails
func (sm *Manager) SetupHooks() error {
	sm.logger.Info("Setting up PocketBase hooks for Nebula sync...")

	// Setup hooks for each collection type
	sm.setupCAHooks()
	sm.setupNetworkHooks()
	sm.setupHostHooks()

	sm.logger.Success("PocketBase hooks configured for Nebula sync")

	return nil
}

// setupCAHooks registers hooks for CA lifecycle.
//
// CA EVENT HANDLING:
// - Validation: reject illegal rotation verbs and hand-edits of managed fields
// - Creation: Generate CA certificate and keys automatically after record is saved
// - Rotation: perform the requested rotation step and reset the action field
func (sm *Manager) setupCAHooks() {
	// Rotation validation. This belongs in the REQUEST hooks because
	// OnRecordAfterUpdateSuccess runs after the write has committed and so
	// cannot refuse anything -- the same split validateHostRecord uses.
	sm.app.OnRecordCreateRequest().BindFunc(func(e *core.RecordRequestEvent) error {
		if e.Collection.Name != sm.options.CACollectionName {
			return e.Next()
		}
		if err := sm.validateCARotation(e.Record, nil); err != nil {
			return err
		}
		return e.Next()
	})

	sm.app.OnRecordUpdateRequest().BindFunc(func(e *core.RecordRequestEvent) error {
		if e.Collection.Name != sm.options.CACollectionName {
			return e.Next()
		}
		if err := sm.validateCARotation(e.Record, e.Record.Original()); err != nil {
			return err
		}
		return e.Next()
	})

	// The same check again, at the MODEL layer, because the request hooks above
	// only fire for writes that arrive through the record API.
	//
	// A consumer that drives rotation from its own route -- which is the shape
	// this library asks for, since a rotation lever cannot be expressed as a
	// PocketBase update rule -- calls app.Save() directly. No request hook runs,
	// so validation was skipped and execution went ahead anyway: `finish` on an
	// idle CA, `commit` with nothing prepared. A validation that only fires on
	// one entry point is not a validation, it is a UI nicety, and the interlock
	// that makes `finish` safe to expose is the whole reason `finish` IS exposed.
	//
	// Running twice on an API update is deliberate and cheap -- the check is
	// read-only, and the request hook still owns the client-facing message. What
	// this hook returns is the RAW error, so a Go caller can errors.Is it against
	// ErrInvalidRotation; router.NewBadRequestError would flatten that away, and
	// a route calling Save has no rule layer to translate for it.
	sm.app.OnRecordUpdate().BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Collection().Name != sm.options.CACollectionName {
			return e.Next()
		}

		// pb-nebula's own writes are exempt for the usual reason, and here it is
		// load-bearing rather than defensive: rotatePrepare saves a record whose
		// next_certificate it has just changed, which is exactly what the
		// "managed by pb-nebula" guard below refuses from anyone else.
		if sm.isInternalSave(e.Record) {
			return e.Next()
		}

		if err := sm.checkCARotation(e.Record, e.Record.Original()); err != nil {
			return err
		}
		return e.Next()
	})

	// Rotation execution
	sm.app.OnRecordAfterUpdateSuccess().BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Collection().Name != sm.options.CACollectionName {
			return e.Next()
		}

		// CRITICAL, and not optional: the CA CREATE hook below calls
		// saveInternal on an already-persisted record, which fires an update
		// event. Without this guard, creating a CA would enter the rotation
		// path. It is also what keeps the generation mutex from deadlocking
		// against itself, since a re-fired hook returns before reaching Lock.
		if sm.isInternalSave(e.Record) {
			return e.Next()
		}

		if !sm.shouldHandleEvent(sm.options.CACollectionName, types.EventTypeCARotate) {
			return e.Next()
		}

		// Key on the TRANSITION, not the value. This hook runs after the
		// commit, so a crash between the two leaves `rotate` durably set --
		// and without this check the next unrelated CA edit would fire a
		// rotation nobody asked for. Same reason the network CIDR check
		// compares against Original().
		orig := e.Record.Original()
		verb := e.Record.GetString("rotate")
		if verb == "" || (orig != nil && orig.GetString("rotate") == verb) {
			return e.Next()
		}

		sm.generation.Lock()
		defer sm.generation.Unlock()

		if err := sm.rotateCA(e.Record, verb); err != nil {
			sm.logger.Error("CA rotation (%s) failed for %s: %v", verb, e.Record.GetString("name"), err)
		}

		return e.Next()
	})

	// CA creation - generate certificate automatically
	sm.app.OnRecordAfterCreateSuccess().BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Collection().Name != sm.options.CACollectionName {
			return e.Next()
		}

		// Skip if certificate already exists
		if e.Record.GetString("certificate") != "" {
			return e.Next()
		}

		sm.logger.Cert("Generating CA certificate for %s...", e.Record.GetString("name"))

		// Generate CA certificate
		if err := sm.generateCA(e.Record); err != nil {
			sm.logger.Error("Failed to generate CA certificate: %v", err)
			return fmt.Errorf("failed to generate CA certificate: %w", err)
		}

		if err := sm.saveInternal(e.Record); err != nil {
			return fmt.Errorf("failed to save CA record: %w", err)
		}

		sm.logger.Success("Generated CA certificate for %s", e.Record.GetString("name"))

		return e.Next()
	})
}

// setupNetworkHooks registers hooks for network lifecycle and validation.
//
// NETWORK EVENT HANDLING:
// - Validation: Validate CIDR format before creation/update
// - Updates: Regenerate configs for all hosts in network (only if CIDR changes)
func (sm *Manager) setupNetworkHooks() {
	// Network validation - validate CIDR before creation/update
	sm.app.OnRecordCreateRequest().BindFunc(func(e *core.RecordRequestEvent) error {
		if e.Collection.Name != sm.options.NetworkCollectionName {
			return e.Next()
		}

		if err := sm.validateNetworkRecord(e.Record); err != nil {
			return badRequest(err)
		}

		return e.Next()
	})

	sm.app.OnRecordUpdateRequest().BindFunc(func(e *core.RecordRequestEvent) error {
		if e.Collection.Name != sm.options.NetworkCollectionName {
			return e.Next()
		}

		if err := sm.validateNetworkRecord(e.Record); err != nil {
			return badRequest(err)
		}

		return e.Next()
	})

	// Network updates - regenerate all host configs ONLY if the CIDR changed.
	// Other fields like name/description don't affect host configs.
	sm.app.OnRecordAfterUpdateSuccess().BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Collection().Name != sm.options.NetworkCollectionName {
			return e.Next()
		}

		if !sm.shouldHandleEvent(sm.options.NetworkCollectionName, types.EventTypeNetworkUpdate) {
			return e.Next()
		}

		orig := e.Record.Original()
		if orig != nil && orig.GetString("cidr_range") == e.Record.GetString("cidr_range") {
			return e.Next()
		}

		sm.generation.Lock()
		defer sm.generation.Unlock()

		sm.logger.Info("Network CIDR changed for %s, regenerating host configs...", e.Record.GetString("name"))
		sm.regenerateNetworkHostConfigs(e.Record.Id, "")

		// A new CIDR changes the mask every host certificate should carry, and
		// regenerating configs re-signs nothing. Say so rather than leaving the
		// fleet quietly unable to route.
		sm.AuditHostCertNetworkMasks(e.Record.Id)

		return e.Next()
	})
}

// certFields are the host fields signed INTO the certificate. Changing one is
// completely inert until a new certificate is issued, so they cost a re-sign.
//
// unsafe_networks is the one that surprises people: Nebula authorizes routing
// on the certificate, not on config, so a gateway whose cert omits a prefix
// silently refuses to route it and drops the packet before any firewall rule
// runs.
var certFields = []string{
	"hostname",
	"overlay_ip",
	"groups",
	"unsafe_networks",
	// A device-held key arriving. It changes only from empty (device_keys.go),
	// so this signs the host's first certificate and never re-signs.
	"public_key",
}

// configFields are the host fields that appear only in config_yaml, and can be
// re-rendered without touching the certificate.
//
// EVERY FAN-OUT FIELD NEEDS AN ENTRY HERE TOO. regenerateNetworkHostConfigs
// deliberately excludes the record that changed, so a field listed only in the
// fan-out rules updates every host in the network EXCEPT the one that was
// edited. That shipped once for is_relay: clearing the flag left am_relay: true
// in the host's own config, so it kept relaying for peers that had already
// dropped it.
var configFields = []string{
	"is_lighthouse",
	"is_relay",
	"public_host_port",
	// The rest of a lighthouse's static_host_map entry. Every peer carries it,
	// so it has a fan-out entry too -- and this config-tier entry is the half
	// that keeps the edited host's OWN config in step, which is the mistake
	// is_relay shipped with.
	"additional_host_ports",
	"firewall_outbound",
	"firewall_inbound",
	"mtu",
	"tun_device",
	// The consumer half of gateway routing. No peer embeds another host's
	// routes, so this one has no fan-out entry.
	"unsafe_routes",
	// Underlay preference: local to this host, so no fan-out either.
	"preferred_ranges",
	// What this host reports about itself and which of its own addresses it
	// reports. Both reach peers at RUNTIME, over the mesh, rather than through
	// a peer's config file -- so neither has a fan-out entry, for the same
	// reason preferred_ranges does not.
	"advertise_addrs",
	"local_allow_list",
}

// changedFields returns the names of the fields that differ between the stored
// record and the incoming one.
//
// WHY A TABLE AND NOT FIFTEEN HAND-WRITTEN COMPARISONS:
// The tiers are the thing a new field has to be slotted into, and the failure
// mode of getting it wrong is silence -- a field that never triggers
// regeneration, or triggers an expensive re-sign it does not need. Two lists
// make "add a field, pick a tier" a single edit that cannot be half-done, and
// make the tiers readable as data instead of reconstructed from a wall of ifs.
//
// Comparison goes through GetString for every field regardless of its declared
// type. PocketBase renders a bool as "true"/"false" and an int as its decimal
// form, which is uniform and exact enough for "did this change" -- and it is
// what the string-typed fields were already compared with.
//
// PARAMETERS:
//   - orig: the stored record (never nil; callers check)
//   - record: the incoming record
//   - fields: the tier to check
//
// RETURNS:
// - the names that differ, in table order, or nil
//
// SIDE EFFECTS: None (pure).
func changedFields(orig, record *core.Record, fields []string) []string {
	var changed []string
	for _, field := range fields {
		if orig.GetString(field) != record.GetString(field) {
			changed = append(changed, field)
		}
	}
	return changed
}

// setupHostHooks registers hooks for host lifecycle, validation, and certificate/config generation.
//
// HOST EVENT HANDLING:
// - Creation: Generate certificate and config automatically after record is saved
// - Validation: Validate IP, lighthouse requirements before creation/update
// - Updates: Regenerate certificate or config when meaningful fields change
// - Deletion: Regenerate peer configs when an active lighthouse is removed
//
// REGENERATION TIERS:
//   - Certificate (expensive): hostname, overlay_ip, groups, validity_years —
//     these are embedded in the certificate itself
//   - Config only (cheap): is_lighthouse, public_host_port, firewall rules
//   - Peer fan-out: lighthouse-relevant changes (is_lighthouse, active,
//     public_host_port, overlay_ip on a lighthouse) regenerate every other
//     host's config in the network, since peers embed lighthouse data
//
// RECURSION PREVENTION:
// - Skip update processing if triggered by our own save during creation
// - Fan-out saves only touch config_yaml, which never triggers regeneration
func (sm *Manager) setupHostHooks() {
	// A host is born active.
	//
	// PocketBase bools have no schema-level default, so a create that omits
	// `active` lands as false -- and every host minted through the API omits it,
	// because nothing in the payload suggests it is required. That was nearly
	// harmless while `active` only gated getLighthouses: a non-lighthouse host
	// worked fine with the flag clear. It stopped being harmless when `active`
	// started driving pki.blocklist, because a freshly issued certificate would
	// then be blocklisted by every peer from the moment it was created.
	//
	// Forced rather than defaulted-if-absent for the reason PocketBase makes
	// unavoidable: by the time a hook sees the record, "field omitted" and
	// "explicitly false" are indistinguishable. Creating a host that is already
	// revoked is not a meaningful operation anyway -- deactivation is an update.
	sm.app.OnRecordCreate().BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Collection().Name != sm.options.HostCollectionName {
			return e.Next()
		}
		e.Record.Set("active", true)
		// Device-key invariants (device_keys.go), at the model layer so an
		// app.Save() from a consumer's route is held to them too.
		if err := checkHostCreate(e.Record); err != nil {
			return err
		}
		return e.Next()
	})

	// Host validation - validate IP, lighthouse requirements, and groups format
	sm.app.OnRecordCreateRequest().BindFunc(func(e *core.RecordRequestEvent) error {
		if e.Collection.Name != sm.options.HostCollectionName {
			return e.Next()
		}

		if err := sm.validateHostRecord(e.Record); err != nil {
			return badRequest(err)
		}

		return e.Next()
	})

	sm.app.OnRecordUpdateRequest().BindFunc(func(e *core.RecordRequestEvent) error {
		if e.Collection.Name != sm.options.HostCollectionName {
			return e.Next()
		}

		if err := sm.validateHostRecord(e.Record); err != nil {
			return badRequest(err)
		}
		if err := checkHostRenew(e.Record, e.Record.Original()); err != nil {
			return badRequest(err)
		}
		if err := sm.checkRevocation(e.Record, e.Record.Original()); err != nil {
			return badRequest(err)
		}

		return e.Next()
	})

	// The renew refusal again, at the MODEL layer, for the reason the CA
	// rotation check is bound there too: the request hook above fires only for
	// the record API, and a consumer setting renew from its own route calls
	// app.Save(). This returns the RAW error so a Go caller can errors.Is it
	// against ErrHostInactive.
	//
	// No isInternalSave guard, unlike the CA hook: every internal host save
	// either leaves renew alone or has just reset it to false, so none of them
	// can present the false -> true transition this refuses.
	sm.app.OnRecordUpdate().BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Collection().Name != sm.options.HostCollectionName {
			return e.Next()
		}
		if err := checkHostRenew(e.Record, e.Record.Original()); err != nil {
			return err
		}
		if err := sm.checkHostUpdate(e.App, e.Record); err != nil {
			return err
		}
		// An internal save stores what this save's own request already passed.
		if !sm.isInternalSave(e.Record) {
			if err := sm.checkRevocation(e.Record, e.Record.Original()); err != nil {
				return err
			}
		}
		return e.Next()
	})

	// Host creation - generate certificate and config
	sm.app.OnRecordAfterCreateSuccess().BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Collection().Name != sm.options.HostCollectionName {
			return e.Next()
		}

		// Skip if certificate already exists
		if e.Record.GetString("certificate") != "" {
			return e.Next()
		}

		// A device-held key that has not arrived yet: nothing to sign. The
		// certificate is signed when public_key is set (it is a cert field).
		if waitingForDeviceKey(e.Record) {
			sm.logger.Info("Host %s is waiting for its device to send a public key", e.Record.GetString("hostname"))
			return e.Next()
		}

		sm.generation.Lock()
		defer sm.generation.Unlock()

		sm.logger.Cert("Generating certificate and config for host %s...", e.Record.GetString("hostname"))

		// Generate host certificate and config. Nothing is replaced yet, so
		// retire and revoke are the same here.
		if err := sm.generateHostCertAndConfig(e.Record, retire); err != nil {
			sm.logger.Error("Failed to generate host certificate/config: %v", err)
			return fmt.Errorf("failed to generate host certificate/config: %w", err)
		}

		if err := sm.saveInternal(e.Record); err != nil {
			return fmt.Errorf("failed to save host record: %w", err)
		}

		sm.logger.Success("Generated certificate and config for host %s", e.Record.GetString("hostname"))

		// A new active lighthouse or relay changes what every peer renders:
		// lighthouses land in static_host_map and the lighthouse section,
		// relays in the relay section
		if (e.Record.GetBool("is_lighthouse") || e.Record.GetBool("is_relay")) && e.Record.GetBool("active") {
			sm.logger.Config("New lighthouse/relay %s, regenerating peer configs...", e.Record.GetString("hostname"))
			sm.regenerateNetworkHostConfigs(e.Record.GetString("network_id"), e.Record.Id)
		}

		return e.Next()
	})

	// Host updates - regenerate certificate OR config depending on what changed
	sm.app.OnRecordAfterUpdateSuccess().BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Collection().Name != sm.options.HostCollectionName {
			return e.Next()
		}

		// CRITICAL: Skip events from our own saves. Original() in a re-fired
		// hook still holds the pre-request snapshot, so re-running the diff
		// checks below would loop forever (see RECURSION PREVENTION on Manager).
		if sm.isInternalSave(e.Record) {
			return e.Next()
		}

		// Serialize against the renewal cron. MUST come after isInternalSave:
		// a re-fired hook returns above and so never reaches this Lock, which
		// is what keeps a non-reentrant mutex from deadlocking on itself.
		sm.generation.Lock()
		defer sm.generation.Unlock()

		orig := e.Record.Original()

		// CRITICAL: Skip if certificate was JUST generated (prevents recursion during creation)
		// Only skip if: certificate went from empty -> populated (initial generation)
		if orig != nil &&
			orig.GetString("certificate") == "" &&
			e.Record.GetString("certificate") != "" {
			sm.logger.Info("Skipping regeneration for %s (initial certificate generation)", e.Record.GetString("hostname"))
			return e.Next()
		}

		// Check if event should be handled by user-defined filter
		if !sm.shouldHandleEvent(sm.options.HostCollectionName, types.EventTypeHostUpdate) {
			return e.Next()
		}

		needsCertRegeneration := false
		needsConfigRegeneration := false
		needsPeerFanOut := false
		needsCAFanOut := false
		needsRenewReset := false

		if orig != nil {
			// CERTIFICATE tier (expensive): these are signed into the cert, so
			// nothing cheaper than a re-issue makes an edit take effect.
			if changed := changedFields(orig, e.Record, certFields); len(changed) > 0 {
				sm.logger.Info("Certificate field(s) %s changed for host %s, regenerating certificate",
					strings.Join(changed, ", "), e.Record.GetString("hostname"))
				needsCertRegeneration = true
			}

			// validity_years is not in the table because it is not a plain
			// diff: clearing it to 0 means "use the configured default", which
			// is a request to keep the current lifetime, not to re-issue with
			// a zero-year certificate.
			if orig.GetInt("validity_years") != e.Record.GetInt("validity_years") && e.Record.GetInt("validity_years") > 0 {
				sm.logger.Info("Validity years changed for host %s, regenerating certificate", e.Record.GetString("hostname"))
				needsCertRegeneration = true
			}

			// Action field: force an immediate re-issue regardless of how much
			// lifetime is left. Keyed on the false -> true transition, and
			// reset below so the flag never stays set. This is the manual lever
			// the platform and the Admin UI both use, and it needs no new Go
			// API or HTTP route to expose.
			if !orig.GetBool("renew") && e.Record.GetBool("renew") &&
				sm.shouldHandleEvent(sm.options.HostCollectionName, types.EventTypeHostRenew) {
				sm.logger.Cert("Renewal requested for host %s, regenerating certificate", e.Record.GetString("hostname"))
				needsCertRegeneration = true
			}
			// Reset unconditionally: a renew that was skipped by the event
			// filter should not stay pending forever either.
			if e.Record.GetBool("renew") {
				e.Record.Set("renew", false)
				needsRenewReset = true
			}

			// CONFIG tier (cheap): rendered into config_yaml and nowhere else.
			// Skipped when a certificate is already being re-issued, since that
			// regenerates the config anyway.
			if !needsCertRegeneration {
				if changed := changedFields(orig, e.Record, configFields); len(changed) > 0 {
					sm.logger.Info("Config field(s) %s changed for host %s, regenerating config",
						strings.Join(changed, ", "), e.Record.GetString("hostname"))
					needsConfigRegeneration = true
				}
			}

			// Deactivating a host revokes its certificate, and revocation in
			// Nebula lives in every OTHER host's pki.blocklist -- so an active
			// flip on ANY host, lighthouse or not, makes every peer config in the
			// network stale. This used to fan out only for lighthouses, which is
			// why active was a flag that removed a host from lighthouse lists and
			// otherwise did nothing: the certificate stayed trusted until expiry.
			// The host's own config is regenerated too, because the fan-out
			// deliberately excludes the record that changed.
			// The blocklist is scoped to the CA, because that is where Nebula's
			// trust boundary is -- so an active flip makes every config under
			// the CA stale, not just this network's. needsPeerFanOut stays set
			// so the guards below read the same; needsCAFanOut only widens
			// which hosts the fan-out reaches.
			if orig.GetBool("active") != e.Record.GetBool("active") {
				sm.logger.Info("Active flag changed for host %s, refreshing revocation blocklist across the CA", e.Record.GetString("hostname"))
				needsConfigRegeneration = true
				needsPeerFanOut = true
				needsCAFanOut = true
			}

			// Reactivation needs a NEW certificate, not just a config refresh.
			// A deactivated host is skipped by the CA rotation re-sign sweep on
			// purpose (re-signing it would change the fingerprint its peers
			// blocklist), so a host parked across a rotation comes back holding
			// a certificate signed by a CA that may since have been retired --
			// off the blocklist, looking healthy in the Admin UI, and able to
			// handshake with nobody. Its certificate may also simply have
			// expired while it was parked. Either way, re-issue.
			if !orig.GetBool("active") && e.Record.GetBool("active") {
				sm.logger.Info("Host %s reactivated, regenerating certificate", e.Record.GetString("hostname"))
				needsCertRegeneration = true
			}

			// Check if peer configs are now stale. Peers embed this host's
			// lighthouse data (overlay_ip -> its address list) in their own
			// configs, so changes to a lighthouse must fan out.
			//
			// additional_host_ports belongs here for exactly the reason
			// public_host_port does: both halves of the address list are
			// copied verbatim into every peer's static_host_map, so dropping
			// one leaves peers dialling an address this host no longer has.
			if orig.GetBool("is_lighthouse") || e.Record.GetBool("is_lighthouse") {
				if orig.GetBool("is_lighthouse") != e.Record.GetBool("is_lighthouse") ||
					orig.GetBool("active") != e.Record.GetBool("active") ||
					orig.GetString("public_host_port") != e.Record.GetString("public_host_port") ||
					orig.GetString("additional_host_ports") != e.Record.GetString("additional_host_ports") ||
					orig.GetString("overlay_ip") != e.Record.GetString("overlay_ip") {
					needsPeerFanOut = true
				}
			}

			// Same shape for relays: peers list this host's overlay_ip in their
			// relay section, so becoming or ceasing to be a relay -- or moving
			// -- makes every peer config in the network stale. public_host_port
			// is absent here on purpose: unlike a lighthouse, a relay's address
			// is not embedded in peer configs, only its overlay IP is.
			if orig.GetBool("is_relay") || e.Record.GetBool("is_relay") {
				if orig.GetBool("is_relay") != e.Record.GetBool("is_relay") ||
					orig.GetBool("active") != e.Record.GetBool("active") ||
					orig.GetString("overlay_ip") != e.Record.GetString("overlay_ip") {
					needsPeerFanOut = true
				}
			}
		} else {
			// If we don't have original data, regenerate cert to be safe
			sm.logger.Info("No original data available for host %s, regenerating certificate", e.Record.GetString("hostname"))
			needsCertRegeneration = true
		}

		// An INACTIVE host is never re-signed, whatever asked for it -- the same
		// rule the renewal and rotation sweeps follow. It is revoked, so every
		// certificate it holds or held is on every peer's blocklist, and a new
		// one would be revoked from the start: a fingerprint in every config
		// under the CA, for nothing.
		//
		// Keyed on the state this save LEAVES, not the one it found, so a single
		// save that deactivates a host and edits a certificate field revokes the
		// certificate the device holds and issues nothing.
		//
		// renew never gets this far (checkHostRenew refuses it before the
		// write); this catches the certificate-tier fields and validity_years.
		// Those edits are kept, not refused -- renaming a decommissioned host
		// or freeing its overlay IP is legitimate -- and take effect when the
		// host is reactivated, since reactivation re-issues from the record as
		// it then stands. Downgraded to a config refresh so a config-tier field
		// changed in the same save, which the tier check above skipped while a
		// re-sign was pending, is still rendered.
		if needsCertRegeneration && !e.Record.GetBool("active") {
			sm.logger.Warning("Host %s is inactive: not re-issuing its certificate, which its peers blocklist by fingerprint. The change is stored and takes effect on reactivation.",
				e.Record.GetString("hostname"))
			needsCertRegeneration = false
			needsConfigRegeneration = true
		}

		// Every re-issue this hook makes was asked for -- a certificate field,
		// validity_years, renew, reactivation -- so it REVOKES the certificate
		// it replaces, and the ones retired before it. Without that, a host
		// taken out of a group keeps the group for as long as its device keeps
		// the old config, and reactivating a host that was deactivated after a
		// leak takes the leaked certificate off every blocklist.
		//
		// The cost is availability: the host is cut off from each peer that
		// redeploys before it fetches its own new config. That is what the
		// change asked for. The sweeps retire instead (see replacement).
		//
		// The revocation lives in every other config under the CA, so fan out
		// as far as an active flip does.
		if needsCertRegeneration {
			needsPeerFanOut = true
			needsCAFanOut = true
		}

		if !needsCertRegeneration && !needsConfigRegeneration && !needsPeerFanOut {
			// A renew flag that produced no regeneration still has to be cleared,
			// or it stays set and fires again on the next unrelated edit.
			if needsRenewReset {
				if err := sm.saveInternal(e.Record); err != nil {
					sm.logger.Warning("Failed to reset renew flag for host %s: %v", e.Record.Id, err)
				}
				return e.Next()
			}
			sm.logger.Info("No meaningful changes detected for host %s, skipping regeneration", e.Record.GetString("hostname"))
			return e.Next()
		}

		// Regenerate certificate (which also regenerates config)
		if needsCertRegeneration {
			sm.logger.Cert("Regenerating certificate and config for host %s...", e.Record.GetString("hostname"))

			if err := sm.generateHostCertAndConfig(e.Record, revoke); err != nil {
				sm.logger.Error("Failed to regenerate certificate for host %s: %v", e.Record.Id, err)
				return e.Next()
			}

			if err := sm.saveInternal(e.Record); err != nil {
				sm.logger.Warning("Failed to save host %s: %v", e.Record.Id, err)
			}

			sm.logger.Success("Regenerated certificate and config for host %s", e.Record.GetString("hostname"))
		} else if needsConfigRegeneration {
			// Only regenerate config (cheaper operation)
			sm.logger.Config("Regenerating config for host %s...", e.Record.GetString("hostname"))

			if err := sm.generateHostConfig(e.Record); err != nil {
				// Not a return: the peers below still have to hear of a
				// revocation when this host's own config cannot be rendered.
				sm.logger.Error("Failed to regenerate config for host %s: %v", e.Record.Id, err)
			} else if err := sm.saveInternal(e.Record); err != nil {
				sm.logger.Error("Failed to save host %s: %v", e.Record.Id, err)
			} else {
				sm.logger.Success("Regenerated config for host %s", e.Record.GetString("hostname"))
			}
		}

		// Fan out to peers AFTER this host's own regeneration so peers see
		// the host's final state (e.g. updated overlay_ip)
		if needsCAFanOut {
			sm.logger.Config("Revocation changed for host %s, regenerating every config under its CA...", e.Record.GetString("hostname"))
			sm.regenerateCAHostConfigs(e.Record.GetString("network_id"), e.Record.Id)
		} else if needsPeerFanOut {
			sm.logger.Config("Peer-visible settings changed for host %s, regenerating peer configs...", e.Record.GetString("hostname"))
			sm.regenerateNetworkHostConfigs(e.Record.GetString("network_id"), e.Record.Id)
		}

		return e.Next()
	})

	// Host deletion - removing an active lighthouse leaves stale entries in
	// peer static_host_maps, so regenerate them
	sm.app.OnRecordAfterDeleteSuccess().BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Collection().Name != sm.options.HostCollectionName {
			return e.Next()
		}

		if !sm.shouldHandleEvent(sm.options.HostCollectionName, types.EventTypeHostDelete) {
			return e.Next()
		}

		sm.generation.Lock()
		defer sm.generation.Unlock()

		if (e.Record.GetBool("is_lighthouse") || e.Record.GetBool("is_relay")) && e.Record.GetBool("active") {
			sm.logger.Config("Lighthouse/relay %s deleted, regenerating peer configs...", e.Record.GetString("hostname"))
			sm.regenerateNetworkHostConfigs(e.Record.GetString("network_id"), e.Record.Id)
		}

		return e.Next()
	})
}

// checkHostRenew refuses a renew request on a host that this save leaves
// inactive.
//
// WHY REFUSE RATHER THAN SKIP:
// renew has one purpose, re-issuing the certificate, and on an inactive host
// that is exactly what must not happen (see the inactive-host gate in the
// update hook). Skipping it and clearing the flag would answer the request with
// a 200 and do nothing, leaving the admin to work out why the certificate did
// not change. A refusal reaches them with the reason and the way forward, which
// is reactivation -- it re-issues by itself.
//
// Keyed on the false -> true transition against original, the same edge the
// update hook acts on, so the two agree on which saves are a renew request. A
// level check would also refuse a save that merely carried a renew left set by
// a failed regeneration -- including the deactivation that is the reason the
// host is inactive at all.
//
// PARAMETERS:
//   - record: the host as this save will store it
//   - original: the host as last read (Record.Original())
//
// RETURNS:
// - an error wrapping ErrHostInactive, or nil
//
// SIDE EFFECTS: None (pure).
func checkHostRenew(record, original *core.Record) error {
	if !record.GetBool("renew") || record.GetBool("active") {
		return nil
	}
	if original != nil && original.GetBool("renew") {
		return nil
	}
	return fmt.Errorf("%w: %s is inactive, so its certificates are revoked by fingerprint in every peer's pki.blocklist, "+
		"and a renewed one would be revoked too; "+
		"reactivate the host instead, which issues a new certificate",
		types.ErrHostInactive, record.GetString("hostname"))
}

// checkRevocation refuses a save that revokes a certificate its peers could not
// be told about: the blocklist cannot be read, or it is full.
//
// The peers' configs are rendered after the save commits, where a failure can
// only be logged. The save would answer 200 for a host that every peer still
// accepts, so the two causes that can be known in advance are checked here.
//
// RETURNS:
// - an error wrapping ErrBlocklistFull, the read error, or nil
func (sm *Manager) checkRevocation(record, original *core.Record) error {
	if original == nil || !revokes(record, original) {
		return nil
	}
	network, err := sm.app.FindRecordById(sm.options.NetworkCollectionName, record.GetString("network_id"))
	if err != nil {
		return fmt.Errorf("%w: %v", types.ErrNetworkNotFound, err)
	}
	blocklist, err := sm.getBlocklist(network.GetString("ca_id"))
	if err != nil {
		return fmt.Errorf("cannot read the revocation blocklist, so nothing was changed: %w", err)
	}
	return blocklistRoom(len(blocklist))
}

// blocklistRoom refuses one more revocation once a CA has maxBlocklistEntries.
func blocklistRoom(entries int) error {
	if entries < maxBlocklistEntries {
		return nil
	}
	return fmt.Errorf("%w: this CA has %d revoked certificates that are still valid, and a host config has room for %d; "+
		"rotate the CA, which clears the list when it finishes",
		types.ErrBlocklistFull, entries, maxBlocklistEntries)
}

// revokes reports whether a save adds to the blocklist: it deactivates a host
// that holds a certificate, or re-issues the certificate of an active one.
// Reactivation adds nothing, because the host's certificates are listed already.
func revokes(record, original *core.Record) bool {
	if !original.GetBool("active") || original.GetString("certificate") == "" {
		return false
	}
	return !record.GetBool("active") ||
		len(changedFields(original, record, certFields)) > 0 ||
		(record.GetInt("validity_years") > 0 && record.GetInt("validity_years") != original.GetInt("validity_years")) ||
		(record.GetBool("renew") && !original.GetBool("renew"))
}

// badRequest turns a validation error into a 400 whose message survives the
// trip to the client.
//
// PocketBase flattens a plain error returned from a request hook into a generic
// "Something went wrong while processing your request." -- which throws away
// the entire point of writing a message. It is worth the wrapper here for the
// same reason the CA rotation guards already do it: these errors are the only
// explanation an operator gets for a refused save, and they are written to be
// actionable ("172.16.0.5/24 has host bits set, did you mean 172.16.0.0/24?").
//
// The sentinel is deliberately not preserved through the wrapper. ApiError does
// not wrap, so errors.Is cannot match past this point -- but nothing on the
// far side of a request hook is Go code doing errors.Is. The sentinels stay
// intact inside validateHostRecord and validateNetworkRecord, which is where
// anything in-process reads them.
//
// PARAMETERS:
//   - err: the validation failure
//
// RETURNS:
// - an *router.ApiError carrying err's message, or nil if err is nil
//
// SIDE EFFECTS: None.
func badRequest(err error) error {
	if err == nil {
		return nil
	}
	return router.NewBadRequestError(err.Error(), nil)
}

// validateNetworkRecord validates a network record before create/update.
// Returned errors wrap the sentinel errors from internal/types.
func (sm *Manager) validateNetworkRecord(record *core.Record) error {
	if err := sm.ipamManager.ValidateNetworkCIDR(record.GetString("cidr_range")); err != nil {
		return fmt.Errorf("CIDR validation failed: %w", err)
	}
	return nil
}

// validateHostRecord validates a host record before create/update.
// Checks IP assignment, lighthouse requirements, and groups format.
// Returned errors wrap the sentinel errors from internal/types.
func (sm *Manager) validateHostRecord(record *core.Record) error {
	// Validate IP is well-formed and within the network CIDR
	if err := sm.ipamManager.ValidateHostIP(record.GetString("overlay_ip"), record.GetString("network_id")); err != nil {
		return fmt.Errorf("IP validation failed: %w", err)
	}

	// Validate lighthouse requirements
	if record.GetBool("is_lighthouse") && record.GetString("public_host_port") == "" {
		return types.ErrLighthouseNoPublicIP
	}

	// A relay needs a stable listening port for the same practical reason a
	// lighthouse does. Rejecting here rather than accepting and rendering
	// listen.port 0 keeps this from failing silently: the relay would be
	// advertised to every peer and then be unreachable at the port they try.
	if record.GetBool("is_relay") && record.GetString("public_host_port") == "" {
		return types.ErrRelayNoPublicIP
	}

	// Having a public_host_port is not the same as having a usable one, and the
	// two checks are separate so the presence errors above stay specific to
	// their cause. This one runs for every host, including ordinary ones, and
	// passes an empty value through -- the field is optional for a host that is
	// neither lighthouse nor relay, so existing records keep validating.
	if err := ipam.ValidatePublicHostPort(record.GetString("public_host_port")); err != nil {
		return err
	}

	// Validate groups is valid JSON array
	groupsJSON := record.GetString("groups")
	if groupsJSON != "" && groupsJSON != "null" {
		var groups []string
		if err := json.Unmarshal([]byte(groupsJSON), &groups); err != nil {
			return fmt.Errorf("groups must be a valid JSON array of strings: %w", err)
		}
	}

	// Gateway routing. The two halves are validated independently because they
	// live on different hosts: unsafe_networks is what THIS host may route for
	// (and is signed into its certificate), unsafe_routes is what it sends to
	// other hosts.
	hostModel := &types.HostRecord{
		UnsafeNetworks: record.GetString("unsafe_networks"),
		UnsafeRoutes:   record.GetString("unsafe_routes"),
	}

	unsafeNetworks, err := hostModel.GetUnsafeNetworks()
	if err != nil {
		return fmt.Errorf("%w: unsafe_networks must be a JSON array of CIDR strings: %v",
			types.ErrInvalidUnsafeNetwork, err)
	}
	if err := sm.ipamManager.ValidateUnsafeNetworks(unsafeNetworks, record.GetString("network_id")); err != nil {
		return err
	}

	unsafeRoutes, err := hostModel.GetUnsafeRoutes()
	if err != nil {
		return fmt.Errorf("%w: unsafe_routes must be a JSON array of {route, via} objects: %v",
			types.ErrInvalidUnsafeRoute, err)
	}
	if err := sm.ipamManager.ValidateUnsafeRoutes(unsafeRoutes, record.GetString("network_id")); err != nil {
		return err
	}

	// Underlay preference. Purely local to this host -- no peer, network or
	// certificate is involved -- so it is validated on its own.
	hostModel.PreferredRanges = record.GetString("preferred_ranges")
	preferredRanges, err := hostModel.GetPreferredRanges()
	if err != nil {
		return fmt.Errorf("%w: preferred_ranges must be a JSON array of CIDR strings: %v",
			types.ErrInvalidPreferredRange, err)
	}
	if err := ipam.ValidatePreferredRanges(preferredRanges); err != nil {
		return err
	}

	// The rest of this host's static_host_map entry. Validated with the same
	// rules as public_host_port because peers carry both halves verbatim: a
	// malformed entry is advertised to the whole network and reachable from
	// none of it. Port 0 is refused here -- a peer cannot dial it.
	hostModel.AdditionalHostPorts = record.GetString("additional_host_ports")
	additionalHostPorts, err := hostModel.GetAdditionalHostPorts()
	if err != nil {
		return fmt.Errorf("%w: additional_host_ports must be a JSON array of HOST:PORT strings: %v",
			types.ErrInvalidHostPort, err)
	}
	if err := ipam.ValidateAdditionalHostPorts(additionalHostPorts); err != nil {
		return err
	}

	// What this host REPORTS about itself. Port 0 IS allowed here, and means
	// "use the real listening port" -- the case that makes the setting usable
	// on a host with listen.port 0.
	hostModel.AdvertiseAddrs = record.GetString("advertise_addrs")
	advertiseAddrs, err := hostModel.GetAdvertiseAddrs()
	if err != nil {
		return fmt.Errorf("%w: advertise_addrs must be a JSON array of \"ip:port\" strings: %v",
			types.ErrInvalidHostPort, err)
	}
	if err := ipam.ValidateAdvertiseAddrs(advertiseAddrs); err != nil {
		return err
	}

	// Which of this host's own addresses it advertises. Nebula REFUSES TO
	// START on a malformed allow list rather than skipping the entry, so
	// rejecting on write is the difference between a 400 and an edge that
	// never comes back up after its next restart.
	hostModel.LocalAllowList = record.GetString("local_allow_list")
	localAllowList, err := hostModel.GetLocalAllowList()
	if err != nil {
		return fmt.Errorf("%w: local_allow_list must be a JSON object: %v",
			types.ErrInvalidAllowList, err)
	}
	if err := ipam.ValidateLocalAllowList(localAllowList); err != nil {
		return err
	}

	// Advisory only: the gateway's certificate may legitimately be updated after
	// the route is added, so this never blocks the write
	sm.warnOnUnroutableUnsafeRoutes(record, unsafeRoutes)

	return nil
}

// regenerateCAHostConfigs regenerates every host config under the CA that owns
// the given network, excluding one record.
//
// This is the reach a revocation needs. pki.blocklist is built per CA, because
// a CA is Nebula's trust boundary and a certificate it signed verifies for
// every host carrying it in pki.ca -- across every pb-nebula network under that
// CA. A fan-out that stopped at the network would leave sibling networks still
// able to verify the host that was just revoked.
//
// Lighthouse and relay changes deliberately do NOT use this: those really are
// per-network, since no host renders another network's lighthouses.
//
// If the CA cannot be resolved the fan-out falls back to the single network.
// That is strictly less than intended, but it is what the code did before the
// blocklist was widened, and a partial regeneration beats none.
//
// PARAMETERS:
//   - networkID: any network under the CA to reach
//   - excludeHostID: the record that triggered this and handles its own config
//
// SIDE EFFECTS: Writes config_yaml on host records.
func (sm *Manager) regenerateCAHostConfigs(networkID, excludeHostID string) {
	network, err := sm.app.FindRecordById(sm.options.NetworkCollectionName, networkID)
	if err != nil {
		sm.logger.Warning("Cannot widen regeneration to the CA for network %s, falling back to that network alone: %v",
			networkID, err)
		sm.regenerateNetworkHostConfigs(networkID, excludeHostID)
		return
	}

	caID := network.GetString("ca_id")
	if caID == "" {
		sm.regenerateNetworkHostConfigs(networkID, excludeHostID)
		return
	}

	networks, err := sm.app.FindAllRecords(sm.options.NetworkCollectionName, dbx.HashExp{"ca_id": caID})
	if err != nil {
		sm.logger.Warning("Cannot list networks for CA %s, falling back to network %s alone: %v",
			caID, networkID, err)
		sm.regenerateNetworkHostConfigs(networkID, excludeHostID)
		return
	}

	for _, n := range networks {
		sm.regenerateNetworkHostConfigs(n.Id, excludeHostID)
	}
}

// regenerateNetworkHostConfigs regenerates and saves config_yaml for every host
// in a network, optionally excluding one host (the record that triggered the
// fan-out, which handles its own regeneration).
//
// Failures on individual hosts are logged and skipped so one bad record
// doesn't block the rest of the network.
func (sm *Manager) regenerateNetworkHostConfigs(networkID, excludeHostID string) {
	hosts, err := sm.app.FindAllRecords(sm.options.HostCollectionName,
		dbx.HashExp{"network_id": networkID})
	if err != nil {
		sm.logger.Warning("Failed to find hosts in network %s: %v", networkID, err)
		return
	}

	// Loaded once for the whole fan-out: nothing in the loop below changes the
	// lighthouses, relays, blocklist or trust bundle, and rebuilding them per
	// host made a single deactivation in a large network re-parse every
	// inactive certificate once per peer.
	ctx, err := sm.loadNetworkConfigContext(networkID)
	if err != nil {
		sm.logger.Warning("Failed to load network %s for regeneration: %v", networkID, err)
		return
	}

	regenerated := 0
	total := 0
	for _, host := range hosts {
		if host.Id == excludeHostID {
			continue
		}
		total++
		if err := sm.generateHostConfigWith(host, ctx); err != nil {
			sm.logger.Warning("Failed to regenerate config for host %s: %v", host.Id, err)
			continue
		}
		if err := sm.saveInternal(host); err != nil {
			sm.logger.Warning("Failed to save host %s: %v", host.Id, err)
			continue
		}
		regenerated++
	}

	if regenerated < total {
		sm.logger.Error("Regenerated configs for only %d/%d hosts in network %s. The others keep their old config, without any new revocation, until the next regeneration",
			regenerated, total, networkID)
		return
	}
	sm.logger.Success("Regenerated configs for %d/%d hosts in network %s", regenerated, total, networkID)
}

// generateCA generates CA certificate and updates the record.
// The CA private_key is encrypted at rest if Options.EncryptionKey is set.
func (sm *Manager) generateCA(record *core.Record) error {
	name := record.GetString("name")
	validityYears := record.GetInt("validity_years")
	if validityYears == 0 {
		validityYears = sm.options.DefaultCAValidityYears
	}

	result, err := sm.certManager.GenerateCA(name, validityYears)
	if err != nil {
		return fmt.Errorf("%w: %v", types.ErrCertGeneration, err)
	}

	record.Set("certificate", result.CertificatePEM)
	if err := types.EncryptAndSet(record, "private_key", result.PrivateKeyPEM, sm.options.EncryptionKey); err != nil {
		return err
	}
	record.Set("expires_at", result.ExpiresAt)
	record.Set("curve", "CURVE25519")
	if validityYears > 0 {
		record.Set("validity_years", validityYears)
	}

	return nil
}

// generateHostCertAndConfig generates host certificate and config, updating the record.
// The CA private key is decrypted on read; the host private_key is encrypted before
// it is written back to the record.
//
// ORDERING NOTE:
// The host private key is set as plaintext temporarily so generateHostConfig can read
// it via recordToHostModel and embed it into config_yaml. It is encrypted on the
// record afterwards, before the caller saves.
//
// THE CERTIFICATE IT REPLACES:
// is kept on the record, retired or revoked as how says (see replacement). It
// stays valid until it expires whatever we do, so it has to stay where
// getBlocklist can find it. A caller that revokes must also fan out across the
// CA, because the revocation lives in every other host's config.
func (sm *Manager) generateHostCertAndConfig(record *core.Record, how replacement) error {
	// THE SIGNING GUARD for device-held keys. Create, edits, renew,
	// reactivation, the renewal sweep and CA rotation all sign here, so one
	// check covers them: a host waiting for its device's key gets nothing, and
	// that is not an error.
	if waitingForDeviceKey(record) {
		return nil
	}
	deviceKey := record.GetBool("device_key")

	// Get network and CA
	network, err := sm.app.FindRecordById(sm.options.NetworkCollectionName, record.GetString("network_id"))
	if err != nil {
		return fmt.Errorf("%w: %v", types.ErrNetworkNotFound, err)
	}

	ca, err := sm.app.FindRecordById(sm.options.CACollectionName, network.GetString("ca_id"))
	if err != nil {
		return fmt.Errorf("%w: %v", types.ErrCANotFound, err)
	}

	// Decrypt CA private key for signing (no-op if encryption disabled or already plaintext)
	caPrivateKeyPEM, err := types.DecryptField(ca.GetString("private_key"), sm.options.EncryptionKey)
	if err != nil {
		return fmt.Errorf("failed to decrypt CA private key: %w", err)
	}

	// Parse groups from JSON
	var groups []string
	groupsJSON := record.GetString("groups")
	if groupsJSON != "" && groupsJSON != "null" {
		if err := json.Unmarshal([]byte(groupsJSON), &groups); err != nil {
			return fmt.Errorf("failed to parse groups: %w", err)
		}
	}

	// Get validity years
	validityYears := record.GetInt("validity_years")
	if validityYears == 0 {
		validityYears = sm.options.DefaultHostValidityYears
	}

	// Prefixes this host may route for. These are signed INTO the certificate:
	// Nebula authorizes routing on the cert, so a gateway whose cert omits a
	// prefix silently refuses to route it.
	unsafeNetworks, err := sm.parseUnsafeNetworks(record)
	if err != nil {
		return err
	}

	// A device-held key is re-signed every time, so it never changes. Empty:
	// GenerateHostCert makes a new pair, as it always has.
	devicePublicKey := ""
	if deviceKey {
		devicePublicKey = record.GetString("public_key")
	}

	// Generate host certificate (expiry is clamped to the CA cert's NotAfter)
	certResult, err := sm.certManager.GenerateHostCert(cert.HostCertParams{
		Hostname:      record.GetString("hostname"),
		OverlayIP:     record.GetString("overlay_ip"),
		Groups:        groups,
		ValidityYears: validityYears,
		// The mask Nebula builds the host's overlay route from. Sourced from
		// the network record on every signing rather than stored on the host,
		// so a corrected CIDR reaches a host the next time it is re-signed.
		NetworkCIDR:     network.GetString("cidr_range"),
		UnsafeNetworks:  unsafeNetworks,
		CACertPEM:       ca.GetString("certificate"),
		CAPrivateKeyPEM: caPrivateKeyPEM,
		PublicKeyPEM:    devicePublicKey,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", types.ErrCertGeneration, err)
	}

	// Keep the certificate being replaced before it is overwritten.
	//
	// Unless nothing is being replaced. A device-held key is re-signed, not
	// regenerated, and a signature is deterministic, so re-signing inside the
	// same second as the last issue produces a byte-identical certificate.
	// "Replacing" it with itself would put the host's current certificate on
	// every blocklist (renew revokes what it replaces).
	if certResult.CertificatePEM != record.GetString("certificate") {
		replaceCertificate(record, how, trustedCAs(caBundle(ca)), time.Now())
	}

	// Store certificate and CA cert (denormalized).
	// Set private_key as plaintext temporarily so generateHostConfig can embed it
	// into config_yaml; we encrypt it on the record at the end of this function.
	record.Set("certificate", certResult.CertificatePEM)
	record.Set("private_key", certResult.PrivateKeyPEM)
	record.Set("ca_certificate", ca.GetString("certificate"))
	record.Set("expires_at", certResult.ExpiresAt)
	if validityYears > 0 {
		record.Set("validity_years", validityYears)
	}

	// Generate config (reads plaintext private_key from in-memory record)
	if err := sm.generateHostConfig(record); err != nil {
		return err
	}

	// Nothing to encrypt: the device has the private key. Encrypting an empty
	// string would store a ciphertext that looks like one.
	if deviceKey {
		return nil
	}

	// Encrypt private_key for at-rest storage
	if err := types.EncryptAndSet(record, "private_key", certResult.PrivateKeyPEM, sm.options.EncryptionKey); err != nil {
		return err
	}

	return nil
}

// generateHostConfig generates Nebula config for a host and updates the record.
func (sm *Manager) generateHostConfig(record *core.Record) error {
	ctx, err := sm.loadNetworkConfigContext(record.GetString("network_id"))
	if err != nil {
		return err
	}
	return sm.generateHostConfigWith(record, ctx)
}

// networkConfigContext is the part of a host's config that is not about the
// host at all: the trust bundle, the lighthouses, the relays and the revocation
// list, every one of which is identical for every member of the network.
//
// WHY IT IS A TYPE AND NOT FIVE LOOKUPS PER HOST:
// A fan-out regenerates every host in a network, and each one used to re-run
// the same two record lookups and three queries -- and getBlocklist parses the
// certificate of every inactive host, every time. Deactivating one host in a
// 200-host network meant 200 identical blocklist builds. Nothing inside the
// loop can change any of it: the loop writes config_yaml and nothing else.
//
// Loading it once also turns a missing network from N identical failures into
// one, which is both cheaper and easier to read in a log.
type networkConfigContext struct {
	network     *core.Record
	caBundle    string
	lighthouses []types.LighthouseInfo
	relays      []string
	blocklist   []string
}

// loadNetworkConfigContext gathers everything a network's hosts render in
// common.
//
// PARAMETERS:
//   - networkID: the network to load
//
// RETURNS:
//   - the context, or an error wrapping ErrNetworkNotFound if the network or its
//     peers cannot be read
//
// SIDE EFFECTS: Logging only (reads).
func (sm *Manager) loadNetworkConfigContext(networkID string) (*networkConfigContext, error) {
	network, err := sm.app.FindRecordById(sm.options.NetworkCollectionName, networkID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", types.ErrNetworkNotFound, err)
	}

	ctx := &networkConfigContext{network: network}

	// Trust bundle for pki.ca, read from the CA record on every generation.
	// That is what makes rotation self-healing: any regeneration, for any
	// reason, hands out the CURRENT bundle, so finishing a rotation or
	// recovering a partial one needs no re-signing. A lookup failure is not
	// fatal -- fall back to the denormalized single certificate.
	if ca, err := sm.app.FindRecordById(sm.options.CACollectionName, network.GetString("ca_id")); err == nil {
		ctx.caBundle = caBundle(ca)
	} else {
		sm.logger.Warning("Cannot load CA for network %s, falling back to the host's stored CA certificate: %v",
			network.Id, err)
	}

	// Lighthouses peers discover each other through
	ctx.lighthouses, err = sm.getLighthouses(network.Id)
	if err != nil {
		return nil, fmt.Errorf("failed to get lighthouses: %w", err)
	}

	// Relays a host can route through when it cannot hole-punch to a peer
	ctx.relays, err = sm.getRelays(network.Id)
	if err != nil {
		return nil, fmt.Errorf("failed to get relays: %w", err)
	}

	// Certificate fingerprints this CA's hosts refuse. Nebula has no CRL, so a
	// deactivated host is only actually off the mesh once every peer config
	// carries its fingerprint -- and "every peer" means every host under the
	// CA, not just this network. See getBlocklist.
	ctx.blocklist, err = sm.getBlocklist(network.GetString("ca_id"))
	if err != nil {
		// Fatal, unlike the CA lookup above. A config without its blocklist
		// looks complete and lets every revoked host back in. The config the
		// host already has is the safer one to keep.
		return nil, fmt.Errorf("failed to build revocation blocklist: %w", err)
	}

	return ctx, nil
}

// generateHostConfigWith renders one host's config against an already-loaded
// network context, and updates the record.
func (sm *Manager) generateHostConfigWith(record *core.Record, ctx *networkConfigContext) error {
	// No certificate, no config. A host waiting for its device's key has none,
	// and every peer fan-out reaches it: rendering anyway handed it a config
	// with an empty pki.cert.
	if record.GetString("certificate") == "" {
		record.Set("config_yaml", "")
		return nil
	}

	configYAML, err := sm.configGen.GenerateHostConfig(config.HostConfigInput{
		Host:        sm.recordToHostModel(record),
		Lighthouses: ctx.lighthouses,
		Relays:      ctx.relays,
		Blocklist:   ctx.blocklist,
		CABundle:    ctx.caBundle,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", types.ErrConfigGeneration, err)
	}

	record.Set("config_yaml", configYAML)
	return nil
}

// getBlocklist returns the fingerprints of every certificate under a CA that its
// hosts must refuse, sorted: every certificate a DEACTIVATED host holds or
// held, and every certificate any host was revoked for (blocklistCandidates).
//
// A host's "held" certificates include the ones re-issues replaced, because a
// replaced certificate stays valid until it expires and the device may still
// be presenting it. Listing only the stored certificate meant a host taken out
// of a group kept the group in its old certificate, and reactivating a host
// took the certificate it had been deactivated for off every blocklist. See
// replacement for which re-issues revoke and which only retire.
//
// This is the revocation list. Nebula has no CRL and no OCSP: the only way to
// refuse a certificate it has already signed is pki.blocklist, a list of
// fingerprints carried by every other host and loaded into the CA pool at
// startup and again on SIGHUP. Marking a host inactive used to drop it from
// its peers lighthouse lists and nothing else -- its certificate stayed valid
// until it expired, so a decommissioned device kept its place on the mesh.
//
// SCOPED TO THE CA, NOT THE NETWORK, BECAUSE TRUST IS:
// nebula_networks is a pb-nebula construct -- an IPAM scope, a uniqueness
// scope, and the peer group whose lighthouses and relays each host renders.
// Nebula has no such object. Its trust boundary is the CA: every host under one
// CA carries that CA in pki.ca and will verify anything it signed.
//
// So a blocklist scoped to the network revoked a host from its own peers and
// left it verifiable by every sibling network under the same CA -- which this
// library explicitly supports, one CA serving many networks. Deactivation has
// to reach as far as the signature does, or it is not revocation.
//
// Sorted so an unchanged CA renders a byte-identical config. Without that, map
// iteration order would make every regeneration look like a change.
//
// A host with no certificate yet (mid-creation) is skipped rather than treated
// as an error: there is nothing to revoke.
//
// NOTE the boundary this cannot cross. A DELETED host record takes its
// certificate with it, and a fingerprint absent from the database cannot be
// blocklisted. To take a device off the mesh, DEACTIVATE it; deleting is for
// hosts whose certificate you are content to leave valid until it expires.
//
// PARAMETERS:
//   - caID: the CA whose revoked hosts to collect
//
// RETURNS:
// - sorted fingerprints, empty when nothing is revoked
// - error if the networks or hosts cannot be listed
func (sm *Manager) getBlocklist(caID string) ([]string, error) {
	if caID == "" {
		// A network with no CA cannot have signed anything, so there is
		// nothing to revoke. Not an error: generateHostConfig already tolerates
		// a missing CA by falling back to the stored certificate.
		return nil, nil
	}

	networks, err := sm.app.FindAllRecords(sm.options.NetworkCollectionName,
		dbx.HashExp{"ca_id": caID})
	if err != nil {
		return nil, err
	}
	if len(networks) == 0 {
		return nil, nil
	}

	networkIDs := make([]any, len(networks))
	for i, network := range networks {
		networkIDs[i] = network.Id
	}

	// The CAs a host trusts, so a certificate none of them signed is not
	// listed. Unknown if the CA cannot be read, and then nothing is dropped
	// for its issuer.
	var trusted map[string]bool
	if ca, err := sm.app.FindRecordById(sm.options.CACollectionName, caID); err == nil {
		trusted = trustedCAs(caBundle(ca))
	}

	// Every host, active or not: an active host can carry revoked
	// certificates too. One query, and no SQL over the JSON columns, because
	// a filter that missed a row would drop a revocation without an error.
	records, err := sm.app.FindAllRecords(sm.options.HostCollectionName,
		dbx.In("network_id", networkIDs...))
	if err != nil {
		return nil, err
	}

	now := time.Now()
	var fingerprints []string
	for _, record := range records {
		for _, certPEM := range blocklistCandidates(record) {
			// Drop what Nebula refuses already: an expired certificate, or
			// one whose CA has left the bundle. Without this the list only
			// ever grows, and it is limited (maxBlocklistEntries).
			// Validity is read from the certificate, not from expires_at, for
			// the same reason the expiry clamp does.
			keep, err := stillAccepted(certPEM, trusted, now)
			if err == nil && !keep {
				continue
			}
			fp, err := cert.FingerprintFromPEM(certPEM)
			if err != nil {
				// One unparseable certificate must not cost the CA's hosts
				// their whole blocklist, so log it and keep the rest.
				sm.logger.Warning("Cannot fingerprint certificate for host %s, omitting from blocklist: %v", record.Id, err)
				continue
			}
			fingerprints = append(fingerprints, fp)
		}
	}

	// Each entry is about 75 bytes of every config under the CA. Warn well
	// before checkRevocation starts to refuse.
	if len(fingerprints) > blocklistWarnEntries {
		sm.logger.Warning("pki.blocklist for CA %s has %d entries. At %d no more hosts can be deactivated or re-issued. "+
			"Rotating the CA clears every certificate the old CA signed once finish runs.",
			caID, len(fingerprints), maxBlocklistEntries)
	}

	sort.Strings(fingerprints)
	return fingerprints, nil
}

// maxBlocklistEntries is how many revoked certificates a CA may have: about
// 75000 bytes of the 200000 in config_yaml. getBlocklist starts warning at
// blocklistWarnEntries.
const (
	maxBlocklistEntries  = 1000
	blocklistWarnEntries = 800
)

// getLighthouses queries all active lighthouse hosts in a network.
//
// Each lighthouse contributes its whole address list -- public_host_port first,
// then additional_host_ports -- because Nebula's static_host_map value is a
// list and a lighthouse may legitimately be reachable at several addresses.
// HostRecord.LighthouseAddresses is the single place that ordering lives.
//
// A lighthouse whose additional_host_ports is malformed JSON is NOT fatal here.
// It contributes its primary address and logs, because this runs inside every
// regeneration: failing would take the configs of every host in the network
// with it over one bad row, and validation already refuses the shape at the
// API. Same restraint as a failed blocklist build.
func (sm *Manager) getLighthouses(networkID string) ([]types.LighthouseInfo, error) {
	records, err := sm.app.FindAllRecords(sm.options.HostCollectionName,
		dbx.HashExp{"network_id": networkID, "is_lighthouse": true, "active": true})
	if err != nil {
		return nil, err
	}

	lighthouses := make([]types.LighthouseInfo, len(records))
	for i, record := range records {
		host := &types.HostRecord{
			PublicHostPort:      record.GetString("public_host_port"),
			AdditionalHostPorts: record.GetString("additional_host_ports"),
		}

		addresses, err := host.LighthouseAddresses()
		if err != nil {
			sm.logger.Warning("Lighthouse %s has malformed additional_host_ports, using its primary address only: %v",
				record.GetString("hostname"), err)
			host.AdditionalHostPorts = ""
			addresses, _ = host.LighthouseAddresses()
		}

		lighthouses[i] = types.LighthouseInfo{
			OverlayIP: record.GetString("overlay_ip"),
			Addresses: addresses,
		}
	}

	return lighthouses, nil
}

// parseUnsafeNetworks reads a host record's unsafe_networks into the prefix type
// the cert package signs. Validation has already run in the request hook, so a
// failure here means the stored JSON is malformed rather than the input was.
//
// PARAMETERS:
//   - record: Host record
//
// RETURNS:
// - []netip.Prefix: Prefixes to embed in the certificate, nil if none
// - error wrapping ErrInvalidUnsafeNetwork if the stored value cannot be parsed
func (sm *Manager) parseUnsafeNetworks(record *core.Record) ([]netip.Prefix, error) {
	raw := record.GetString("unsafe_networks")
	if raw == "" || raw == "null" {
		return nil, nil
	}

	var cidrs []string
	if err := json.Unmarshal([]byte(raw), &cidrs); err != nil {
		return nil, fmt.Errorf("%w: %v", types.ErrInvalidUnsafeNetwork, err)
	}

	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", types.ErrInvalidUnsafeNetwork, cidr, err)
		}
		prefixes = append(prefixes, prefix)
	}

	return prefixes, nil
}

// warnOnUnroutableUnsafeRoutes logs a warning for each route whose gateway does
// not declare the prefix in its own unsafe_networks.
//
// WHY THIS WARNS RATHER THAN REJECTS:
// The two halves of gateway routing live on different hosts and are configured
// independently, so a route can legitimately be added before the gateway's
// certificate is updated. Rejecting would force a specific ordering; staying
// silent would leave the operator with the failure this whole function exists to
// surface -- Nebula drops the packet with no log line, which reads like a peer
// or LAN outage rather than a configuration error.
//
// Failures to look up a peer are themselves only logged: this is advisory.
//
// SIDE EFFECTS: Logging only.
func (sm *Manager) warnOnUnroutableUnsafeRoutes(record *core.Record, routes []types.UnsafeRoute) {
	if len(routes) == 0 {
		return
	}

	for _, route := range routes {
		peers, err := sm.app.FindAllRecords(sm.options.HostCollectionName,
			dbx.HashExp{"network_id": record.GetString("network_id"), "overlay_ip": route.Via})
		if err != nil || len(peers) == 0 {
			sm.logger.Warning("Host %s routes %s via %s, but no host in this network has that overlay IP",
				record.GetString("hostname"), route.Route, route.Via)
			continue
		}

		gateway := peers[0]
		declared, err := (&types.HostRecord{UnsafeNetworks: gateway.GetString("unsafe_networks")}).GetUnsafeNetworks()
		if err != nil {
			continue
		}

		if !slices.Contains(declared, route.Route) {
			sm.logger.Warning("Host %s routes %s via %s, but %s does not declare %s in unsafe_networks -- "+
				"Nebula will drop this traffic until it does",
				record.GetString("hostname"), route.Route, route.Via,
				gateway.GetString("hostname"), route.Route)
		}
	}
}

// getRelays returns the overlay IPs of every active relay in a network, sorted.
//
// Only active relays are advertised: an inactive host's certificate is
// blocklisted, so naming it as a relay path would hand every peer a route
// through a host none of them will complete a handshake with.
//
// SORTED, FOR THE SAME REASON getBlocklist IS:
// Query order is not guaranteed, and an unsorted list would reorder itself
// between regenerations -- making every config look changed and every peer
// reload for nothing.
//
// PARAMETERS:
//   - networkID: Network to search
//
// RETURNS:
// - []string: Overlay IPs of active relays, sorted
// - error if the query fails
func (sm *Manager) getRelays(networkID string) ([]string, error) {
	records, err := sm.app.FindAllRecords(sm.options.HostCollectionName,
		dbx.HashExp{"network_id": networkID, "is_relay": true, "active": true})
	if err != nil {
		return nil, err
	}

	relays := make([]string, 0, len(records))
	for _, record := range records {
		relays = append(relays, record.GetString("overlay_ip"))
	}
	sort.Strings(relays)

	return relays, nil
}

// shouldHandleEvent determines if an event should be processed based on configured filters.
func (sm *Manager) shouldHandleEvent(collectionName, eventType string) bool {
	if sm.options.EventFilter != nil {
		return sm.options.EventFilter(collectionName, eventType)
	}
	return true
}

// Helper: Convert PocketBase record to host model.
// Decrypts private_key transparently — DecryptField is a no-op on plaintext or
// when encryption is disabled, so this is safe regardless of mode.
func (sm *Manager) recordToHostModel(record *core.Record) *types.HostRecord {
	privateKey, err := types.DecryptField(record.GetString("private_key"), sm.options.EncryptionKey)
	if err != nil {
		sm.logger.Warning("Failed to decrypt private_key for host %s: %v", record.Id, err)
		privateKey = record.GetString("private_key")
	}

	return &types.HostRecord{
		ID:               record.Id,
		Hostname:         record.GetString("hostname"),
		OverlayIP:        record.GetString("overlay_ip"),
		Groups:           record.GetString("groups"),
		IsLighthouse:     record.GetBool("is_lighthouse"),
		IsRelay:          record.GetBool("is_relay"),
		PublicHostPort:   record.GetString("public_host_port"),
		MTU:              record.GetInt("mtu"),
		TunDevice:        record.GetString("tun_device"),
		Certificate:      record.GetString("certificate"),
		PrivateKey:       privateKey,
		DeviceKey:        record.GetBool("device_key"),
		CACertificate:    record.GetString("ca_certificate"),
		ConfigYAML:       record.GetString("config_yaml"),
		FirewallOutbound: record.GetString("firewall_outbound"),
		FirewallInbound:  record.GetString("firewall_inbound"),
		UnsafeNetworks:   record.GetString("unsafe_networks"),
		UnsafeRoutes:     record.GetString("unsafe_routes"),
		PreferredRanges:  record.GetString("preferred_ranges"),

		AdditionalHostPorts: record.GetString("additional_host_ports"),
		AdvertiseAddrs:      record.GetString("advertise_addrs"),
		LocalAllowList:      record.GetString("local_allow_list"),
	}
}
