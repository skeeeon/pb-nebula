package pbnebula_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"

	pbnebula "github.com/skeeeon/pb-nebula"
	"github.com/skeeeon/pb-nebula/internal/cert"
)

// seedRevoked puts n still-valid revoked certificates, signed by the network's
// CA, on a host. They are written straight to the column, because each revocation
// made through the hooks also re-renders every config.
func seedRevoked(t *testing.T, app core.App, networkID, hostID string, n int) {
	t.Helper()
	network, err := app.FindRecordById("nebula_networks", networkID)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := app.FindRecordById("nebula_ca", network.GetString("ca_id"))
	if err != nil {
		t.Fatal(err)
	}
	certs := make([]string, n)
	for i := range certs {
		out, err := cert.NewManager().GenerateHostCert(cert.HostCertParams{
			Hostname: fmt.Sprintf("old%d", i), OverlayIP: "10.128.0.200", ValidityYears: 1,
			NetworkCIDR: network.GetString("cidr_range"),
			CACertPEM:   ca.GetString("certificate"), CAPrivateKeyPEM: ca.GetString("private_key"),
		})
		if err != nil {
			t.Fatal(err)
		}
		certs[i] = out.CertificatePEM
	}
	host := load(t, app, hostID)
	host.Set("revoked_certificates", certs)
	if err := app.UnsafeWithoutHooks().Save(host); err != nil {
		t.Fatal(err)
	}
}

// A config that outgrew its column could not be saved, which was only logged:
// deactivating a host succeeded, and its peers went on accepting it.
func TestARevocationReachesPeersOrIsRefused(t *testing.T) {
	app := newApp(t)
	network := newNetwork(t, app)
	first := newHost(t, app, network, "first", "10.128.0.10")
	second := newHost(t, app, network, "second", "10.128.0.11")
	peer := newHost(t, app, network, "peer", "10.128.0.12")
	old := newHost(t, app, network, "old", "10.128.0.13")
	seedRevoked(t, app, network, old, 999)

	// The last free entry. This config is far over the 50000 bytes it once had.
	mustUpdate(t, app, first, map[string]any{"active": false})
	config := load(t, app, peer).GetString("config_yaml")
	if !strings.Contains(config, fingerprint(t, load(t, app, first))) {
		t.Fatal("the peer was not told about the revocation")
	}
	if len(config) < 50000 {
		t.Fatalf("config is %d bytes; this test needs it over the old limit", len(config))
	}

	// Full. The refusal must leave the host as it was, not half revoked.
	if err := update(t, app, second, map[string]any{"active": false}); !errors.Is(err, pbnebula.ErrBlocklistFull) {
		t.Fatalf("error = %v, want ErrBlocklistFull", err)
	}
	if !load(t, app, second).GetBool("active") {
		t.Error("the refused deactivation was stored")
	}

	// Edits that revoke nothing still work, and so does reactivation.
	mustUpdate(t, app, second, map[string]any{"mtu": 1200})
	mustUpdate(t, app, first, map[string]any{"active": true})
}
