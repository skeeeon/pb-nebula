package sync

import (
	"errors"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"

	"github.com/skeeeon/pb-nebula/internal/types"
)

func TestBlocklistRoom(t *testing.T) {
	if err := blocklistRoom(maxBlocklistEntries - 1); err != nil {
		t.Errorf("one below the limit: %v", err)
	}
	if err := blocklistRoom(maxBlocklistEntries); !errors.Is(err, types.ErrBlocklistFull) {
		t.Errorf("at the limit: %v, want ErrBlocklistFull", err)
	}
}

func TestRevokes(t *testing.T) {
	host := func(set map[string]any) *core.Record {
		c := core.NewAuthCollection("nebula_hosts")
		c.Fields.Add(
			&core.TextField{Name: "hostname"}, &core.TextField{Name: "certificate"},
			&core.TextField{Name: "overlay_ip"}, &core.TextField{Name: "public_key"},
			&core.JSONField{Name: "groups"}, &core.JSONField{Name: "unsafe_networks"},
			&core.NumberField{Name: "validity_years"}, &core.NumberField{Name: "mtu"},
			&core.BoolField{Name: "active"}, &core.BoolField{Name: "renew"},
		)
		r := core.NewRecord(c)
		r.Load(map[string]any{"hostname": "a", "certificate": "PEM", "active": true, "validity_years": 1})
		r.Load(set)
		return r
	}
	for name, tt := range map[string]struct {
		before, after map[string]any
		want          bool
	}{
		"deactivate":                       {nil, map[string]any{"active": false}, true},
		"rename":                           {nil, map[string]any{"hostname": "b"}, true},
		"renew":                            {nil, map[string]any{"renew": true}, true},
		"new validity":                     {nil, map[string]any{"validity_years": 2}, true},
		"validity back to the default":     {nil, map[string]any{"validity_years": 0}, false},
		"config-only edit":                 {nil, map[string]any{"mtu": 1200}, false},
		"reactivate":                       {map[string]any{"active": false}, nil, false},
		"deactivate without a certificate": {map[string]any{"certificate": ""}, map[string]any{"certificate": "", "active": false}, false},
	} {
		if got := revokes(host(tt.after), host(tt.before)); got != tt.want {
			t.Errorf("%s: revokes = %v, want %v", name, got, tt.want)
		}
	}
}
