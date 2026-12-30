package pbnebula_test

import (
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase"
	"ganigeorgiev.com/pocketbase/pocketbase/core"

	pbnebula "github.com/skeeeon/pb-nebula"
)

// An existing install has the 50000-byte column, and adding missing fields does
// not touch one that is there. A size the application chose above ours stays.
func TestAnExistingConfigYAMLColumnIsWidened(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real PocketBase; run without -short")
	}
	dir := t.TempDir()
	boot := func() *pocketbase.PocketBase {
		app := pocketbase.NewWithConfig(pocketbase.Config{DefaultDataDir: dir, HideStartBanner: true})
		opts := pbnebula.DefaultOptions()
		opts.LogToConsole = false
		if err := pbnebula.Setup(app, opts); err != nil {
			t.Fatal(err)
		}
		if err := app.Bootstrap(); err != nil {
			t.Fatal(err)
		}
		return app
	}
	for _, tt := range []struct{ before, want int }{{50000, 200000}, {900000, 900000}} {
		app := boot()
		hosts, err := app.FindCollectionByNameOrId("nebula_hosts")
		if err != nil {
			t.Fatal(err)
		}
		hosts.Fields.GetByName("config_yaml").(*core.TextField).Max = tt.before
		if err := app.Save(hosts); err != nil {
			t.Fatal(err)
		}
		_ = app.ResetBootstrapState()

		app = boot()
		hosts, err = app.FindCollectionByNameOrId("nebula_hosts")
		if err != nil {
			t.Fatal(err)
		}
		if got := hosts.Fields.GetByName("config_yaml").(*core.TextField).Max; got != tt.want {
			t.Errorf("max %d became %d, want %d", tt.before, got, tt.want)
		}
		_ = app.ResetBootstrapState()
	}
}
