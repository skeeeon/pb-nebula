package pbnebula_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase"
	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"

	pbnebula "github.com/skeeeon/pb-nebula"
)

// bootLogged starts pb-nebula on dir and returns what it logged.
func bootLogged(t *testing.T, dir string) (*pocketbase.PocketBase, string) {
	t.Helper()
	var out bytes.Buffer
	old := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(old)

	app := pocketbase.NewWithConfig(pocketbase.Config{DefaultDataDir: dir, HideStartBanner: true})
	options := pbnebula.DefaultOptions()
	options.LogToConsole = true
	if err := pbnebula.Setup(app, options); err != nil {
		t.Fatal(err)
	}
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	return app, out.String()
}

// The default rules, asked over the API: a host reads its own config, and nobody but a
// superuser writes a host or a network.
func TestDefaultRules(t *testing.T) {
	app, logged := bootLogged(t, t.TempDir())
	defer func() { _ = app.ResetBootstrapState() }()
	if strings.Contains(logged, "SECURITY") {
		t.Errorf("a fresh install warns about its rules:\n%s", logged)
	}

	save := func(collection string, values map[string]any) *core.Record {
		t.Helper()
		c, err := app.FindCollectionByNameOrId(collection)
		if err != nil {
			t.Fatal(err)
		}
		rec := core.NewRecord(c)
		rec.Load(values)
		if err := app.Save(rec); err != nil {
			t.Fatalf("save %s: %v", collection, err)
		}
		return rec
	}
	login := func(email string) map[string]any {
		return map[string]any{"email": email, "password": "password123", "passwordConfirm": "password123"}
	}
	host := func(name, ip, networkID string) map[string]any {
		v := login(name + "@example.com")
		v["hostname"], v["overlay_ip"], v["network_id"] = name, ip, networkID
		v["groups"], v["validity_years"], v["active"] = []string{"sensor"}, 1, true
		return v
	}
	ca := save("nebula_ca", map[string]any{"name": "ca", "validity_years": 10})
	network := save("nebula_networks", map[string]any{"name": "net", "cidr_range": "10.9.0.0/16", "ca_id": ca.Id, "active": true})
	sensor := save("nebula_hosts", host("sensor", "10.9.0.2", network.Id))
	other := save("nebula_hosts", host("other", "10.9.0.3", network.Id))
	user := save("users", login("user@example.com"))
	super := save("_superusers", login("root@example.com"))

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(mux)
	defer server.Close()

	call := func(as *core.Record, method, path string, body any) (int, string) {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(method, server.URL+"/api/collections/"+path, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		token, err := as.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(out)
	}

	hosts, networks := "nebula_hosts/records", "nebula_networks/records"
	admin := map[string]any{"groups": []string{"admin"}}
	off := map[string]any{"active": false}
	newNetwork := map[string]any{"name": "mine", "cidr_range": "10.8.0.0/16", "ca_id": ca.Id, "active": true}

	// Each refused write is then made by a superuser, which shows that the request itself
	// was good. Deletes come last.
	for _, w := range []struct {
		what, method, path string
		body               any
		by                 []*core.Record
	}{
		{"change a host's groups", "PATCH", hosts + "/" + sensor.Id, admin, []*core.Record{sensor, other, user}},
		{"create a host", "POST", hosts, host("intruder", "10.9.0.66", network.Id), []*core.Record{sensor, user}},
		{"create a network", "POST", networks, newNetwork, []*core.Record{sensor, user}},
		{"turn a network off", "PATCH", networks + "/" + network.Id, off, []*core.Record{sensor, user}},
		{"delete a host", "DELETE", hosts + "/" + other.Id, nil, []*core.Record{other, sensor, user}},
	} {
		for _, as := range w.by {
			if code, body := call(as, w.method, w.path, w.body); code < 400 {
				t.Errorf("%s %s could %s: %d %s", as.Collection().Name, as.Id, w.what, code, body)
			}
		}
		if w.what == "turn a network off" {
			// While it is still on.
			if code, _ := call(sensor, "GET", networks+"/"+network.Id, nil); code != 200 {
				t.Errorf("a host cannot read its network: %d", code)
			}
			code, body := call(sensor, "GET", hosts+"/"+sensor.Id, nil)
			if code != 200 || !strings.Contains(body, "PRIVATE KEY") {
				t.Errorf("a host cannot read its own config: %d", code)
			}
			if code, _ := call(sensor, "GET", hosts+"/"+other.Id, nil); code != 404 {
				t.Errorf("a host can read another host: %d", code)
			}
		}
		if code, body := call(super, w.method, w.path, w.body); code >= 300 {
			t.Errorf("a superuser cannot %s: %d %s", w.what, code, body)
		}
	}
}

// An install from before v0.9.0 is told about its open rules, and they stay as they are.
func TestOldOpenRulesAreReported(t *testing.T) {
	dir := t.TempDir()
	app, _ := bootLogged(t, dir)
	signedIn, self, own := "@request.auth.id != ''", "@request.auth.id = id", "@request.auth.verified = true"
	set := func(name string, create, update, del *string) {
		t.Helper()
		c, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			t.Fatal(err)
		}
		c.CreateRule, c.UpdateRule, c.DeleteRule = create, update, del
		if err := app.Save(c); err != nil {
			t.Fatal(err)
		}
	}
	reboot := func() string {
		t.Helper()
		if err := app.ResetBootstrapState(); err != nil {
			t.Fatal(err)
		}
		var logged string
		app, logged = bootLogged(t, dir)
		return logged
	}
	defer func() { _ = app.ResetBootstrapState() }()

	set("nebula_networks", &signedIn, &signedIn, &signedIn)
	set("nebula_hosts", &signedIn, &self, &self)
	logged := reboot()
	for _, rule := range []string{"createRule", "updateRule", "deleteRule"} {
		for _, name := range []string{"nebula_networks.", "nebula_hosts."} {
			if !strings.Contains(logged, name+rule) {
				t.Errorf("no warning about %s%s", name, rule)
			}
		}
	}
	c, err := app.FindCollectionByNameOrId("nebula_hosts")
	if err != nil {
		t.Fatal(err)
	}
	if c.UpdateRule == nil || *c.UpdateRule != self {
		t.Error("an existing rule was changed")
	}

	// Only the rule nobody has replaced is named.
	set("nebula_networks", nil, nil, nil)
	set("nebula_hosts", &own, &self, nil)
	logged = reboot()
	if !strings.Contains(logged, "nebula_hosts.updateRule") ||
		strings.Contains(logged, "nebula_hosts.createRule") || strings.Contains(logged, "nebula_networks.createRule") {
		t.Errorf("want a warning about nebula_hosts.updateRule alone, got:\n%s", logged)
	}

	set("nebula_hosts", nil, nil, nil)
	if logged = reboot(); strings.Contains(logged, "SECURITY") {
		t.Errorf("still warns after the rules were closed:\n%s", logged)
	}
}
