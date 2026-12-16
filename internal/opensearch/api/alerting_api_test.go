/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeAlerting serves the Notifications configs and the Alerting monitors.
type fakeAlerting struct {
	mu       sync.Mutex
	configs  map[string]map[string]any
	monitors map[string]map[string]any
	next     int
	calls    []string
}

func (f *fakeAlerting) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	path := r.URL.Path
	switch {
	case path == notificationConfigsPath && r.Method == http.MethodPost:
		f.configs[body["config_id"].(string)] = body["config"].(map[string]any)
	case strings.HasPrefix(path, notificationConfigsPath+"/"):
		id := strings.TrimPrefix(path, notificationConfigsPath+"/")
		if _, ok := f.configs[id]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodPut:
			f.configs[id] = body["config"].(map[string]any)
		case http.MethodDelete:
			delete(f.configs, id)
		}
	case path == alertingMonitorsPath+"/_search":
		name := body["query"].(map[string]any)["bool"].(map[string]any)["filter"].([]any)[0].(map[string]any)["term"].(map[string]any)["monitor.name.keyword"]
		var hits []any
		for id, m := range f.monitors {
			if m["name"] == name {
				hits = append(hits, map[string]any{"_id": id, "_source": map[string]any{"monitor": m}})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"hits": map[string]any{"hits": hits}})
	case path == alertingMonitorsPath && r.Method == http.MethodPost:
		f.next++
		id := fmt.Sprintf("m%d", f.next)
		f.monitors[id] = body
		_ = json.NewEncoder(w).Encode(map[string]any{"_id": id})
	case strings.HasPrefix(path, alertingMonitorsPath+"/"):
		id := strings.TrimPrefix(path, alertingMonitorsPath+"/")
		if _, ok := f.monitors[id]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodPut:
			f.monitors[id] = body
		case http.MethodDelete:
			delete(f.monitors, id)
		}
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func TestAlertingAPI(t *testing.T) {
	f := &fakeAlerting{configs: map[string]map[string]any{}, monitors: map[string]map[string]any{}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Username: "admin", Password: "x"})
	if err != nil {
		t.Fatal(err)
	}
	a, ctx := NewAlertingAPI(c), context.Background()

	if err := a.ApplyChannel(ctx, "slack", map[string]any{"name": "one"}); err != nil {
		t.Fatal(err)
	}
	if err := a.ApplyChannel(ctx, "slack", map[string]any{"name": "two"}); err != nil {
		t.Fatal(err)
	}
	if f.configs["slack"]["name"] != "two" || len(f.configs) != 1 {
		t.Fatalf("configs: %v", f.configs)
	}
	if err := a.DeleteChannel(ctx, "slack"); err != nil || len(f.configs) != 0 {
		t.Fatalf("delete: %v %v", err, f.configs)
	}
	if err := a.DeleteChannel(ctx, "slack"); err != nil {
		t.Fatalf("delete of a missing channel: %v", err)
	}

	id, err := a.ApplyMonitor(ctx, "brute", map[string]any{"name": "brute", "enabled": true})
	if err != nil || id != "m1" {
		t.Fatalf("create: %q %v", id, err)
	}
	// A duplicate made by hand is removed; the first one is updated.
	f.monitors["m9"] = map[string]any{"name": "brute"}
	if _, err := a.ApplyMonitor(ctx, "brute", map[string]any{"name": "brute", "enabled": false}); err != nil {
		t.Fatal(err)
	}
	if len(f.monitors) != 1 {
		t.Fatalf("monitors: %v", f.monitors)
	}
	for _, m := range f.monitors {
		if m["enabled"] != false {
			t.Fatalf("not updated: %v", m)
		}
	}
	if err := a.DeleteMonitorsNamed(ctx, "brute"); err != nil || len(f.monitors) != 0 {
		t.Fatalf("delete: %v %v", err, f.monitors)
	}
	if _, _, err := a.do(ctx, http.MethodPatch, "/unknown", nil); err == nil {
		t.Fatal("an error status was not reported")
	}
}
