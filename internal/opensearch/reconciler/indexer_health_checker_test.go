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

package reconciler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/api"
)

// Recoveries are throttled: many copies can be missing while no shard is initializing. The
// next indexer must not restart then, but a shard that can never be allocated must not
// block the rollout.
func TestIndexerHealthChecker_UnassignedShards(t *testing.T) {
	for name, tc := range map[string]struct {
		status    string
		decisions []string
		want      bool
	}{
		"green":                            {"green", nil, true},
		"copies waiting for their turn":    {"yellow", []string{"throttled", "throttled"}, false},
		"one recoverable among others":     {"yellow", []string{"no", "no", "yes"}, false},
		"allocation delayed after restart": {"yellow", []string{"allocation_delayed"}, false},
		"assigned in the meantime":         {"yellow", []string{""}, false},
		"more replicas than nodes":         {"yellow", []string{"no", "no"}, true},
		"red":                              {"red", []string{"no_valid_shard_copy"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/_cluster/health":
					fmt.Fprintf(w, `{"status":%q,"number_of_nodes":5,"unassigned_shards":%d}`, tc.status, len(tc.decisions))
				case "/_cat/shards":
					shards := []map[string]string{{"index": "alerts", "shard": "99", "prirep": "p", "state": "STARTED"}}
					for i := range tc.decisions {
						shards = append(shards, map[string]string{"index": "alerts", "shard": fmt.Sprint(i), "prirep": "r", "state": "UNASSIGNED"})
					}
					_ = json.NewEncoder(w).Encode(shards)
				case "/_cluster/allocation/explain":
					var req struct {
						Shard   int  `json:"shard"`
						Primary bool `json:"primary"`
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Primary || req.Shard >= len(tc.decisions) {
						http.Error(w, "bad request", http.StatusBadRequest)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"can_allocate": tc.decisions[req.Shard]})
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			client, err := api.NewClient(api.ClientConfig{BaseURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			got, msg, err := NewIndexerHealthChecker(client, 5).IsHealthyForRestart(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("healthy = %v (%s), want %v", got, msg, tc.want)
			}
		})
	}
}
