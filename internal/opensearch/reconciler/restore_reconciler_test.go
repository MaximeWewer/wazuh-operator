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
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/api"
)

func TestNewRestoreReconciler(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = wazuhv1.AddToScheme(scheme)
	client := fake.NewClientBuilder().WithScheme(scheme).Build()

	r := NewRestoreReconciler(client, scheme, nil)

	if r == nil {
		t.Fatal("NewRestoreReconciler() returned nil")
	}
	if r.Client == nil {
		t.Error("NewRestoreReconciler() Client is nil")
	}
	if r.Scheme == nil {
		t.Error("NewRestoreReconciler() Scheme is nil")
	}
	if r.ClientFactory != nil {
		t.Error("NewRestoreReconciler() ClientFactory should be nil initially")
	}
}

func TestRestoreReconciler_WithClientFactory(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = wazuhv1.AddToScheme(scheme)
	client := fake.NewClientBuilder().WithScheme(scheme).Build()

	r := NewRestoreReconciler(client, scheme, nil)

	// WithClientFactory should return the same reconciler for chaining
	result := r.WithClientFactory(nil)
	if result != r {
		t.Error("WithClientFactory() should return the same reconciler instance")
	}
}

func TestExpectedRestoredIndices(t *testing.T) {
	snap := []string{"wazuh-alerts-4.x-2026.01.01", "wazuh-alerts-4.x-2026.01.02", "wazuh-archives-4.x-2026.01.01", ".kibana_1"}
	tests := []struct {
		name     string
		patterns []string
		rp, rr   string
		want     []string
	}{
		{"all", nil, "", "", []string{".kibana_1", "wazuh-alerts-4.x-2026.01.01", "wazuh-alerts-4.x-2026.01.02", "wazuh-archives-4.x-2026.01.01"}},
		{"wildcard skips dot indices", []string{"*"}, "", "", []string{"wazuh-alerts-4.x-2026.01.01", "wazuh-alerts-4.x-2026.01.02", "wazuh-archives-4.x-2026.01.01"}},
		{"pattern", []string{"wazuh-alerts-*"}, "", "", []string{"wazuh-alerts-4.x-2026.01.01", "wazuh-alerts-4.x-2026.01.02"}},
		{"comma and exclusion", []string{"wazuh-*,-wazuh-alerts-4.x-2026.01.02"}, "", "", []string{"wazuh-alerts-4.x-2026.01.01", "wazuh-archives-4.x-2026.01.01"}},
		{"rename", []string{"wazuh-archives-*"}, "(.+)", "restored-$1", []string{"restored-wazuh-archives-4.x-2026.01.01"}},
		{"no match", []string{"nope-*"}, "", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := expectedRestoredIndices(snap, tt.patterns, tt.rp, tt.rr)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
	if _, err := expectedRestoredIndices(snap, nil, "(", "x"); err == nil {
		t.Error("expected error for invalid renamePattern")
	}
}

func TestEvaluateRestoreShards(t *testing.T) {
	expected := []string{"a", "b"}
	p := func(idx, shard, state, reason string) api.RestoreShard {
		return api.RestoreShard{Index: idx, Shard: shard, PriRep: "p", State: state, UnassignedReason: reason}
	}
	replica := api.RestoreShard{Index: "a", Shard: "0", PriRep: "r", State: "UNASSIGNED", UnassignedReason: "NEW_INDEX_RESTORED"}
	tests := []struct {
		name                  string
		shards                []api.RestoreShard
		done, failed, missing bool
	}{
		{"nothing known yet is not done", nil, false, false, true},
		{"one index missing", []api.RestoreShard{p("a", "0", "STARTED", "")}, false, false, true},
		{"initializing", []api.RestoreShard{p("a", "0", "STARTED", ""), p("b", "0", "INITIALIZING", "")}, false, false, false},
		{"waiting allocation", []api.RestoreShard{p("a", "0", "STARTED", ""), p("b", "0", "UNASSIGNED", "NEW_INDEX_RESTORED")}, false, false, false},
		{"all primaries started, replica unassigned", []api.RestoreShard{p("a", "0", "STARTED", ""), replica, p("b", "0", "STARTED", ""), p("b", "1", "STARTED", "")}, true, false, false},
		{"failed shard", []api.RestoreShard{p("a", "0", "STARTED", ""), p("b", "0", "UNASSIGNED", "ALLOCATION_FAILED")}, false, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evaluateRestoreShards(expected, tt.shards)
			if got.done != tt.done || got.failed != tt.failed || (len(got.missing) > 0) != tt.missing {
				t.Errorf("got done=%v failed=%v missing=%v (%s)", got.done, got.failed, got.missing, got.message)
			}
		})
	}
}

// fakeRestoreCluster serves the snapshot, restore and _cat/shards endpoints.
type fakeRestoreCluster struct {
	shards     []api.RestoreShard
	restores   int
	shardsCode int
}

func (f *fakeRestoreCluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/_restore"):
		f.restores++
		_, _ = w.Write([]byte(`{"accepted":true}`))
	case strings.HasPrefix(r.URL.Path, "/_cat/shards/"):
		if f.shardsCode != 0 {
			w.WriteHeader(f.shardsCode)
			return
		}
		_ = json.NewEncoder(w).Encode(f.shards)
	case r.URL.Path == "/_snapshot/repo":
		_, _ = w.Write([]byte(`{"repo":{"type":"fs"}}`))
	case r.URL.Path == "/_snapshot/repo/snap":
		_, _ = w.Write([]byte(`{"snapshots":[{"snapshot":"snap","state":"SUCCESS","indices":["idx-1","idx-2"]}]}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestRestoreReconciler_AcceptedRestoreIsNotCompleted(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = wazuhv1.AddToScheme(scheme)
	restore := &wazuhv1.OpenSearchRestore{
		ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "ns", UID: "uid-1"},
		Spec:       wazuhv1.OpenSearchRestoreSpec{Repository: "repo", Snapshot: "snap"},
		Status:     wazuhv1.OpenSearchRestoreStatus{Phase: wazuhv1.OpenSearchRestorePhaseValidating},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(restore).WithStatusSubresource(restore).Build()
	r := NewRestoreReconciler(c, scheme, nil)

	f := &fakeRestoreCluster{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	osClient, err := api.NewClient(api.ClientConfig{BaseURL: srv.URL, Username: "u", Password: "p"})
	if err != nil {
		t.Fatal(err)
	}
	snapshots := api.NewSnapshotsAPI(osClient)
	ctx := context.Background()

	// Simulate the execute + monitor path of Reconcile.
	expected, err := r.expectedIndices(ctx, restore, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshots.RestoreSnapshot(ctx, "repo", "snap", api.RestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	restore.Status.RestoredIndices = expected
	restore.Status.Shards = &wazuhv1.ShardStats{}

	// Indices not created yet: stays in progress.
	f.shardsCode = http.StatusNotFound
	if err := r.monitorRestoreProgress(ctx, restore, snapshots); err != nil {
		t.Fatal(err)
	}
	if restore.Status.Phase != wazuhv1.OpenSearchRestorePhaseInProgress {
		t.Fatalf("phase = %s, want InProgress", restore.Status.Phase)
	}

	// One shard still recovering.
	f.shardsCode = 0
	f.shards = []api.RestoreShard{
		{Index: "idx-1", Shard: "0", PriRep: "p", State: "STARTED"},
		{Index: "idx-2", Shard: "0", PriRep: "p", State: "INITIALIZING"},
	}
	if err := r.monitorRestoreProgress(ctx, restore, snapshots); err != nil {
		t.Fatal(err)
	}
	if restore.Status.Phase != wazuhv1.OpenSearchRestorePhaseInProgress {
		t.Fatalf("phase = %s, want InProgress", restore.Status.Phase)
	}

	// All primaries recovered.
	f.shards[1].State = "STARTED"
	if err := r.monitorRestoreProgress(ctx, restore, snapshots); err != nil {
		t.Fatal(err)
	}
	if restore.Status.Phase != wazuhv1.OpenSearchRestorePhaseCompleted {
		t.Fatalf("phase = %s, want Completed (%s)", restore.Status.Phase, restore.Status.Message)
	}
	if restore.Status.Shards.Successful != 2 || restore.Status.EndTime == nil {
		t.Errorf("unexpected status %+v", restore.Status)
	}
}

func TestRestoreReconciler_PersistentProbeErrorsFail(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = wazuhv1.AddToScheme(scheme)
	restore := &wazuhv1.OpenSearchRestore{
		ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "ns", UID: "uid-2"},
		Spec:       wazuhv1.OpenSearchRestoreSpec{Repository: "repo", Snapshot: "snap"},
		Status: wazuhv1.OpenSearchRestoreStatus{
			Phase:           wazuhv1.OpenSearchRestorePhaseInProgress,
			RestoredIndices: []string{"idx-1"},
			Shards:          &wazuhv1.ShardStats{},
		},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(restore).WithStatusSubresource(restore).Build()
	r := NewRestoreReconciler(c, scheme, nil)
	f := &fakeRestoreCluster{shardsCode: http.StatusInternalServerError}
	srv := httptest.NewServer(f)
	defer srv.Close()
	osClient, _ := api.NewClient(api.ClientConfig{BaseURL: srv.URL, Username: "u", Password: "p"})
	snapshots := api.NewSnapshotsAPI(osClient)

	for i := 1; i < maxRestoreProbeFailures; i++ {
		if err := r.monitorRestoreProgress(context.Background(), restore, snapshots); err != nil {
			t.Fatal(err)
		}
		if restore.Status.Phase != wazuhv1.OpenSearchRestorePhaseInProgress {
			t.Fatalf("attempt %d: phase = %s", i, restore.Status.Phase)
		}
	}
	if err := r.monitorRestoreProgress(context.Background(), restore, snapshots); err != nil {
		t.Fatal(err)
	}
	if restore.Status.Phase != wazuhv1.OpenSearchRestorePhaseFailed {
		t.Fatalf("phase = %s, want Failed", restore.Status.Phase)
	}
}
