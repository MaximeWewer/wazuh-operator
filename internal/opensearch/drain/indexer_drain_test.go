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

package drain

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/api"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// testLoggerImpl is a simple logger for tests that discards output
type testLoggerImpl struct{}

func (t testLoggerImpl) Enabled(level int) bool                            { return false }
func (t testLoggerImpl) Info(level int, msg string, keysAndValues ...any)  {}
func (t testLoggerImpl) Error(err error, msg string, keysAndValues ...any) {}
func (t testLoggerImpl) WithValues(keysAndValues ...any) logr.LogSink      { return t }
func (t testLoggerImpl) WithName(name string) logr.LogSink                 { return t }
func (t testLoggerImpl) Init(info logr.RuntimeInfo)                        {}

// Ensure testLoggerImpl implements logr.LogSink
var _ logr.LogSink = testLoggerImpl{}

// getTestLogger returns a logr.Logger for testing
func getTestLogger() logr.Logger {
	return logr.New(testLoggerImpl{})
}

func TestNewIndexerDrainer_DefaultConfig(t *testing.T) {
	drainer := NewIndexerDrainer(nil, getTestLogger(), nil)

	if drainer.timeout != constants.DefaultIndexerDrainTimeout {
		t.Errorf("expected timeout %v, got %v", constants.DefaultIndexerDrainTimeout, drainer.timeout)
	}

	if drainer.healthCheckInterval != constants.DefaultIndexerHealthCheckInterval {
		t.Errorf("expected healthCheckInterval %v, got %v", constants.DefaultIndexerHealthCheckInterval, drainer.healthCheckInterval)
	}
}

func TestNewIndexerDrainer_CustomConfig(t *testing.T) {
	customTimeout := 45 * time.Minute
	customInterval := 15 * time.Second

	config := &v1.IndexerDrainConfig{
		Timeout:             &metav1.Duration{Duration: customTimeout},
		HealthCheckInterval: &metav1.Duration{Duration: customInterval},
	}

	drainer := NewIndexerDrainer(nil, getTestLogger(), config)

	if drainer.timeout != customTimeout {
		t.Errorf("expected timeout %v, got %v", customTimeout, drainer.timeout)
	}

	if drainer.healthCheckInterval != customInterval {
		t.Errorf("expected healthCheckInterval %v, got %v", customInterval, drainer.healthCheckInterval)
	}
}

func TestDrainProgress_Calculations(t *testing.T) {
	tests := []struct {
		name             string
		initialShards    int32
		remainingShards  int32
		relocating       bool
		expectedPercent  int32
		expectedComplete bool
	}{
		{
			name:             "no shards to relocate",
			initialShards:    0,
			remainingShards:  0,
			relocating:       false,
			expectedPercent:  100,
			expectedComplete: true,
		},
		{
			name:             "all shards remaining",
			initialShards:    10,
			remainingShards:  10,
			relocating:       true,
			expectedPercent:  0,
			expectedComplete: false,
		},
		{
			name:             "half shards relocated",
			initialShards:    10,
			remainingShards:  5,
			relocating:       true,
			expectedPercent:  50,
			expectedComplete: false,
		},
		{
			name:             "all shards relocated but still relocating",
			initialShards:    10,
			remainingShards:  0,
			relocating:       true,
			expectedPercent:  100,
			expectedComplete: false,
		},
		{
			name:             "drain complete",
			initialShards:    10,
			remainingShards:  0,
			relocating:       false,
			expectedPercent:  100,
			expectedComplete: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Calculate progress as would be done in MonitorProgress
			var percent int32
			if tt.initialShards > 0 {
				movedShards := tt.initialShards - tt.remainingShards
				percent = (movedShards * 100) / tt.initialShards
			} else {
				percent = 100
			}

			complete := tt.remainingShards == 0 && !tt.relocating

			if percent != tt.expectedPercent {
				t.Errorf("expected percent %d, got %d", tt.expectedPercent, percent)
			}

			if complete != tt.expectedComplete {
				t.Errorf("expected complete %v, got %v", tt.expectedComplete, complete)
			}
		})
	}
}

func TestShardRelocator_GetProgress_NoShards(t *testing.T) {
	relocator := NewShardRelocator(nil, getTestLogger(), "test-node")

	// Initialize with no shards
	relocator.initialShards = []api.ShardInfo{}
	relocator.state = RelocationStateActive

	// Progress should report 100% complete with no shards
	if relocator.GetInitialShardCount() != 0 {
		t.Errorf("expected 0 initial shards, got %d", relocator.GetInitialShardCount())
	}
}

func TestShardRelocator_States(t *testing.T) {
	relocator := NewShardRelocator(nil, getTestLogger(), "test-node")

	// Initial state should be Idle
	if relocator.GetState() != RelocationStateIdle {
		t.Errorf("expected initial state Idle, got %s", relocator.GetState())
	}

	// Set failed
	relocator.SetFailed("test failure")
	if relocator.GetState() != RelocationStateFailed {
		t.Errorf("expected state Failed, got %s", relocator.GetState())
	}

	// Reset
	relocator.Reset()
	if relocator.GetState() != RelocationStateIdle {
		t.Errorf("expected state Idle after reset, got %s", relocator.GetState())
	}

	// Set timeout
	relocator.SetTimeout()
	if relocator.GetState() != RelocationStateTimeout {
		t.Errorf("expected state Timeout, got %s", relocator.GetState())
	}
}

// =============================================================================
// NodePool Scale-Down Tests
// =============================================================================

func TestNodePoolScaleDownInfo_IsScaleDown(t *testing.T) {
	tests := []struct {
		name            string
		current         int32
		desired         int32
		expectScaleDown bool
	}{
		{"scale down from 5 to 3", 5, 3, true},
		{"scale down from 3 to 1", 3, 1, true},
		{"scale up from 3 to 5", 3, 5, false},
		{"no change", 3, 3, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := &NodePoolScaleDownInfo{
				CurrentReplicas: tt.current,
				DesiredReplicas: tt.desired,
			}
			if info.IsScaleDown() != tt.expectScaleDown {
				t.Errorf("expected IsScaleDown=%v, got %v", tt.expectScaleDown, info.IsScaleDown())
			}
		})
	}
}

func TestNodePoolScaleDownInfo_GetReplicasDelta(t *testing.T) {
	tests := []struct {
		name          string
		current       int32
		desired       int32
		expectedDelta int32
	}{
		{"scale down by 2", 5, 3, 2},
		{"scale down by 1", 3, 2, 1},
		{"scale up", 3, 5, 0},
		{"no change", 3, 3, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := &NodePoolScaleDownInfo{
				CurrentReplicas: tt.current,
				DesiredReplicas: tt.desired,
			}
			if info.GetReplicasDelta() != tt.expectedDelta {
				t.Errorf("expected delta=%d, got %d", tt.expectedDelta, info.GetReplicasDelta())
			}
		})
	}
}

func TestNodePoolScaleDownInfo_HasRole(t *testing.T) {
	info := &NodePoolScaleDownInfo{
		Roles: []string{constants.OpenSearchRoleClusterManager, constants.OpenSearchRoleData},
	}

	if !info.HasRole(constants.OpenSearchRoleClusterManager) {
		t.Error("expected HasRole to return true for cluster_manager")
	}
	if !info.HasRole(constants.OpenSearchRoleData) {
		t.Error("expected HasRole to return true for data")
	}
	if info.HasRole(constants.OpenSearchRoleIngest) {
		t.Error("expected HasRole to return false for ingest")
	}
}

func TestNodePoolScaleDownInfo_HasDataRole(t *testing.T) {
	tests := []struct {
		name     string
		roles    []string
		expected bool
	}{
		{"data only", []string{constants.OpenSearchRoleData}, true},
		{"data and ingest", []string{constants.OpenSearchRoleData, constants.OpenSearchRoleIngest}, true},
		{"cluster_manager only", []string{constants.OpenSearchRoleClusterManager}, false},
		{"empty roles", []string{}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := &NodePoolScaleDownInfo{Roles: tt.roles}
			if info.HasDataRole() != tt.expected {
				t.Errorf("expected HasDataRole=%v, got %v", tt.expected, info.HasDataRole())
			}
		})
	}
}

func TestNodePoolScaleDownInfo_HasClusterManagerRole(t *testing.T) {
	tests := []struct {
		name     string
		roles    []string
		expected bool
	}{
		{"cluster_manager only", []string{constants.OpenSearchRoleClusterManager}, true},
		{"cluster_manager and data", []string{constants.OpenSearchRoleClusterManager, constants.OpenSearchRoleData}, true},
		{"data only", []string{constants.OpenSearchRoleData}, false},
		{"empty roles", []string{}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := &NodePoolScaleDownInfo{Roles: tt.roles}
			if info.HasClusterManagerRole() != tt.expected {
				t.Errorf("expected HasClusterManagerRole=%v, got %v", tt.expected, info.HasClusterManagerRole())
			}
		})
	}
}

func TestNodePoolScaleDownInfo_IsCoordinatingOnly(t *testing.T) {
	tests := []struct {
		name     string
		roles    []string
		expected bool
	}{
		{"empty roles", []string{}, true},
		{"coordinating_only pseudo-role", []string{constants.OpenSearchRoleCoordinatingOnly}, true},
		{"data role", []string{constants.OpenSearchRoleData}, false},
		{"cluster_manager role", []string{constants.OpenSearchRoleClusterManager}, false},
		{"data and ingest", []string{constants.OpenSearchRoleData, constants.OpenSearchRoleIngest}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := &NodePoolScaleDownInfo{Roles: tt.roles}
			if info.IsCoordinatingOnly() != tt.expected {
				t.Errorf("expected IsCoordinatingOnly=%v, got %v", tt.expected, info.IsCoordinatingOnly())
			}
		})
	}
}

func TestGetNodePoolScaleDownTargets(t *testing.T) {
	tests := []struct {
		name            string
		clusterName     string
		poolName        string
		currentReplicas int32
		desiredReplicas int32
		expectedCount   int
		expectedPods    []string
	}{
		{
			name:            "scale down from 5 to 3",
			clusterName:     "test-cluster",
			poolName:        "data",
			currentReplicas: 5,
			desiredReplicas: 3,
			expectedCount:   2,
			expectedPods:    []string{"test-cluster-indexer-data-3", "test-cluster-indexer-data-4"},
		},
		{
			name:            "scale down from 3 to 1",
			clusterName:     "test-cluster",
			poolName:        "masters",
			currentReplicas: 3,
			desiredReplicas: 1,
			expectedCount:   2,
			expectedPods:    []string{"test-cluster-indexer-masters-1", "test-cluster-indexer-masters-2"},
		},
		{
			name:            "scale up (no targets)",
			clusterName:     "test-cluster",
			poolName:        "data",
			currentReplicas: 3,
			desiredReplicas: 5,
			expectedCount:   0,
			expectedPods:    nil,
		},
		{
			name:            "no change (no targets)",
			clusterName:     "test-cluster",
			poolName:        "data",
			currentReplicas: 3,
			desiredReplicas: 3,
			expectedCount:   0,
			expectedPods:    nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			targets := GetNodePoolScaleDownTargets(tt.clusterName, tt.poolName, tt.currentReplicas, tt.desiredReplicas)

			if len(targets) != tt.expectedCount {
				t.Errorf("expected %d targets, got %d", tt.expectedCount, len(targets))
			}

			for i, expected := range tt.expectedPods {
				if i >= len(targets) {
					t.Errorf("missing expected pod: %s", expected)
					continue
				}
				if targets[i] != expected {
					t.Errorf("expected pod %s at index %d, got %s", expected, i, targets[i])
				}
			}
		})
	}
}

func TestNodePoolDrainResult_Defaults(t *testing.T) {
	result := &NodePoolDrainResult{
		Feasible: true,
	}

	if result.NeedsDrain {
		t.Error("expected NeedsDrain to be false by default")
	}
	if len(result.Blockers) != 0 {
		t.Error("expected no blockers by default")
	}
	if len(result.Warnings) != 0 {
		t.Error("expected no warnings by default")
	}
}

// =============================================================================
// Original Tests
// =============================================================================

func TestDryRunResult(t *testing.T) {
	tests := []struct {
		name           string
		clusterStatus  string
		dataNodes      int
		shardCount     int
		existingExcl   string
		expectFeasible bool
		expectBlockers int
	}{
		{
			name:           "healthy cluster with multiple nodes",
			clusterStatus:  constants.OpenSearchHealthGreen,
			dataNodes:      3,
			shardCount:     10,
			existingExcl:   "",
			expectFeasible: true,
			expectBlockers: 0,
		},
		{
			name:           "yellow cluster",
			clusterStatus:  constants.OpenSearchHealthYellow,
			dataNodes:      3,
			shardCount:     10,
			existingExcl:   "",
			expectFeasible: false,
			expectBlockers: 1,
		},
		{
			name:           "only one data node",
			clusterStatus:  constants.OpenSearchHealthGreen,
			dataNodes:      1,
			shardCount:     10,
			existingExcl:   "",
			expectFeasible: false,
			expectBlockers: 1,
		},
		{
			name:           "existing exclusion on another node",
			clusterStatus:  constants.OpenSearchHealthGreen,
			dataNodes:      3,
			shardCount:     10,
			existingExcl:   "other-node",
			expectFeasible: false,
			expectBlockers: 1,
		},
		{
			name:           "existing exclusion on same node",
			clusterStatus:  constants.OpenSearchHealthGreen,
			dataNodes:      3,
			shardCount:     10,
			existingExcl:   "target-node",
			expectFeasible: true,
			expectBlockers: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a mock result based on the conditions
			result := &v1.DryRunResult{
				Feasible:    true,
				EvaluatedAt: metav1.Now(),
				Component:   constants.DrainComponentIndexer,
			}

			// Apply conditions
			if tt.clusterStatus != constants.OpenSearchHealthGreen {
				result.Feasible = false
				result.Blockers = append(result.Blockers,
					"Cluster health is "+tt.clusterStatus+", must be "+constants.OpenSearchHealthGreen+" before drain")
			}

			if tt.dataNodes < 2 {
				result.Feasible = false
				result.Blockers = append(result.Blockers,
					"Cannot drain: only one data node in cluster")
			}

			if tt.existingExcl != "" && tt.existingExcl != "target-node" {
				result.Feasible = false
				result.Blockers = append(result.Blockers,
					"Another node ("+tt.existingExcl+") is already excluded from allocation")
			}

			if result.Feasible != tt.expectFeasible {
				t.Errorf("expected feasible %v, got %v", tt.expectFeasible, result.Feasible)
			}

			if len(result.Blockers) != tt.expectBlockers {
				t.Errorf("expected %d blockers, got %d: %v", tt.expectBlockers, len(result.Blockers), result.Blockers)
			}
		})
	}
}

// TestStartNodePoolDrainExcludesEveryNode asserts all the drained nodes are excluded from
// allocation in one setting: each update of cluster.routing.allocation.exclude._name
// replaces the previous one, so one call per node left only the last node excluded and
// the shards of the others never moved.
func TestStartNodePoolDrainExcludesEveryNode(t *testing.T) {
	var excluded []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/_cluster/settings":
			var body struct {
				Transient map[string]any `json:"transient"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			excluded = append(excluded, fmt.Sprint(body.Transient["cluster.routing.allocation.exclude._name"]))
			_, _ = w.Write([]byte(`{"acknowledged":true}`))
		case strings.HasPrefix(r.URL.Path, "/_cat/shards"):
			_, _ = w.Write([]byte(`[]`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	client, err := api.NewClient(api.ClientConfig{BaseURL: srv.URL, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	d := NewIndexerDrainer(client, logr.Discard(), nil)
	if err := d.StartNodePoolDrain(context.Background(), []string{"c-indexer-warm-1", "c-indexer-warm-2"}); err != nil {
		t.Fatal(err)
	}
	if len(excluded) != 1 || excluded[0] != "c-indexer-warm-1,c-indexer-warm-2" {
		t.Errorf("allocation exclusions set = %q, want one setting excluding both nodes", excluded)
	}
}

// TestMonitorNodePoolDrainProgressFailsOnUnreadableShards asserts a shard count that cannot
// be read fails the check instead of counting as zero: an unreachable node looked drained
// and its pods were removed with their shards.
func TestMonitorNodePoolDrainProgressFailsOnUnreadableShards(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/_cat/shards"):
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case r.URL.Path == "/_cluster/health":
			_, _ = w.Write([]byte(`{"status":"green","relocating_shards":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	client, err := api.NewClient(api.ClientConfig{BaseURL: srv.URL, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	d := NewIndexerDrainer(client, logr.Discard(), nil)
	progress, err := d.MonitorNodePoolDrainProgress(context.Background(), []string{"c-indexer-1", "c-indexer-2"})
	if err == nil || progress.IsComplete {
		t.Fatalf("progress = %+v, err = %v: want an error and no completion", progress, err)
	}
}

// TestEvaluateNodePoolScaleDownBlocksOnUnreadableHealth asserts a cluster health that cannot
// be read blocks the scale-down (it dereferenced a nil health before).
func TestEvaluateNodePoolScaleDownBlocksOnUnreadableHealth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	client, err := api.NewClient(api.ClientConfig{BaseURL: srv.URL, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	d := NewIndexerDrainer(client, logr.Discard(), nil)
	result, err := d.EvaluateNodePoolScaleDown(context.Background(), &NodePoolScaleDownInfo{
		PoolName: "hot", Roles: []string{constants.OpenSearchRoleData},
		CurrentReplicas: 3, DesiredReplicas: 2, TargetPodNames: []string{"c-indexer-hot-2"},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Feasible || len(result.Blockers) == 0 {
		t.Errorf("result = %+v, want the scale-down blocked", result)
	}
}
