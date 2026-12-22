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
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/api"
)

func simpleCluster(replicas int32) *wazuhv1.WazuhCluster {
	return &wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns"},
		Spec: wazuhv1.WazuhClusterSpec{Indexer: &wazuhv1.WazuhIndexerClusterSpec{
			Replicas: replicas, StorageSize: "50Gi",
		}},
	}
}

func simpleNodes() []api.ClusterNode {
	return []api.ClusterNode{
		{Name: "c-indexer-0", Role: "dim", ClusterManager: "*"},
		{Name: "c-indexer-1", Role: "dim"},
		{Name: "c-indexer-2", Role: "dim"},
	}
}

// setStatefulSet sets the replicas of a StatefulSet in its spec and status.
func setStatefulSet(t *testing.T, r *IndexerReconciler, name string, spec, status int32) {
	t.Helper()
	ctx := context.Background()
	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: "ns"}, sts); err != nil {
		t.Fatal(err)
	}
	sts.Spec.Replicas = new(spec)
	if err := r.Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
	sts.Status.Replicas, sts.Status.ReadyReplicas = status, status
	if err := r.Status().Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
}

func checkDrain(t *testing.T, r *IndexerReconciler, cluster *wazuhv1.WazuhCluster) *DrainCheckResult {
	t.Helper()
	res, err := r.CheckScaleDownDrain(context.Background(), cluster)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func drainPhase(cluster *wazuhv1.WazuhCluster) wazuhv1.DrainPhase {
	if cluster.Status.Drain == nil || cluster.Status.Drain.Indexer == nil {
		return ""
	}
	return cluster.Status.Drain.Indexer.Phase
}

func hasWarning(rec *record.FakeRecorder, reason string) bool {
	for {
		select {
		case e := <-rec.Events:
			if strings.HasPrefix(e, "Warning "+reason) {
				return true
			}
		default:
			return false
		}
	}
}

func TestIndexerDrainEnabledByDefault(t *testing.T) {
	cluster := simpleCluster(1)
	if !IndexerDrainEnabled(cluster) {
		t.Error("drain off without spec.drain")
	}
	cluster.Spec.Drain = &wazuhv1.DrainConfiguration{Indexer: &wazuhv1.IndexerDrainConfig{}}
	if !IndexerDrainEnabled(cluster) {
		t.Error("drain off with an empty spec.drain.indexer")
	}
	cluster.Spec.Drain.Indexer.Enabled = new(false)
	if IndexerDrainEnabled(cluster) {
		t.Error("drain on with enabled: false")
	}
}

// TestSimpleScaleDownDrainsEveryRemovedPod asserts a 3 -> 1 scale-down drains both removed
// pods (not only the highest one), holds the replicas until they hold no shard, and keeps
// their exclusions until the pods are gone.
func TestSimpleScaleDownDrainsEveryRemovedPod(t *testing.T) {
	fos := &fakeOpenSearch{
		health: "green", nodes: simpleNodes(), shardBytes: 1 << 20,
		shards: map[string]int{"c-indexer-0": 2, "c-indexer-1": 2, "c-indexer-2": 2},
	}
	r := migrationTestReconciler(t, fos, indexerStatefulSet("c-indexer", 3, ""))
	cluster := simpleCluster(1)

	res := checkDrain(t, r, cluster)
	if !res.Hold || res.HoldReplicas != 3 || res.TargetPod != "c-indexer-1,c-indexer-2" {
		t.Fatalf("result = %+v, want the replicas held at 3 for c-indexer-1,c-indexer-2", res)
	}
	if fos.exclude != "c-indexer-1,c-indexer-2" {
		t.Fatalf("allocation exclusion = %q", fos.exclude)
	}
	if !slices.Contains(fos.voting, "c-indexer-1") || !slices.Contains(fos.voting, "c-indexer-2") {
		t.Fatalf("voting exclusions = %v", fos.voting)
	}

	r.drainers = nil // operator restart: the drainer is rebuilt
	if res := checkDrain(t, r, cluster); !res.Hold || drainPhase(cluster) != wazuhv1.DrainPhaseDraining {
		t.Fatalf("shards left, result = %+v, phase %s", res, drainPhase(cluster))
	}

	fos.shards = map[string]int{"c-indexer-0": 6}
	if res := checkDrain(t, r, cluster); !res.Hold || drainPhase(cluster) != wazuhv1.DrainPhaseVerifying {
		t.Fatalf("result = %+v, phase %s, want verifying", res, drainPhase(cluster))
	}
	if res := checkDrain(t, r, cluster); res.Hold || !res.DrainComplete {
		t.Fatalf("drained, result = %+v, want the scale-down to go on", res)
	}
	if fos.exclude == "" || len(fos.voting) == 0 {
		t.Fatal("exclusions lifted before the scale-down")
	}

	setStatefulSet(t, r, "c-indexer", 1, 3) // pods terminating
	if res := checkDrain(t, r, cluster); res.Hold || !res.Requeue {
		t.Fatalf("result = %+v", res)
	}
	if fos.exclude == "" || len(fos.voting) == 0 || drainPhase(cluster) != wazuhv1.DrainPhaseComplete {
		t.Fatalf("exclusions lifted before the pods were gone: allocation %q, voting %v", fos.exclude, fos.voting)
	}

	setStatefulSet(t, r, "c-indexer", 1, 1)
	checkDrain(t, r, cluster)
	if fos.exclude != "" || len(fos.voting) > 0 {
		t.Errorf("exclusions left: allocation %q, voting %v", fos.exclude, fos.voting)
	}
	if drainPhase(cluster) != wazuhv1.DrainPhaseIdle {
		t.Errorf("phase = %s, want Idle", drainPhase(cluster))
	}
}

// TestSimpleScaleDownHeld asserts a scale-down whose drain cannot start or go on keeps the
// replicas, with a warning, instead of removing the pods undrained.
func TestSimpleScaleDownHeld(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(*fakeOpenSearch, *wazuhv1.WazuhCluster)
	}{
		"replicas need more nodes": {setup: func(f *fakeOpenSearch, _ *wazuhv1.WazuhCluster) { f.replicas = 2 }},
		"cluster yellow":           {setup: func(f *fakeOpenSearch, _ *wazuhv1.WazuhCluster) { f.health = "yellow" }},
		"OpenSearch unreachable":   {setup: func(f *fakeOpenSearch, _ *wazuhv1.WazuhCluster) { f.down = true }},
		"foreign exclusion":        {setup: func(f *fakeOpenSearch, _ *wazuhv1.WazuhCluster) { f.exclude = "other-node" }},
		"drain enabled explicitly, OpenSearch unreachable": {setup: func(f *fakeOpenSearch, c *wazuhv1.WazuhCluster) {
			f.down = true
			c.Spec.Drain = &wazuhv1.DrainConfiguration{Indexer: &wazuhv1.IndexerDrainConfig{Enabled: new(true)}}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			fos := &fakeOpenSearch{health: "green", nodes: simpleNodes(), shardBytes: 1 << 20,
				shards: map[string]int{"c-indexer-2": 2}}
			cluster := simpleCluster(2)
			tc.setup(fos, cluster)
			r := migrationTestReconciler(t, fos, indexerStatefulSet("c-indexer", 3, ""))
			rec := record.NewFakeRecorder(20)
			r.Recorder = rec
			res := checkDrain(t, r, cluster)
			if !res.Hold || res.HoldReplicas != 3 {
				t.Fatalf("result = %+v, want the replicas held at 3", res)
			}
			if len(fos.writes) > 0 {
				t.Errorf("writes = %v, want none", fos.writes)
			}
			if !hasWarning(rec, eventReasonScaleDownHeld) {
				t.Error("no warning event")
			}
			if msg := cluster.Status.Drain.Indexer.Message; !strings.HasPrefix(msg, "Scale-down held") {
				t.Errorf("status message = %q", msg)
			}
		})
	}
}

// TestSimpleScaleDownDrainDisabled asserts enabled: false scales down without a drain.
func TestSimpleScaleDownDrainDisabled(t *testing.T) {
	fos := &fakeOpenSearch{down: true}
	cluster := simpleCluster(2)
	cluster.Spec.Drain = &wazuhv1.DrainConfiguration{Indexer: &wazuhv1.IndexerDrainConfig{Enabled: new(false)}}
	r := migrationTestReconciler(t, fos, indexerStatefulSet("c-indexer", 3, ""))
	if res := checkDrain(t, r, cluster); res.Hold {
		t.Errorf("result = %+v, want no hold", res)
	}
}

// TestFailedDrainHoldsThenRetries asserts a failed drain holds the scale-down and starts
// again from Idle on the next reconcile.
func TestFailedDrainHoldsThenRetries(t *testing.T) {
	fos := &fakeOpenSearch{health: "green", nodes: simpleNodes(), shardBytes: 1 << 20,
		shards: map[string]int{"c-indexer-2": 2}}
	r := migrationTestReconciler(t, fos, indexerStatefulSet("c-indexer", 3, ""))
	rec := record.NewFakeRecorder(20)
	r.Recorder = rec
	cluster := simpleCluster(2)
	cluster.Status.Drain = &wazuhv1.DrainStatus{Indexer: &wazuhv1.ComponentDrainStatus{
		Phase: wazuhv1.DrainPhaseFailed, TargetPod: "c-indexer-2", Message: "timed out"}}

	if res := checkDrain(t, r, cluster); !res.Hold || drainPhase(cluster) != wazuhv1.DrainPhaseIdle {
		t.Fatalf("result = %+v, phase %s: want held and reset to Idle", res, drainPhase(cluster))
	}
	if !hasWarning(rec, "DrainFailed") {
		t.Error("no warning event")
	}
	if res := checkDrain(t, r, cluster); !res.Hold || drainPhase(cluster) != wazuhv1.DrainPhaseDraining {
		t.Fatalf("result = %+v, phase %s: want the drain started again", res, drainPhase(cluster))
	}
	if fos.exclude != "c-indexer-2" {
		t.Errorf("allocation exclusion = %q", fos.exclude)
	}
}

// TestDrainMonitorErrorIsNotComplete asserts shard counts that cannot be read keep the
// drain running and the scale-down held.
func TestDrainMonitorErrorIsNotComplete(t *testing.T) {
	fos := &fakeOpenSearch{health: "green", nodes: simpleNodes(), shardBytes: 1 << 20,
		shards: map[string]int{"c-indexer-2": 2}}
	r := migrationTestReconciler(t, fos, indexerStatefulSet("c-indexer", 3, ""))
	cluster := simpleCluster(2)
	checkDrain(t, r, cluster)
	fos.shardsDown = true
	for range 3 {
		if res := checkDrain(t, r, cluster); !res.Hold {
			t.Fatalf("result = %+v, want held", res)
		}
	}
	if drainPhase(cluster) != wazuhv1.DrainPhaseDraining {
		t.Errorf("phase = %s, want Draining", drainPhase(cluster))
	}
}

// TestRevertedScaleDownCancelsDrain asserts restoring the replicas during a drain lifts its
// exclusions and resets the drain status.
func TestRevertedScaleDownCancelsDrain(t *testing.T) {
	fos := &fakeOpenSearch{health: "green", nodes: simpleNodes(), shardBytes: 1 << 20,
		shards: map[string]int{"c-indexer-2": 2}}
	r := migrationTestReconciler(t, fos, indexerStatefulSet("c-indexer", 3, ""))
	cluster := simpleCluster(2)
	checkDrain(t, r, cluster)
	if fos.exclude != "c-indexer-2" {
		t.Fatalf("allocation exclusion = %q", fos.exclude)
	}
	cluster.Spec.Indexer.Replicas = 3
	if res := checkDrain(t, r, cluster); res.Hold {
		t.Errorf("result = %+v", res)
	}
	if fos.exclude != "" || len(fos.voting) > 0 || drainPhase(cluster) != wazuhv1.DrainPhaseIdle {
		t.Errorf("after the revert: allocation %q, voting %v, phase %s", fos.exclude, fos.voting, drainPhase(cluster))
	}
}

// TestScaleDownChangedDuringDrain asserts a lower target during a drain drains the new set
// of pods.
func TestScaleDownChangedDuringDrain(t *testing.T) {
	fos := &fakeOpenSearch{health: "green", nodes: simpleNodes(), shardBytes: 1 << 20,
		shards: map[string]int{"c-indexer-1": 2, "c-indexer-2": 2}}
	r := migrationTestReconciler(t, fos, indexerStatefulSet("c-indexer", 3, ""))
	cluster := simpleCluster(2)
	checkDrain(t, r, cluster)
	cluster.Spec.Indexer.Replicas = 1
	if res := checkDrain(t, r, cluster); !res.Hold {
		t.Fatalf("result = %+v", res)
	}
	if fos.exclude != "c-indexer-1,c-indexer-2" || cluster.Status.Drain.Indexer.TargetPod != "c-indexer-1,c-indexer-2" {
		t.Errorf("allocation exclusion %q, target %q", fos.exclude, cluster.Status.Drain.Indexer.TargetPod)
	}
}

// TestNodePoolsDrainOneAtATime asserts two pools scaling down in the same pass do not share
// one drain: the second waits until the first pool's pods are gone, then drains its own.
// The pool names prefix each other on purpose.
func TestNodePoolsDrainOneAtATime(t *testing.T) {
	ctx := context.Background()
	fos := &fakeOpenSearch{
		health: "green", dataNodes: 4, shardBytes: 1 << 20,
		nodes: []api.ClusterNode{
			{Name: "c-indexer-hot-0", Role: "d"}, {Name: "c-indexer-hot-1", Role: "d"},
			{Name: "c-indexer-hot-data-0", Role: "d"}, {Name: "c-indexer-hot-data-1", Role: "d"},
		},
		shards: map[string]int{"c-indexer-hot-1": 2, "c-indexer-hot-data-1": 2},
	}
	data := []wazuhv1.IndexerNodeRole{wazuhv1.IndexerNodeRoleData}
	cluster := &wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns"},
		Spec: wazuhv1.WazuhClusterSpec{Indexer: &wazuhv1.WazuhIndexerClusterSpec{NodePools: []wazuhv1.IndexerNodePoolSpec{
			{Name: "hot", Replicas: 1, StorageSize: "50Gi", Roles: data},
			{Name: "hot-data", Replicas: 1, StorageSize: "50Gi", Roles: data},
		}}},
	}
	hot, hotData := &cluster.Spec.Indexer.NodePools[0], &cluster.Spec.Indexer.NodePools[1]
	r := migrationTestReconciler(t, fos,
		indexerStatefulSet("c-indexer-hot", 2, "hot"), indexerStatefulSet("c-indexer-hot-data", 2, "hot-data"))

	if !r.holdNodePoolScaleDown(ctx, cluster, hot, 2) || !r.holdNodePoolScaleDown(ctx, cluster, hotData, 2) {
		t.Fatal("a scale-down went on undrained")
	}
	if fos.exclude != "c-indexer-hot-1" || cluster.Status.Drain.Indexer.TargetPod != "c-indexer-hot-1" {
		t.Fatalf("allocation exclusion %q, target %q: want the hot pool only", fos.exclude, cluster.Status.Drain.Indexer.TargetPod)
	}

	fos.shards = map[string]int{"c-indexer-hot-0": 2, "c-indexer-hot-data-1": 2}
	r.holdNodePoolScaleDown(ctx, cluster, hot, 2) // verifying
	if r.holdNodePoolScaleDown(ctx, cluster, hot, 2) {
		t.Fatal("the drained hot pool is still held")
	}
	if !r.holdNodePoolScaleDown(ctx, cluster, hotData, 2) {
		t.Fatal("hot-data scaled down on the hot pool's drain")
	}

	setStatefulSet(t, r, "c-indexer-hot", 1, 1)
	checkDrain(t, r, cluster)
	if fos.exclude != "" || drainPhase(cluster) != wazuhv1.DrainPhaseIdle {
		t.Fatalf("after the hot scale-down: allocation %q, phase %s", fos.exclude, drainPhase(cluster))
	}
	if !r.holdNodePoolScaleDown(ctx, cluster, hotData, 2) || fos.exclude != "c-indexer-hot-data-1" {
		t.Errorf("hot-data drain not started: allocation exclusion %q", fos.exclude)
	}
}

// TestNodePoolScaleDownHeldWithoutOpenSearch asserts an unreachable OpenSearch holds a
// nodePool scale-down instead of letting it go on undrained.
func TestNodePoolScaleDownHeldWithoutOpenSearch(t *testing.T) {
	fos := &fakeOpenSearch{down: true}
	cluster := poolsCluster("50Gi")
	cluster.Spec.Indexer.NodePools[0].Replicas = 4
	r := migrationTestReconciler(t, fos, indexerStatefulSet("c-indexer-hot", 5, "hot"))
	if !r.holdNodePoolScaleDown(context.Background(), cluster, &cluster.Spec.Indexer.NodePools[0], 5) {
		t.Error("scale-down went on without OpenSearch")
	}
}
