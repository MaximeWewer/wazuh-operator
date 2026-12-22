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
	"fmt"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/metrics"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/drain"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/topology"
	drainstate "github.com/MaximeWewer/wazuh-operator/internal/shared/drain"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// An indexer scale-down removes pods only once their shards have moved to the nodes that
// stay. The drain excludes the removed nodes from shard allocation (and, for
// cluster-manager eligible nodes, from the voting configuration), waits for their shards to
// leave, then lets the StatefulSet scale down. The exclusions stay until the pods are gone,
// so no shard moves back onto them meanwhile. Anything that prevents the drain (pre-checks,
// OpenSearch unreachable, a failed drain) holds the replica change, never skips the drain.
// One drain runs at a time: status.drain.indexer records its target pods.

// eventReasonScaleDownHeld is the warning emitted while a scale-down waits for its drain.
const eventReasonScaleDownHeld = "IndexerScaleDownHeld"

// DrainCheckResult is what CheckScaleDownDrain found about an indexer scale-down.
type DrainCheckResult struct {
	// NeedsDrain reports a scale-down whose pods are drained first.
	NeedsDrain bool
	// DrainInProgress reports a drain still running.
	DrainInProgress bool
	// DrainComplete reports the removed pods hold no shard: the scale-down may go on.
	DrainComplete bool
	// TargetPod lists the pods the scale-down removes, comma-separated.
	TargetPod string
	// Progress is the drain progress, when it was read.
	Progress *drain.DrainProgress
	// Hold reports the replica change must wait: reconcile the indexer with its replicas
	// pinned to HoldReplicas, the StatefulSet's current count.
	Hold         bool
	HoldReplicas int32
	// Requeue asks for a short requeue: a scale-down, its drain or the cleanup after it is
	// under way.
	Requeue bool
}

// IndexerDrainEnabled reports whether indexer scale-downs drain the removed nodes first: on
// unless spec.drain.indexer.enabled is false.
func IndexerDrainEnabled(cluster *wazuhv1.WazuhCluster) bool {
	d := cluster.Spec.Drain
	return d == nil || d.Indexer == nil || d.Indexer.Enabled == nil || *d.Indexer.Enabled
}

// IndexerDrainActive reports whether an indexer drain, or the cleanup after it, is under way.
func IndexerDrainActive(cluster *wazuhv1.WazuhCluster) bool {
	return cluster.Status.Drain != nil && drainActive(cluster.Status.Drain.Indexer)
}

func drainActive(status *wazuhv1.ComponentDrainStatus) bool {
	return status != nil && status.Phase != "" && status.Phase != wazuhv1.DrainPhaseIdle
}

// indexerDrainStatus returns status.drain.indexer, created Idle when missing.
func indexerDrainStatus(cluster *wazuhv1.WazuhCluster) *wazuhv1.ComponentDrainStatus {
	if cluster.Status.Drain == nil {
		cluster.Status.Drain = &wazuhv1.DrainStatus{}
	}
	if cluster.Status.Drain.Indexer == nil {
		cluster.Status.Drain.Indexer = &wazuhv1.ComponentDrainStatus{Phase: wazuhv1.DrainPhaseIdle}
	}
	if cluster.Status.Drain.Indexer.Phase == "" {
		cluster.Status.Drain.Indexer.Phase = wazuhv1.DrainPhaseIdle
	}
	return cluster.Status.Drain.Indexer
}

// splitPods returns the pod names of a comma-separated list.
func splitPods(list string) []string {
	if list == "" {
		return nil
	}
	return strings.Split(list, ",")
}

// allPodsOf reports whether every name is a pod of the StatefulSet stsName.
func allPodsOf(names []string, stsName string) bool {
	if len(names) == 0 {
		return false
	}
	for _, n := range names {
		if !isPodOf(n, stsName) {
			return false
		}
	}
	return true
}

// statefulSetReplicas returns the replicas a StatefulSet is set to.
func statefulSetReplicas(sts *appsv1.StatefulSet) int32 {
	if sts.Spec.Replicas != nil {
		return *sts.Spec.Replicas
	}
	return sts.Status.Replicas
}

// scaleDownPods returns the pods a StatefulSet scaled from current to desired removes.
func scaleDownPods(stsName string, desired, current int32) []string {
	var pods []string
	for i := desired; i < current; i++ {
		pods = append(pods, fmt.Sprintf("%s-%d", stsName, i))
	}
	return pods
}

// ensureDrainer connects to the cluster's OpenSearch and returns its drainer. The drainer
// is built on each call (so it uses this cluster's client and settings, also after an
// operator restart) and keeps the shard count recorded when the drain started.
func (r *IndexerReconciler) ensureDrainer(ctx context.Context, cluster *wazuhv1.WazuhCluster) (*drain.IndexerDrainerImpl, error) {
	if err := r.ensureOpenSearchClient(ctx, cluster); err != nil {
		return nil, err
	}
	var cfg *wazuhv1.IndexerDrainConfig
	if cluster.Spec.Drain != nil {
		cfg = cluster.Spec.Drain.Indexer
	}
	d := drain.NewIndexerDrainer(r.osClient, logf.FromContext(ctx), cfg)
	key := cluster.Namespace + "/" + cluster.Name
	r.drainersMu.Lock()
	defer r.drainersMu.Unlock()
	if r.drainers == nil {
		r.drainers = map[string]*drain.IndexerDrainerImpl{}
	}
	if prev := r.drainers[key]; prev != nil {
		d.SetInitialShardCount(prev.InitialShardCount())
	}
	r.drainers[key] = d
	return d, nil
}

func (r *IndexerReconciler) forgetDrainer(cluster *wazuhv1.WazuhCluster) {
	r.drainersMu.Lock()
	defer r.drainersMu.Unlock()
	delete(r.drainers, cluster.Namespace+"/"+cluster.Name)
}

// CheckScaleDownDrain drains the pods a simple-mode indexer scale-down removes before the
// StatefulSet goes down, and lifts the drain exclusions once they are gone (or the
// scale-down was reverted). While the drain cannot finish, the result holds the replica
// change. In advanced mode each nodePool drains in reconcileNodePoolStatefulSet; this only
// finishes or cancels the drain of the pool that ran one.
func (r *IndexerReconciler) CheckScaleDownDrain(ctx context.Context, cluster *wazuhv1.WazuhCluster) (*DrainCheckResult, error) {
	log := logf.FromContext(ctx)
	result := &DrainCheckResult{}

	if cluster.Spec.Indexer != nil && cluster.Spec.Indexer.IsAdvancedMode() {
		return result, r.settleNodePoolDrain(ctx, cluster, result)
	}

	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, types.NamespacedName{Name: constants.IndexerName(cluster.Name), Namespace: cluster.Namespace}, sts); err != nil {
		if !errors.IsNotFound(err) {
			return nil, fmt.Errorf("failed to get the indexer StatefulSet: %w", err)
		}
		r.settleDrain(ctx, cluster, nil, result)
		return result, nil
	}
	current := statefulSetReplicas(sts)
	desired := cluster.Spec.Indexer.EffectiveReplicas()
	if desired >= current {
		r.settleDrain(ctx, cluster, sts, result)
		return result, nil
	}

	pods := scaleDownPods(sts.Name, desired, current)
	result.TargetPod = strings.Join(pods, ",")
	result.Requeue = true
	if !IndexerDrainEnabled(cluster) {
		log.Info("Indexer drain disabled (spec.drain.indexer.enabled: false), scaling down without moving the shards",
			"pods", pods)
		r.settleDrain(ctx, cluster, sts, result)
		return result, nil
	}

	log.Info("Indexer scale-down detected", "current", current, "desired", desired, "pods", pods)
	result.NeedsDrain = true
	status := indexerDrainStatus(cluster)
	hold, progress := r.advanceDrain(ctx, cluster, status, scaleDownTarget{
		label: "indexer", pods: pods, current: current, desired: desired, clusterManager: true,
	})
	result.Progress = progress
	if hold {
		result.Hold, result.HoldReplicas = true, current
		result.DrainInProgress = drainActive(status)
	} else {
		result.DrainComplete = true
	}
	return result, nil
}

// holdNodePoolScaleDown drains the pods a nodePool scale-down removes and reports whether
// the replica change must wait. A drain of another pool's pods holds it until finished.
func (r *IndexerReconciler) holdNodePoolScaleDown(ctx context.Context, cluster *wazuhv1.WazuhCluster,
	pool *wazuhv1.IndexerNodePoolSpec, current int32) bool {
	log := logf.FromContext(ctx)
	if !IndexerDrainEnabled(cluster) {
		log.Info("Indexer drain disabled (spec.drain.indexer.enabled: false), scaling the nodePool down without moving the shards",
			"pool", pool.Name)
		return false
	}
	label := "nodePool " + pool.Name
	pods := drain.GetNodePoolScaleDownTargets(cluster.Name, pool.Name, current, pool.Replicas)
	status := indexerDrainStatus(cluster)
	stsName := constants.IndexerNodePoolName(cluster.Name, pool.Name)
	if drainActive(status) && !allPodsOf(splitPods(status.TargetPod), stsName) {
		reason := fmt.Sprintf("waiting for the drain of %s to finish (one drain at a time)", status.TargetPod)
		log.Info("NodePool scale-down held", "pool", pool.Name, "reason", reason)
		r.event(cluster, corev1.EventTypeWarning, eventReasonScaleDownHeld,
			fmt.Sprintf("%s scale-down %d -> %d held: %s", label, current, pool.Replicas, reason))
		return true
	}

	d, err := r.ensureDrainer(ctx, cluster)
	if err != nil {
		r.holdScaleDown(ctx, cluster, status, label, fmt.Sprintf("cannot connect to OpenSearch: %v", err))
		return true
	}
	// The cluster-manager count before the scale-down: the spec already declares the new one.
	clusterManagers := r.getTotalClusterManagers(cluster)
	if pool.HasClusterManagerRole() {
		clusterManagers += current - pool.Replicas
	}
	eval, err := d.EvaluateNodePoolScaleDown(ctx, &drain.NodePoolScaleDownInfo{
		PoolName:        pool.Name,
		Roles:           pool.GetRolesAsStrings(),
		CurrentReplicas: current,
		DesiredReplicas: pool.Replicas,
		TargetPodNames:  pods,
	}, clusterManagers)
	if err != nil {
		r.holdScaleDown(ctx, cluster, status, label, err.Error())
		return true
	}
	if !eval.Feasible {
		r.holdScaleDown(ctx, cluster, status, label, strings.Join(eval.Blockers, "; "))
		return true
	}
	if !eval.NeedsDrain {
		log.Info("NodePool scale-down needs no drain", "pool", pool.Name, "reason", eval.SkipReason)
		return false
	}
	hold, _ := r.advanceDrain(ctx, cluster, status, scaleDownTarget{
		label: label, pods: pods, current: current, desired: pool.Replicas,
		clusterManager: pool.HasClusterManagerRole(),
	})
	return hold
}

// settleNodePoolDrain finishes or cancels the drain status.drain.indexer records in
// advanced mode, unless the scale-down of the pool that runs it is still pending.
func (r *IndexerReconciler) settleNodePoolDrain(ctx context.Context, cluster *wazuhv1.WazuhCluster, result *DrainCheckResult) error {
	if sd, err := topology.FindScaleDown(ctx, r.Client, cluster); err != nil {
		return err
	} else if sd != nil {
		result.Requeue = true
	}
	if cluster.Status.Drain == nil || !drainActive(cluster.Status.Drain.Indexer) {
		return nil
	}
	pods := splitPods(cluster.Status.Drain.Indexer.TargetPod)
	var sts *appsv1.StatefulSet
	for i := range cluster.Spec.Indexer.NodePools {
		pool := &cluster.Spec.Indexer.NodePools[i]
		name := constants.IndexerNodePoolName(cluster.Name, pool.Name)
		if !allPodsOf(pods, name) {
			continue
		}
		found := &appsv1.StatefulSet{}
		if err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: cluster.Namespace}, found); err != nil {
			if !errors.IsNotFound(err) {
				return fmt.Errorf("failed to get the indexer StatefulSet %s: %w", name, err)
			}
			break
		}
		if pool.Replicas < statefulSetReplicas(found) {
			// The pool's scale-down is pending: its drain goes on in reconcileNodePoolStatefulSet.
			result.Requeue, result.DrainInProgress = true, true
			return nil
		}
		sts = found
		break
	}
	r.settleDrain(ctx, cluster, sts, result)
	return nil
}

// scaleDownTarget is a scale-down whose pods are drained.
type scaleDownTarget struct {
	label            string // "indexer" or "nodePool <name>", for events
	pods             []string
	current, desired int32
	// clusterManager reports cluster-manager eligible pods, excluded from voting too.
	clusterManager bool
}

// advanceDrain moves the drain of t one step and reports whether the scale-down must wait,
// with the drain progress when it was read.
func (r *IndexerReconciler) advanceDrain(ctx context.Context, cluster *wazuhv1.WazuhCluster,
	status *wazuhv1.ComponentDrainStatus, t scaleDownTarget) (bool, *drain.DrainProgress) {
	log := logf.FromContext(ctx)
	targets := strings.Join(t.pods, ",")

	if drainActive(status) && status.TargetPod != targets {
		// The replicas changed during the drain: drain the pods the scale-down now removes.
		reason := fmt.Sprintf("%s: the scale-down changed while draining %s, draining %s instead", t.label, status.TargetPod, targets)
		if !r.cancelDrain(ctx, cluster, status, reason) {
			return true, nil
		}
	}

	d, err := r.ensureDrainer(ctx, cluster)
	if err != nil {
		r.holdScaleDown(ctx, cluster, status, t.label, fmt.Sprintf("cannot connect to OpenSearch: %v", err))
		return true, nil
	}

	switch status.Phase {
	case wazuhv1.DrainPhaseIdle, "":
		if failures := r.scaleDownFailures(ctx, cluster, t.pods); len(failures) > 0 {
			r.holdScaleDown(ctx, cluster, status, t.label, strings.Join(failures, "; "))
			return true, nil
		}
		status.Phase = wazuhv1.DrainPhaseIdle
		if err := drainstate.StartDrain(status, targets, t.current, t.desired); err != nil {
			r.holdScaleDown(ctx, cluster, status, t.label, err.Error())
			return true, nil
		}
		metrics.RecordDrainStarted(cluster.Name, cluster.Namespace, constants.DrainComponentIndexer)
		r.event(cluster, corev1.EventTypeNormal, constants.DrainEventReasonStarted, fmt.Sprintf(
			"%s scale-down %d -> %d: moving the shards off %s first", t.label, t.current, t.desired, targets))
		fallthrough

	case wazuhv1.DrainPhasePending:
		if err := r.applyScaleDownExclusions(ctx, d, t); err != nil {
			_ = drainstate.MarkFailed(status, fmt.Sprintf("Failed to start the drain of %s: %v", targets, err))
			metrics.RecordDrainFailed(cluster.Name, cluster.Namespace, constants.DrainComponentIndexer)
			r.event(cluster, corev1.EventTypeWarning, constants.DrainEventReasonFailed, fmt.Sprintf(
				"%s: cannot start the drain of %s, scale-down held: %v", t.label, targets, err))
			return true, nil
		}
		_ = drainstate.TransitionTo(status, wazuhv1.DrainPhaseDraining, fmt.Sprintf("Moving the shards off %s", targets))
		return true, nil

	case wazuhv1.DrainPhaseDraining:
		if drainstate.IsTimeout(status, d.GetTimeout()) {
			_ = drainstate.MarkFailed(status, fmt.Sprintf("Shards still on %s after %s", targets, d.GetTimeout()))
			metrics.RecordDrainTimeout(cluster.Name, cluster.Namespace, constants.DrainComponentIndexer)
			metrics.RecordDrainOperation(cluster.Name, cluster.Namespace, constants.DrainComponentIndexer, "failure",
				drainstate.GetDrainDuration(status).Seconds())
			r.event(cluster, corev1.EventTypeWarning, constants.DrainEventReasonTimeout, fmt.Sprintf(
				"%s: shards still on %s after %s, scale-down held; the drain starts again", t.label, targets, d.GetTimeout()))
			return true, nil
		}
		progress, err := d.MonitorNodePoolDrainProgress(ctx, t.pods)
		if err != nil {
			r.holdScaleDown(ctx, cluster, status, t.label, fmt.Sprintf("cannot read the drain progress: %v", err))
			return true, nil
		}
		drainstate.UpdateProgress(status, progress.Percent, progress.Message)
		drainstate.UpdateShardCount(status, progress.ShardsRemaining)
		metrics.RecordDrainProgress(cluster.Name, cluster.Namespace, constants.DrainComponentIndexer, float64(progress.Percent))
		if progress.IsComplete {
			_ = drainstate.TransitionTo(status, wazuhv1.DrainPhaseVerifying, "Verifying no shard is left")
		}
		return true, &progress

	case wazuhv1.DrainPhaseVerifying:
		complete, err := d.VerifyNodePoolDrainComplete(ctx, t.pods)
		if err != nil {
			r.holdScaleDown(ctx, cluster, status, t.label, fmt.Sprintf("cannot verify the drain: %v", err))
			return true, nil
		}
		if !complete {
			// Shards are back (or the exclusion was lifted): exclude the pods again.
			if err := r.applyScaleDownExclusions(ctx, d, t); err != nil {
				r.holdScaleDown(ctx, cluster, status, t.label, fmt.Sprintf("cannot exclude %s again: %v", targets, err))
				return true, nil
			}
			_ = drainstate.TransitionTo(status, wazuhv1.DrainPhaseDraining, fmt.Sprintf("Shards left on %s, draining again", targets))
			return true, nil
		}
		_ = drainstate.MarkComplete(status)
		status.Message = fmt.Sprintf("%s hold no shard: scaling down; they stay excluded until their pods are gone", targets)
		duration := drainstate.GetDrainDuration(status).Seconds()
		metrics.RecordDrainCompleted(cluster.Name, cluster.Namespace, constants.DrainComponentIndexer)
		metrics.RecordDrainOperation(cluster.Name, cluster.Namespace, constants.DrainComponentIndexer, "success", duration)
		metrics.ShardRelocationDuration.WithLabelValues(cluster.Name, cluster.Namespace).Observe(duration)
		r.event(cluster, corev1.EventTypeNormal, constants.DrainEventReasonCompleted, fmt.Sprintf(
			"%s: %s hold no shard, scaling down %d -> %d", t.label, targets, t.current, t.desired))
		log.Info("Indexer drain complete, scaling down", "pods", t.pods)
		return false, nil

	case wazuhv1.DrainPhaseComplete:
		return false, nil

	case wazuhv1.DrainPhaseFailed:
		reason := status.Message
		r.event(cluster, corev1.EventTypeWarning, constants.DrainEventReasonFailed, fmt.Sprintf(
			"%s: the drain of %s failed (%s), scale-down held; retrying", t.label, targets, reason))
		drainstate.Reset(status)
		status.Message = "Retrying after a failed drain: " + reason
		return true, nil

	default:
		// A phase this drain does not use (RollingBack): start again from Idle.
		phase := status.Phase
		drainstate.Reset(status)
		r.holdScaleDown(ctx, cluster, status, t.label, fmt.Sprintf("drain phase %s, starting again", phase))
		return true, nil
	}
}

// holdScaleDown reports a scale-down that waits for its drain.
func (r *IndexerReconciler) holdScaleDown(ctx context.Context, cluster *wazuhv1.WazuhCluster,
	status *wazuhv1.ComponentDrainStatus, label, reason string) {
	logf.FromContext(ctx).Info("Indexer scale-down held", "scope", label, "reason", reason)
	status.Message = "Scale-down held: " + reason
	r.event(cluster, corev1.EventTypeWarning, eventReasonScaleDownHeld, fmt.Sprintf("%s scale-down held: %s", label, reason))
}

// scaleDownFailures returns why the drain of pods cannot start, empty when it can.
func (r *IndexerReconciler) scaleDownFailures(ctx context.Context, cluster *wazuhv1.WazuhCluster, pods []string) []string {
	current, err := r.osClient.GetClusterSetting(ctx, constants.OpenSearchAllocationExcludeNameKey)
	if err != nil {
		return []string{"cannot read the allocation exclusion: " + err.Error()}
	}
	var failures []string
	if current != "" && !slices.ContainsFunc(splitPods(current), func(n string) bool { return !slices.Contains(pods, n) }) {
		current = "" // left by an earlier drain of the same pods
	}
	if current != "" {
		failures = append(failures, fmt.Sprintf("%s is set to %q by another operation",
			constants.OpenSearchAllocationExcludeNameKey, current))
	}
	return append(failures, r.remainingDataNodesFailures(ctx, cluster)...)
}

// applyScaleDownExclusions excludes the pods from shard allocation and, when they are
// cluster-manager eligible, from the voting configuration.
func (r *IndexerReconciler) applyScaleDownExclusions(ctx context.Context, d *drain.IndexerDrainerImpl, t scaleDownTarget) error {
	if err := d.StartNodePoolDrain(ctx, t.pods); err != nil {
		return err
	}
	if !t.clusterManager {
		return nil
	}
	nodes, err := r.osClient.ListNodes(ctx)
	if err != nil {
		return err
	}
	excluded, err := r.osClient.GetVotingConfigExclusions(ctx)
	if err != nil {
		return err
	}
	var toExclude []string
	remaining := 0
	for _, n := range nodes {
		if !n.IsClusterManagerEligible() {
			continue
		}
		if !slices.Contains(t.pods, n.Name) {
			remaining++
		} else if !slices.Contains(excluded, n.Name) {
			toExclude = append(toExclude, n.Name)
		}
	}
	if len(toExclude) == 0 {
		return nil
	}
	if remaining == 0 {
		return fmt.Errorf("no cluster-manager eligible node would remain")
	}
	return r.osClient.AddVotingConfigExclusions(ctx, toExclude)
}

// clearScaleDownExclusions lifts the allocation and voting exclusions that name only pods;
// exclusions set by another operation are left.
func (r *IndexerReconciler) clearScaleDownExclusions(ctx context.Context, cluster *wazuhv1.WazuhCluster, pods []string) error {
	if err := r.ensureOpenSearchClient(ctx, cluster); err != nil {
		return err
	}
	osc := r.osClient
	only := func(names []string) bool {
		return len(names) > 0 && !slices.ContainsFunc(names, func(n string) bool { return !slices.Contains(pods, n) })
	}
	current, err := osc.GetClusterSetting(ctx, constants.OpenSearchAllocationExcludeNameKey)
	if err != nil {
		return err
	}
	if only(splitPods(current)) {
		if err := osc.ClearAllocationExclusion(ctx); err != nil {
			return err
		}
	}
	excluded, err := osc.GetVotingConfigExclusions(ctx)
	if err != nil {
		return err
	}
	if only(excluded) {
		return osc.ClearVotingConfigExclusions(ctx)
	}
	return nil
}

// settleDrain ends the drain status.drain.indexer records when no scale-down of its pods is
// pending: once a completed drain's pods are gone it lifts the exclusions, otherwise (the
// scale-down was reverted or changed) it cancels the drain. sts is the StatefulSet of the
// drained pods, nil when it is gone.
func (r *IndexerReconciler) settleDrain(ctx context.Context, cluster *wazuhv1.WazuhCluster,
	sts *appsv1.StatefulSet, result *DrainCheckResult) {
	if cluster.Status.Drain == nil || !drainActive(cluster.Status.Drain.Indexer) {
		return
	}
	status := cluster.Status.Drain.Indexer
	pods := splitPods(status.TargetPod)
	if status.Phase == wazuhv1.DrainPhaseComplete && status.TargetReplicas != nil && sts != nil &&
		statefulSetReplicas(sts) == *status.TargetReplicas {
		if sts.Status.Replicas > *status.TargetReplicas {
			status.Message = fmt.Sprintf("Waiting for %s to stop; they stay excluded until then", status.TargetPod)
			result.Requeue = true
			return
		}
		if err := r.clearScaleDownExclusions(ctx, cluster, pods); err != nil {
			status.Message = "Cannot lift the drain exclusions: " + err.Error()
			r.event(cluster, corev1.EventTypeWarning, constants.DrainEventReasonFailed, fmt.Sprintf(
				"Indexer scale-down done but its exclusions of %s cannot be lifted yet: %v", status.TargetPod, err))
			result.Requeue = true
			return
		}
		r.event(cluster, corev1.EventTypeNormal, constants.DrainEventReasonShardsRelocated, fmt.Sprintf(
			"Indexer scale-down done: %s removed, exclusions lifted", status.TargetPod))
		metrics.ResetDrainMetrics(cluster.Name, cluster.Namespace, constants.DrainComponentIndexer)
		drainstate.Reset(status)
		status.Message = "Last scale-down drained and done"
		r.forgetDrainer(cluster)
		return
	}
	if !r.cancelDrain(ctx, cluster, status, fmt.Sprintf(
		"Indexer drain of %s canceled: the scale-down that needed it is no longer requested", status.TargetPod)) {
		result.Requeue = true
	}
}

// cancelDrain lifts the exclusions of the drain status records and resets it; it reports
// false (and keeps the status) when the exclusions cannot be lifted.
func (r *IndexerReconciler) cancelDrain(ctx context.Context, cluster *wazuhv1.WazuhCluster,
	status *wazuhv1.ComponentDrainStatus, reason string) bool {
	if err := r.clearScaleDownExclusions(ctx, cluster, splitPods(status.TargetPod)); err != nil {
		status.Message = "Cannot lift the drain exclusions: " + err.Error()
		r.event(cluster, corev1.EventTypeWarning, constants.DrainEventReasonFailed, fmt.Sprintf(
			"%s, but its exclusions cannot be lifted yet: %v", reason, err))
		return false
	}
	logf.FromContext(ctx).Info("Indexer drain canceled", "reason", reason)
	r.event(cluster, corev1.EventTypeNormal, constants.DrainEventReasonRollback, reason)
	metrics.ResetDrainMetrics(cluster.Name, cluster.Namespace, constants.DrainComponentIndexer)
	drainstate.Reset(status)
	status.Message = reason
	r.forgetDrainer(cluster)
	return true
}
