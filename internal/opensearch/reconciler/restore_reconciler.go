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
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	retry "k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/api"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/security"
	"github.com/MaximeWewer/wazuh-operator/internal/telemetry"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

const (
	// RestoreFinalizer is the finalizer for restores
	RestoreFinalizer = "opensearchrestore.resources.wazuh.com/finalizer"
)

// RestoreReconciler handles reconciliation of OpenSearch restore operations
type RestoreReconciler struct {
	client.Client
	Scheme        *runtime.Scheme
	Recorder      record.EventRecorder
	ClientFactory *security.OpenSearchClientFactory

	// probeFailures counts consecutive failed progress checks per restore.
	probeMu       sync.Mutex
	probeFailures map[types.UID]int
}

// NewRestoreReconciler creates a new RestoreReconciler
func NewRestoreReconciler(c client.Client, scheme *runtime.Scheme, recorder record.EventRecorder) *RestoreReconciler {
	return &RestoreReconciler{
		Client:   c,
		Scheme:   scheme,
		Recorder: recorder,
	}
}

// WithClientFactory sets the OpenSearch client factory
func (r *RestoreReconciler) WithClientFactory(factory *security.OpenSearchClientFactory) *RestoreReconciler {
	r.ClientFactory = factory
	return r
}

// Reconcile reconciles an OpenSearch restore operation
func (r *RestoreReconciler) Reconcile(ctx context.Context, restore *wazuhv1.OpenSearchRestore) (reconcileErr error) {
	ctx, span := telemetry.Tracer().Start(ctx, "RestoreReconciler.Reconcile",
		telemetry.WithAttributes(
			attribute.String("resource.name", restore.Name),
			attribute.String("resource.namespace", restore.Namespace),
		))
	defer span.End()
	defer func() {
		if reconcileErr != nil {
			telemetry.RecordError(span, reconcileErr)
		}
	}()

	log := logf.FromContext(ctx)

	// Handle finalizer
	if !controllerutil.ContainsFinalizer(restore, RestoreFinalizer) {
		controllerutil.AddFinalizer(restore, RestoreFinalizer)
		if err := r.Update(ctx, restore); err != nil {
			return fmt.Errorf("failed to add finalizer: %w", err)
		}
	}

	// Check if being deleted
	if !restore.DeletionTimestamp.IsZero() {
		return r.handleDeletion(ctx, restore)
	}

	// Skip if already completed or failed
	if restore.Status.Phase == wazuhv1.OpenSearchRestorePhaseCompleted || restore.Status.Phase == wazuhv1.OpenSearchRestorePhaseFailed {
		return nil
	}

	if r.ClientFactory == nil {
		return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhasePending, "Waiting for OpenSearch client factory")
	}

	if len(restore.Spec.ClusterRefs) == 0 {
		return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseFailed, "no cluster references configured")
	}
	// One-shot restore: target the first cluster ref. Restore on multiple
	// clusters runs as a separate CR per cluster.
	apiClient, err := r.ClientFactory.GetClientForClusterRef(ctx, restore.Spec.ClusterRefs[0])
	if err != nil {
		r.recordEvent(restore, corev1.EventTypeWarning, "SyncFailed", fmt.Sprintf("Failed to get OpenSearch client: %v", err))
		return fmt.Errorf("failed to get OpenSearch client: %w", err)
	}

	snapshotsAPI := api.NewSnapshotsAPI(apiClient)

	// Phase: Validating
	if restore.Status.Phase == "" || restore.Status.Phase == wazuhv1.OpenSearchRestorePhasePending {
		if err := r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseValidating, "Validating snapshot and repository"); err != nil {
			log.Error(err, "Failed to update status")
		}

		// Validate repository exists
		repo, err := snapshotsAPI.GetRepository(ctx, restore.Spec.Repository)
		if err != nil {
			r.recordEvent(restore, corev1.EventTypeWarning, "SyncFailed", fmt.Sprintf("Failed to check repository: %v", err))
			return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseFailed, fmt.Sprintf("Failed to check repository: %v", err))
		}
		if repo == nil {
			r.recordEvent(restore, corev1.EventTypeWarning, "SyncFailed", fmt.Sprintf("Repository '%s' not found", restore.Spec.Repository))
			return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseFailed, fmt.Sprintf("Repository '%s' not found", restore.Spec.Repository))
		}

		// Validate snapshot exists
		snapshot, err := snapshotsAPI.GetSnapshot(ctx, restore.Spec.Repository, restore.Spec.Snapshot)
		if err != nil {
			return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseFailed, fmt.Sprintf("Failed to check snapshot: %v", err))
		}
		if snapshot == nil {
			return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseFailed, fmt.Sprintf("Snapshot '%s' not found in repository '%s'", restore.Spec.Snapshot, restore.Spec.Repository))
		}

		// Check snapshot state
		if snapshot.State != constants.OpenSearchSnapshotStateSuccess && snapshot.State != constants.OpenSearchSnapshotStatePartial {
			return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseFailed, fmt.Sprintf("Snapshot is not in a restorable state: %s", snapshot.State))
		}

		log.Info("Validation passed", "repository", restore.Spec.Repository, "snapshot", restore.Spec.Snapshot)
	}

	// Phase: Execute restore if not already started
	if restore.Status.Phase == wazuhv1.OpenSearchRestorePhaseValidating {
		log.Info("Starting restore", "repository", restore.Spec.Repository, "snapshot", restore.Spec.Snapshot)

		now := metav1.Now()
		restore.Status.StartTime = &now

		if err := r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseInProgress, "Restoring indices"); err != nil {
			log.Error(err, "Failed to update status")
		}

		// Build restore options
		opts := api.RestoreOptions{
			Indices:            restore.Spec.Indices,
			IgnoreUnavailable:  ptr.Deref(restore.Spec.IgnoreUnavailable, true),
			IncludeGlobalState: restore.Spec.IncludeGlobalState,
			RenamePattern:      restore.Spec.RenamePattern,
			RenameReplacement:  restore.Spec.RenameReplacement,
			Partial:            restore.Spec.Partial,
		}

		// Convert index settings
		if len(restore.Spec.IndexSettings) > 0 {
			opts.IndexSettings = make(map[string]any)
			for k, v := range restore.Spec.IndexSettings {
				opts.IndexSettings[k] = v
			}
		}

		expected, err := r.expectedIndices(ctx, restore, snapshotsAPI)
		if err != nil {
			return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseFailed, err.Error())
		}

		// Execute restore (asynchronous: OpenSearch answers {"accepted":true})
		if _, err := snapshotsAPI.RestoreSnapshot(ctx, restore.Spec.Repository, restore.Spec.Snapshot, opts); err != nil {
			r.recordEvent(restore, corev1.EventTypeWarning, "SyncFailed", fmt.Sprintf("Failed to restore snapshot: %v", err))
			return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseFailed, fmt.Sprintf("Failed to restore snapshot: %v", err))
		}

		restore.Status.RestoredIndices = expected
		restore.Status.Shards = &wazuhv1.ShardStats{}
		log.Info("Restore accepted", "indices", expected)
		if err := r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseInProgress, "Restore accepted, waiting for shard recovery"); err != nil {
			return err
		}
	}

	// Monitor restore progress
	return r.monitorRestoreProgress(ctx, restore, snapshotsAPI)
}

// recordEvent emits an event if the recorder is available
func (r *RestoreReconciler) recordEvent(restore *wazuhv1.OpenSearchRestore, eventType, reason, message string) {
	if r.Recorder != nil {
		r.Recorder.Event(restore, eventType, reason, message)
	}
}

// maxRestoreProbeFailures is how many consecutive polls may fail to read
// the restored shards (API error or indices still missing) before the restore
// is reported Failed.
const maxRestoreProbeFailures = 10

// expectedIndices returns the indices the restore creates: the snapshot
// indices matching spec.indices, renamed with renamePattern/renameReplacement.
func (r *RestoreReconciler) expectedIndices(ctx context.Context, restore *wazuhv1.OpenSearchRestore, snapshotsAPI *api.SnapshotsAPI) ([]string, error) {
	snapshot, err := snapshotsAPI.GetSnapshot(ctx, restore.Spec.Repository, restore.Spec.Snapshot)
	if err != nil {
		return nil, fmt.Errorf("failed to read snapshot: %w", err)
	}
	if snapshot == nil {
		return nil, fmt.Errorf("snapshot '%s' not found in repository '%s'", restore.Spec.Snapshot, restore.Spec.Repository)
	}
	return expectedRestoredIndices(snapshot.Indices, restore.Spec.Indices, restore.Spec.RenamePattern, restore.Spec.RenameReplacement)
}

// expectedRestoredIndices mirrors the OpenSearch restore index selection:
// comma-separated patterns with "*" wildcards and "-" exclusions (empty means
// all), then the optional rename (Java-style "$1" group references).
func expectedRestoredIndices(snapshotIndices, patterns []string, renamePattern, renameReplacement string) ([]string, error) {
	var terms []string
	for _, p := range patterns {
		for t := range strings.SplitSeq(p, ",") {
			if t = strings.TrimSpace(t); t != "" && t != "_all" {
				terms = append(terms, t)
			}
		}
	}

	var rename *regexp.Regexp
	if renamePattern != "" {
		re, err := regexp.Compile(renamePattern)
		if err != nil {
			return nil, fmt.Errorf("invalid renamePattern: %w", err)
		}
		rename = re
	}
	replacement := javaGroupRef.ReplaceAllString(renameReplacement, "$${$1}")

	seen := map[string]bool{}
	var out []string
	for _, idx := range snapshotIndices {
		if !indexSelected(idx, terms) {
			continue
		}
		name := idx
		if rename != nil {
			name = rename.ReplaceAllString(idx, replacement)
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out, nil
}

var javaGroupRef = regexp.MustCompile(`\$(\d+)`)

func indexSelected(index string, terms []string) bool {
	if len(terms) == 0 {
		return true
	}
	selected := false
	for i, t := range terms {
		if strings.HasPrefix(t, "-") && i > 0 {
			if matched, _ := path.Match(t[1:], index); matched {
				selected = false
			}
			continue
		}
		if matched, _ := path.Match(t, index); matched {
			// Wildcards do not expand to dot-prefixed (system/hidden) indices
			// unless the pattern itself starts with a dot.
			if strings.HasPrefix(index, ".") && !strings.HasPrefix(t, ".") && strings.Contains(t, "*") {
				continue
			}
			selected = true
		}
	}
	return selected
}

// restoreProgress is the outcome of one look at the restored shards.
type restoreProgress struct {
	done    bool
	failed  bool
	missing []string
	message string
	stats   wazuhv1.ShardStats
}

// evaluateRestoreShards decides whether every primary shard of every
// expected index has been recovered from the snapshot. Replicas are not
// required (they may stay unassigned on small clusters).
func evaluateRestoreShards(expected []string, shards []api.RestoreShard) restoreProgress {
	byIndex := map[string][]api.RestoreShard{}
	for _, s := range shards {
		byIndex[s.Index] = append(byIndex[s.Index], s)
	}

	var p restoreProgress
	var failed, pending []string
	for _, idx := range expected {
		rows := byIndex[idx]
		primaries := 0
		for _, s := range rows {
			if s.PriRep != "p" {
				continue
			}
			primaries++
			p.stats.Total++
			switch {
			case s.State == "STARTED" || s.State == "RELOCATING":
				p.stats.Successful++
			case s.State == "UNASSIGNED" && s.UnassignedReason == "ALLOCATION_FAILED":
				p.stats.Failed++
				failed = append(failed, fmt.Sprintf("%s[%s]", idx, s.Shard))
			default:
				pending = append(pending, fmt.Sprintf("%s[%s]", idx, s.Shard))
			}
		}
		if primaries == 0 {
			p.missing = append(p.missing, idx)
		}
	}

	switch {
	case len(failed) > 0:
		p.failed = true
		p.message = fmt.Sprintf("Restore failed for %d primary shard(s): %s", len(failed), strings.Join(failed, ", "))
	case len(p.missing) > 0:
		p.message = fmt.Sprintf("Waiting for %d index(es) to appear: %s", len(p.missing), strings.Join(p.missing, ", "))
	case len(pending) > 0:
		p.message = fmt.Sprintf("Restore in progress: %d/%d primary shards recovered", p.stats.Successful, p.stats.Total)
	default:
		p.done = true
		p.message = fmt.Sprintf("Restore completed: %d index(es), %d primary shards recovered", len(expected), p.stats.Total)
	}
	return p
}

// probeFailure counts a failed look at the restored shards and reports
// whether the failure streak reached maxRestoreProbeFailures.
func (r *RestoreReconciler) probeFailure(uid types.UID) (int, bool) {
	r.probeMu.Lock()
	defer r.probeMu.Unlock()
	if r.probeFailures == nil {
		r.probeFailures = map[types.UID]int{}
	}
	r.probeFailures[uid]++
	n := r.probeFailures[uid]
	return n, n >= maxRestoreProbeFailures
}

func (r *RestoreReconciler) resetProbe(uid types.UID) {
	r.probeMu.Lock()
	defer r.probeMu.Unlock()
	delete(r.probeFailures, uid)
}

// monitorRestoreProgress tracks the asynchronous restore through the shards
// of every restored index and only reports Completed once all their primary
// shards are recovered.
func (r *RestoreReconciler) monitorRestoreProgress(ctx context.Context, restore *wazuhv1.OpenSearchRestore, snapshotsAPI *api.SnapshotsAPI) error {
	log := logf.FromContext(ctx)

	// The restore request may have been sent without its outcome being
	// recorded (status update lost): recompute the expected indices.
	if restore.Status.Shards == nil {
		expected, err := r.expectedIndices(ctx, restore, snapshotsAPI)
		if err != nil {
			return err
		}
		restore.Status.RestoredIndices = expected
		restore.Status.Shards = &wazuhv1.ShardStats{}
	}

	var progress restoreProgress
	if len(restore.Status.RestoredIndices) == 0 {
		progress = restoreProgress{done: true, message: "Restore completed (no matching indices to restore)"}
	} else {
		shards, err := snapshotsAPI.GetIndicesShards(ctx, restore.Status.RestoredIndices)
		if err != nil {
			n, exhausted := r.probeFailure(restore.UID)
			log.Error(err, "Failed to read restored shards", "attempt", n)
			if exhausted {
				r.resetProbe(restore.UID)
				return r.finishRestore(ctx, restore, wazuhv1.OpenSearchRestorePhaseFailed,
					fmt.Sprintf("Cannot read restore progress after %d attempts: %v", n, err))
			}
			return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseInProgress,
				fmt.Sprintf("Cannot read restore progress (attempt %d/%d): %v", n, maxRestoreProbeFailures, err))
		}
		progress = evaluateRestoreShards(restore.Status.RestoredIndices, shards)
		stats := progress.stats
		restore.Status.Shards = &stats
	}

	switch {
	case progress.failed:
		r.resetProbe(restore.UID)
		r.recordEvent(restore, corev1.EventTypeWarning, "RestoreFailed", progress.message)
		return r.finishRestore(ctx, restore, wazuhv1.OpenSearchRestorePhaseFailed, progress.message)
	case progress.done:
		r.resetProbe(restore.UID)
		r.recordEvent(restore, corev1.EventTypeNormal, "Synced", progress.message)
		log.Info("Restore completed", "indices", restore.Status.RestoredIndices)
		return r.finishRestore(ctx, restore, wazuhv1.OpenSearchRestorePhaseCompleted, progress.message)
	case len(progress.missing) > 0:
		n, exhausted := r.probeFailure(restore.UID)
		if exhausted {
			r.resetProbe(restore.UID)
			msg := fmt.Sprintf("Restored indices never appeared: %s", strings.Join(progress.missing, ", "))
			r.recordEvent(restore, corev1.EventTypeWarning, "RestoreFailed", msg)
			return r.finishRestore(ctx, restore, wazuhv1.OpenSearchRestorePhaseFailed, msg)
		}
		return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseInProgress,
			fmt.Sprintf("%s (check %d/%d)", progress.message, n, maxRestoreProbeFailures))
	default:
		r.resetProbe(restore.UID)
		return r.updateStatus(ctx, restore, wazuhv1.OpenSearchRestorePhaseInProgress, progress.message)
	}
}

// finishRestore records the end time and the terminal phase.
func (r *RestoreReconciler) finishRestore(ctx context.Context, restore *wazuhv1.OpenSearchRestore, phase wazuhv1.OpenSearchRestorePhase, message string) error {
	now := metav1.Now()
	restore.Status.EndTime = &now
	if restore.Status.StartTime != nil {
		restore.Status.Duration = formatDuration(now.Sub(restore.Status.StartTime.Time))
	}
	return r.updateStatus(ctx, restore, phase, message)
}

// handleDeletion handles restore cleanup on CRD deletion
func (r *RestoreReconciler) handleDeletion(ctx context.Context, restore *wazuhv1.OpenSearchRestore) error {
	log := logf.FromContext(ctx)

	// Note: We don't delete the restored indices
	// Restored data is valuable and should be retained
	log.Info("OpenSearchRestore CRD deleted, restored data retained",
		"name", restore.Name,
		"restoredIndices", restore.Status.RestoredIndices)

	// Remove finalizer
	r.recordEvent(restore, corev1.EventTypeNormal, "Deleted", "Restore CRD deleted, restored data retained")
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &wazuhv1.OpenSearchRestore{}
		if err := r.Get(ctx, types.NamespacedName{Name: restore.Name, Namespace: restore.Namespace}, latest); err != nil {
			return err
		}
		controllerutil.RemoveFinalizer(latest, RestoreFinalizer)
		return r.Update(ctx, latest)
	})
}

// updateStatus updates the restore status
func (r *RestoreReconciler) updateStatus(ctx context.Context, restore *wazuhv1.OpenSearchRestore, phase wazuhv1.OpenSearchRestorePhase, message string) error {
	if restore.Status.Phase == phase && restore.Status.Message == message &&
		restore.Status.ObservedGeneration == restore.Generation {
		return nil
	}

	restore.Status.Phase = phase
	restore.Status.Message = message
	restore.Status.ObservedGeneration = restore.Generation

	// Set condition
	conditionStatus := metav1.ConditionFalse
	reason := "RestoreInProgress"
	switch phase {
	case wazuhv1.OpenSearchRestorePhaseCompleted:
		conditionStatus = metav1.ConditionTrue
		reason = "RestoreComplete"
	case wazuhv1.OpenSearchRestorePhaseFailed:
		reason = "RestoreFailed"
	}

	meta.SetStatusCondition(&restore.Status.Conditions, metav1.Condition{
		Type:               constants.ConditionTypeRestoreComplete,
		Status:             conditionStatus,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: restore.Generation,
	})

	desiredStatus := restore.Status
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &wazuhv1.OpenSearchRestore{}
		if err := r.Get(ctx, types.NamespacedName{Name: restore.Name, Namespace: restore.Namespace}, latest); err != nil {
			return err
		}
		latest.Status = desiredStatus
		if err := r.Status().Update(ctx, latest); err != nil {
			return err
		}
		restore.Status = latest.Status
		return nil
	})
}

// Delete handles cleanup when a restore CRD is deleted (called by controller)
func (r *RestoreReconciler) Delete(ctx context.Context, restore *wazuhv1.OpenSearchRestore) error {
	return r.handleDeletion(ctx, restore)
}
