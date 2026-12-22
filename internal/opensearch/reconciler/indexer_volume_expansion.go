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
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/storage"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// indexerExpansionTarget is an indexer StatefulSet whose PVCs are resized to requestedSize.
type indexerExpansionTarget struct {
	name          string // label used in events and the status ("indexer" or the pool name)
	statefulSet   string
	requestedSize string
}

// indexerExpansionTargets returns the indexer StatefulSets of the cluster with their
// requested storage size: one per nodePool in advanced mode, the indexer StatefulSet
// otherwise.
func indexerExpansionTargets(cluster *wazuhv1.WazuhCluster) []indexerExpansionTarget {
	if cluster.Spec.Indexer != nil && cluster.Spec.Indexer.IsAdvancedMode() {
		targets := make([]indexerExpansionTarget, 0, len(cluster.Spec.Indexer.NodePools))
		for _, pool := range cluster.Spec.Indexer.NodePools {
			size := pool.StorageSize
			if size == "" {
				size = constants.DefaultIndexerStorageSize
			}
			targets = append(targets, indexerExpansionTarget{
				name:          "indexer nodePool " + pool.Name,
				statefulSet:   constants.IndexerNodePoolName(cluster.Name, pool.Name),
				requestedSize: size,
			})
		}
		return targets
	}
	size := constants.DefaultIndexerStorageSize
	if cluster.Spec.Indexer != nil && cluster.Spec.Indexer.StorageSize != "" {
		size = cluster.Spec.Indexer.StorageSize
	}
	return []indexerExpansionTarget{{name: "indexer", statefulSet: constants.IndexerName(cluster.Name), requestedSize: size}}
}

// reconcileVolumeExpansion resizes the PVCs of every indexer StatefulSet to its requested
// storage size and records the progress in status.volumeExpansion.indexerExpansion.
func (r *IndexerReconciler) reconcileVolumeExpansion(ctx context.Context, cluster *wazuhv1.WazuhCluster) error {
	log := logf.FromContext(ctx)

	var (
		pvcsExpanded, pvcsPending []string
		expansionNeeded, anyPVC   bool
		expansionError            error
		currentSize               string
		sizes                     []string
	)
	for _, target := range indexerExpansionTargets(cluster) {
		pvcs, err := r.getStatefulSetPVCs(ctx, cluster.Namespace, target.statefulSet)
		if err != nil {
			return fmt.Errorf("failed to list PVCs of %s: %w", target.statefulSet, err)
		}
		if len(pvcs) == 0 {
			continue
		}
		anyPVC = true
		sizes = append(sizes, target.requestedSize)

		expanded, pending, needed, err := r.expandIndexerPVCs(ctx, cluster, pvcs, target)
		pvcsExpanded = append(pvcsExpanded, expanded...)
		pvcsPending = append(pvcsPending, pending...)
		expansionNeeded = expansionNeeded || needed
		if err != nil {
			expansionError = err
		}
		if currentSize == "" && len(pending) > 0 {
			currentSize = storage.GetPVCStorageSize(&pvcs[0])
		}
	}

	if !anyPVC {
		log.V(1).Info("No indexer PVCs found, skipping volume expansion check")
		return nil
	}

	requestedSize := strings.Join(uniqueStrings(sizes), ",")
	if currentSize == "" {
		currentSize = requestedSize
	}
	r.updateIndexerExpansionStatus(ctx, cluster, requestedSize, currentSize, pvcsExpanded, pvcsPending, expansionError)

	if len(pvcsPending) == 0 && len(pvcsExpanded) > 0 && expansionNeeded && r.Recorder != nil {
		r.Recorder.Event(cluster, corev1.EventTypeNormal, constants.EventReasonVolumeExpansionCompleted,
			fmt.Sprintf("All indexer PVCs expanded successfully to %s", requestedSize))
	}
	return nil
}

// expandIndexerPVCs resizes the given PVCs of one indexer StatefulSet. A shrink request and a
// StorageClass without allowVolumeExpansion are reported with a Warning event, as for the
// manager. Returns the PVCs already at the requested size, those still pending, whether an
// expansion was needed and the last error.
func (r *IndexerReconciler) expandIndexerPVCs(ctx context.Context, cluster *wazuhv1.WazuhCluster, pvcs []corev1.PersistentVolumeClaim, target indexerExpansionTarget) (pvcsExpanded, pvcsPending []string, expansionNeeded bool, expansionError error) {
	log := logf.FromContext(ctx)
	requestedSize := target.requestedSize

	for i := range pvcs {
		pvc := &pvcs[i]

		validationResult, err := storage.ValidateExpansion(ctx, r.Client, pvc, requestedSize)
		if err != nil {
			log.Error(err, "Failed to validate expansion for PVC", "pvc", pvc.Name)
			expansionError = err
			continue
		}

		if !validationResult.Valid {
			if validationResult.ErrorMessage == "" {
				continue
			}
			if isShrink, _ := storage.IsShrinkRequest(validationResult.CurrentSize.String(), requestedSize); isShrink {
				r.recordEvent(cluster, corev1.EventTypeWarning, constants.EventReasonStorageSizeDecreaseRejected,
					fmt.Sprintf("Cannot decrease storage size for PVC %s: Kubernetes does not support shrinking PVCs", pvc.Name))
				log.Info("Storage size decrease rejected", "pvc", pvc.Name,
					"currentSize", validationResult.CurrentSize.String(), "requestedSize", requestedSize)
				continue
			}
			if !validationResult.StorageClassSupportsExpansion && validationResult.NeedsExpansion {
				r.recordEvent(cluster, corev1.EventTypeWarning, constants.EventReasonStorageClassNotExpandable,
					fmt.Sprintf("StorageClass for PVC %s does not support volume expansion", pvc.Name))
				log.Info("StorageClass does not support volume expansion", "pvc", pvc.Name, "error", validationResult.ErrorMessage)
				expansionError = fmt.Errorf("storage class does not support expansion: %s", validationResult.ErrorMessage)
			}
			continue
		}

		if !validationResult.NeedsExpansion {
			pvcsExpanded = append(pvcsExpanded, pvc.Name)
			continue
		}

		expansionNeeded = true
		pvcsPending = append(pvcsPending, pvc.Name)

		if condition := storage.GetPVCExpansionCondition(pvc); !condition.IsComplete {
			log.V(1).Info("PVC expansion already in progress", "pvc", pvc.Name,
				"phase", condition.Phase, "message", condition.Message)
			continue
		}

		if len(pvcsPending) == 1 && len(pvcsExpanded) == 0 {
			r.recordEvent(cluster, corev1.EventTypeNormal, constants.EventReasonVolumeExpansionStarted,
				fmt.Sprintf("Starting volume expansion for %s PVCs to %s", target.name, requestedSize))
		}

		log.Info("Expanding indexer PVC", "pvc", pvc.Name,
			"currentSize", validationResult.CurrentSize.String(), "requestedSize", requestedSize)
		if err := storage.ExpandPVC(ctx, r.Client, pvc, requestedSize); err != nil {
			log.Error(err, "Failed to expand PVC", "pvc", pvc.Name)
			r.recordEvent(cluster, corev1.EventTypeWarning, constants.EventReasonVolumeExpansionFailed,
				fmt.Sprintf("Failed to expand PVC %s: %v", pvc.Name, err))
			expansionError = err
			continue
		}
		log.Info("PVC expansion initiated", "pvc", pvc.Name, "newSize", requestedSize)
	}

	return pvcsExpanded, pvcsPending, expansionNeeded, expansionError
}

func (r *IndexerReconciler) recordEvent(cluster *wazuhv1.WazuhCluster, eventType, reason, message string) {
	if r.Recorder != nil {
		r.Recorder.Event(cluster, eventType, reason, message)
	}
}

// getStatefulSetPVCs returns the PVCs created from the volumeClaimTemplates of a StatefulSet:
// selected with the StatefulSet's selector labels (the StatefulSet controller puts them on
// every PVC it creates) and named <template>-<statefulset>-<ordinal>. Returns nil when the
// StatefulSet does not exist.
func (r *IndexerReconciler) getStatefulSetPVCs(ctx context.Context, namespace, name string) ([]corev1.PersistentVolumeClaim, error) {
	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, sts); err != nil {
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if sts.Spec.Selector == nil || len(sts.Spec.Selector.MatchLabels) == 0 || len(sts.Spec.VolumeClaimTemplates) == 0 {
		return nil, nil
	}

	pvcList := &corev1.PersistentVolumeClaimList{}
	if err := r.List(ctx, pvcList, client.InNamespace(namespace), client.MatchingLabels(sts.Spec.Selector.MatchLabels)); err != nil {
		return nil, err
	}

	var pvcs []corev1.PersistentVolumeClaim
	for _, pvc := range pvcList.Items {
		for _, vct := range sts.Spec.VolumeClaimTemplates {
			if isOrdinal(strings.TrimPrefix(pvc.Name, vct.Name+"-"+sts.Name+"-"), pvc.Name) {
				pvcs = append(pvcs, pvc)
				break
			}
		}
	}
	return pvcs, nil
}

// isOrdinal reports whether suffix, cut from name, is a pod ordinal: the prefix was trimmed
// and only digits remain (so the PVCs of a "<sts>-<pool>" StatefulSet are not matched).
func isOrdinal(suffix, name string) bool {
	if suffix == name || suffix == "" {
		return false
	}
	for _, c := range suffix {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// updateIndexerExpansionStatus records the indexer expansion progress in the cluster status.
func (r *IndexerReconciler) updateIndexerExpansionStatus(ctx context.Context, cluster *wazuhv1.WazuhCluster, requestedSize, currentSize string, pvcsExpanded, pvcsPending []string, expansionError error) {
	if cluster.Status.VolumeExpansion == nil {
		cluster.Status.VolumeExpansion = &wazuhv1.VolumeExpansionStatus{}
	}

	var update storage.ExpansionStatusUpdate
	switch {
	case expansionError != nil:
		update = storage.CreateFailedStatus(requestedSize, currentSize, expansionError.Error(), pvcsExpanded, pvcsPending)
	case len(pvcsPending) > 0 && len(pvcsExpanded) > 0:
		update = storage.CreateInProgressStatus(requestedSize, currentSize, pvcsExpanded, pvcsPending)
	case len(pvcsPending) > 0:
		update = storage.CreatePendingStatus(requestedSize, currentSize, pvcsPending)
	case len(pvcsExpanded) > 0:
		update = storage.CreateCompletedStatus(requestedSize, pvcsExpanded)
	default:
		cluster.Status.VolumeExpansion.IndexerExpansion = nil
		return
	}

	cluster.Status.VolumeExpansion.IndexerExpansion = storage.UpdateComponentExpansionStatus(
		cluster.Status.VolumeExpansion.IndexerExpansion, update)

	logf.FromContext(ctx).V(1).Info("Updated indexer expansion status",
		"phase", update.Phase, "pvcsExpanded", len(pvcsExpanded), "pvcsPending", len(pvcsPending))
}
