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

package patch

import (
	"maps"

	appsv1 "k8s.io/api/apps/v1"
)

// MergeStatefulSetUpdate merges mutable fields from desired into current.
// This avoids a full PUT replacement that can fail silently when server-defaulted
// immutable fields (e.g. VolumeClaimTemplates) differ from the freshly-built object.
// After calling this, update current (not desired) via the API.
func MergeStatefulSetUpdate(current, desired *appsv1.StatefulSet) {
	// Merge metadata
	current.Labels = mergeStringMaps(current.Labels, desired.Labels)
	current.Annotations = mergeStringMaps(current.Annotations, desired.Annotations)
	current.OwnerReferences = desired.OwnerReferences

	// Merge mutable spec fields
	current.Spec.Replicas = desired.Spec.Replicas
	restartedAt := current.Spec.Template.Annotations[RestartedAtAnnotation]
	current.Spec.Template = desired.Spec.Template
	current.Spec.Template.Annotations = keepRestartedAt(desired.Spec.Template.Annotations, restartedAt)
	current.Spec.UpdateStrategy = desired.Spec.UpdateStrategy
	current.Spec.MinReadySeconds = desired.Spec.MinReadySeconds
	current.Spec.PersistentVolumeClaimRetentionPolicy = desired.Spec.PersistentVolumeClaimRetentionPolicy
	current.Spec.Ordinals = desired.Spec.Ordinals

	// Immutable fields are intentionally NOT touched:
	// - Spec.Selector
	// - Spec.ServiceName
	// - Spec.VolumeClaimTemplates
	// - Spec.PodManagementPolicy
}

// MergeDeploymentUpdate merges mutable fields from desired into current.
// Same principle as MergeStatefulSetUpdate for Deployments.
func MergeDeploymentUpdate(current, desired *appsv1.Deployment) {
	// Merge metadata
	current.Labels = mergeStringMaps(current.Labels, desired.Labels)
	current.Annotations = mergeStringMaps(current.Annotations, desired.Annotations)
	current.OwnerReferences = desired.OwnerReferences

	// Merge mutable spec fields
	current.Spec.Replicas = desired.Spec.Replicas
	restartedAt := current.Spec.Template.Annotations[RestartedAtAnnotation]
	current.Spec.Template = desired.Spec.Template
	current.Spec.Template.Annotations = keepRestartedAt(desired.Spec.Template.Annotations, restartedAt)
	current.Spec.Strategy = desired.Spec.Strategy
	current.Spec.MinReadySeconds = desired.Spec.MinReadySeconds
	current.Spec.RevisionHistoryLimit = desired.Spec.RevisionHistoryLimit
	current.Spec.Paused = desired.Spec.Paused
	current.Spec.ProgressDeadlineSeconds = desired.Spec.ProgressDeadlineSeconds

	// Immutable fields are intentionally NOT touched:
	// - Spec.Selector
}

// RestartedAtAnnotation is the pod template annotation `kubectl rollout restart`
// sets. The operator never writes it, and keeps it so a restart is not reverted.
const RestartedAtAnnotation = "kubectl.kubernetes.io/restartedAt"

// keepRestartedAt returns a copy of the desired pod annotations that keeps the
// live restartedAt value, unless desired sets one itself.
func keepRestartedAt(desired map[string]string, restartedAt string) map[string]string {
	if restartedAt == "" {
		return desired
	}
	if _, ok := desired[RestartedAtAnnotation]; ok {
		return desired
	}
	out := make(map[string]string, len(desired)+1)
	maps.Copy(out, desired)
	out[RestartedAtAnnotation] = restartedAt
	return out
}

// WithoutRestartedAt returns the annotations without restartedAt, to compare live
// pod annotations with the desired ones.
func WithoutRestartedAt(annotations map[string]string) map[string]string {
	if _, ok := annotations[RestartedAtAnnotation]; !ok {
		return annotations
	}
	out := maps.Clone(annotations)
	delete(out, RestartedAtAnnotation)
	return out
}

// ContainsAll reports whether every desired entry is present in live with the
// same value. Extra live entries, which mergeStringMaps keeps, do not count.
func ContainsAll(live, desired map[string]string) bool {
	for k, v := range desired {
		if lv, ok := live[k]; !ok || lv != v {
			return false
		}
	}
	return true
}

// mergeStringMaps merges desired entries into current, preserving server-added entries.
// If desired is nil, current is returned unchanged.
func mergeStringMaps(current, desired map[string]string) map[string]string {
	if desired == nil {
		return current
	}
	merged := make(map[string]string, len(current)+len(desired))
	maps.Copy(merged, current)
	maps.Copy(merged, desired)
	return merged
}
