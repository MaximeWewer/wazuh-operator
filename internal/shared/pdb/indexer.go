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

package pdb

import (
	"slices"

	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	v1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// IndexerPDBBuilder builds PodDisruptionBudget resources for Indexer
type IndexerPDBBuilder struct {
	cluster *v1.WazuhCluster
	// nodePools whose pods are left out of the selector (they have their own PDB)
	excludedNodePools []string
}

// NewIndexerPDBBuilder creates a new IndexerPDBBuilder
func NewIndexerPDBBuilder(cluster *v1.WazuhCluster) *IndexerPDBBuilder {
	return &IndexerPDBBuilder{
		cluster: cluster,
	}
}

// WithExcludedNodePools leaves the pods of these nodePools out of the selector: a pod
// selected by two PDBs cannot be evicted, so the pools with their own PDB are excluded.
func (b *IndexerPDBBuilder) WithExcludedNodePools(pools []string) *IndexerPDBBuilder {
	b.excludedNodePools = slices.Sorted(slices.Values(pools))
	return b
}

// Build creates a PodDisruptionBudget for the Indexer component
func (b *IndexerPDBBuilder) Build() *policyv1.PodDisruptionBudget {
	name := b.cluster.Name + "-indexer"
	namespace := b.cluster.Namespace

	// Build selector to match indexer pods
	// Indexer StatefulSets use constants.ComponentIndexer as component label
	selector := &metav1.LabelSelector{
		MatchLabels: constants.SelectorLabels(b.cluster.Name, constants.ComponentIndexer),
	}
	if len(b.excludedNodePools) > 0 {
		selector.MatchExpressions = []metav1.LabelSelectorRequirement{{
			Key:      constants.LabelNodePool,
			Operator: metav1.LabelSelectorOpNotIn,
			Values:   b.excludedNodePools,
		}}
	}

	// Build the PDB
	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    b.buildLabels(),
		},
		Spec: policyv1.PodDisruptionBudgetSpec{
			Selector: selector,
		},
	}

	var pdbSpec *v1.PodDisruptionBudgetSpec
	var replicas int32
	if b.cluster.Spec.Indexer != nil {
		pdbSpec = b.cluster.Spec.Indexer.PodDisruptionBudget
		replicas = b.cluster.Spec.Indexer.GetTotalReplicas()
		// Only the pods this PDB selects count towards the default.
		for _, pool := range b.cluster.Spec.Indexer.NodePools {
			if slices.Contains(b.excludedNodePools, pool.Name) {
				replicas -= pool.Replicas
			}
		}
	}
	setIndexerDisruptionLimit(&pdb.Spec, pdbSpec, replicas)
	return pdb
}

// setIndexerDisruptionLimit sets maxUnavailable or minAvailable from the PDB settings:
// MaxUnavailable takes priority over MinAvailable (a PDB holds only one), and minAvailable
// defaults to constants.DefaultIndexerPDBMinAvailable, capped at replicas-1 so that one pod
// can still be evicted to drain a node.
func setIndexerDisruptionLimit(spec *policyv1.PodDisruptionBudgetSpec, pdbSpec *v1.PodDisruptionBudgetSpec, replicas int32) {
	if pdbSpec != nil && pdbSpec.MaxUnavailable != nil {
		spec.MaxUnavailable = &intstr.IntOrString{Type: intstr.Int, IntVal: *pdbSpec.MaxUnavailable}
		return
	}
	minAvailable := min(constants.DefaultIndexerPDBMinAvailable, max(replicas-1, 0))
	if pdbSpec != nil && pdbSpec.MinAvailable != nil {
		minAvailable = *pdbSpec.MinAvailable
	}
	spec.MinAvailable = &intstr.IntOrString{Type: intstr.Int, IntVal: minAvailable}
}

// BuildIndexerNodePoolPDB builds the PodDisruptionBudget of one nodePool, selecting only that
// pool's pods, from pool.podDisruptionBudget. It is named after the pool's StatefulSet.
func BuildIndexerNodePoolPDB(cluster *v1.WazuhCluster, pool *v1.IndexerNodePoolSpec) *policyv1.PodDisruptionBudget {
	selector := constants.SelectorLabels(cluster.Name, constants.ComponentIndexer)
	selector[constants.LabelNodePool] = pool.Name
	labels := constants.CommonLabels(cluster.Name, constants.ComponentIndexer, cluster.Spec.Version)
	labels[constants.LabelNodePool] = pool.Name
	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{
			Name:      GetIndexerNodePoolPDBName(cluster.Name, pool.Name),
			Namespace: cluster.Namespace,
			Labels:    labels,
		},
		Spec: policyv1.PodDisruptionBudgetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: selector},
		},
	}
	setIndexerDisruptionLimit(&pdb.Spec, pool.PodDisruptionBudget, pool.Replicas)
	return pdb
}

// GetIndexerNodePoolPDBName returns the name of a nodePool's PDB (its StatefulSet's name).
func GetIndexerNodePoolPDBName(clusterName, poolName string) string {
	return constants.IndexerNodePoolName(clusterName, poolName)
}

// ShouldCreateIndexerNodePoolPDB reports whether a nodePool gets its own PDB: its
// podDisruptionBudget is enabled and it runs at least 2 pods (as the cluster-wide PDB).
func ShouldCreateIndexerNodePoolPDB(pool *v1.IndexerNodePoolSpec) bool {
	return pool.PodDisruptionBudget != nil && pool.PodDisruptionBudget.Enabled && pool.Replicas >= 2
}

// BuildWithMaxUnavailable creates a PDB using maxUnavailable instead of minAvailable
func (b *IndexerPDBBuilder) BuildWithMaxUnavailable(maxUnavailable int32) *policyv1.PodDisruptionBudget {
	name := b.cluster.Name + "-indexer"
	namespace := b.cluster.Namespace

	// Build selector to match indexer pods
	selector := &metav1.LabelSelector{
		MatchLabels: constants.SelectorLabels(b.cluster.Name, constants.ComponentIndexer),
	}

	// Build the PDB
	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    b.buildLabels(),
		},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MaxUnavailable: &intstr.IntOrString{
				Type:   intstr.Int,
				IntVal: maxUnavailable,
			},
			Selector: selector,
		},
	}

	return pdb
}

// buildLabels returns standard labels for the PDB
func (b *IndexerPDBBuilder) buildLabels() map[string]string {
	version := ""
	if b.cluster.Spec.Version != "" {
		version = b.cluster.Spec.Version
	}
	return constants.CommonLabels(b.cluster.Name, constants.ComponentIndexer, version)
}

// GetIndexerPDBName returns the expected PDB name for a cluster
func GetIndexerPDBName(clusterName string) string {
	return clusterName + "-indexer"
}

// ShouldCreateIndexerPDB determines if a PDB should be created for the indexer
func ShouldCreateIndexerPDB(cluster *v1.WazuhCluster) bool {
	// Don't create PDB if indexer is not configured
	if cluster.Spec.Indexer == nil {
		return false
	}

	// Check if PDB is explicitly disabled
	if cluster.Spec.Indexer.PodDisruptionBudget != nil {
		if !cluster.Spec.Indexer.PodDisruptionBudget.Enabled {
			return false
		}
	}

	// Get total replicas (works for both simple and advanced mode)
	// Simple mode: uses Replicas field
	// Advanced mode: sums all nodePool replicas
	totalReplicas := cluster.Spec.Indexer.GetTotalReplicas()

	// Only create PDB if there are at least 2 total indexer pods
	// PDB makes no sense for single-replica deployments
	return totalReplicas >= 2
}
