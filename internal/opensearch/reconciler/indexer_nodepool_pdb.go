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

	policyv1 "k8s.io/api/policy/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/pdb"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// pruneNodePoolPDBs deletes the PDBs of the declared nodePools that no longer want one and
// returns the pools that keep their own PDB: those that want one, plus the removed pools whose
// PDB is still there (deleteOrphanedNodePools deletes it with the pool).
func (r *IndexerReconciler) pruneNodePoolPDBs(ctx context.Context, cluster *wazuhv1.WazuhCluster) ([]string, error) {
	var own []string
	for i := range cluster.Spec.Indexer.NodePools {
		if pool := &cluster.Spec.Indexer.NodePools[i]; pdb.ShouldCreateIndexerNodePoolPDB(pool) {
			own = append(own, pool.Name)
		}
	}

	existing := &policyv1.PodDisruptionBudgetList{}
	if err := r.List(ctx, existing, client.InNamespace(cluster.Namespace),
		client.MatchingLabels(constants.SelectorLabels(cluster.Name, constants.ComponentIndexer)),
		client.HasLabels{constants.LabelNodePool}); err != nil {
		return nil, fmt.Errorf("failed to list the nodePool PDBs: %w", err)
	}
	for i := range existing.Items {
		item := &existing.Items[i]
		pool := item.Labels[constants.LabelNodePool]
		if slices.Contains(own, pool) {
			continue
		}
		declared := slices.ContainsFunc(cluster.Spec.Indexer.NodePools, func(p wazuhv1.IndexerNodePoolSpec) bool { return p.Name == pool })
		if !declared {
			own = append(own, pool)
			continue
		}
		logf.FromContext(ctx).Info("Deleting nodePool PDB (no longer configured)", "name", item.Name, "pool", pool)
		if err := r.Delete(ctx, item); err != nil && !errors.IsNotFound(err) {
			return nil, fmt.Errorf("failed to delete nodePool PDB %s: %w", item.Name, err)
		}
	}
	return own, nil
}

// reconcileNodePoolPDBs creates or updates the PDB of every nodePool that sets an enabled
// podDisruptionBudget, selecting only that pool's pods.
func (r *IndexerReconciler) reconcileNodePoolPDBs(ctx context.Context, cluster *wazuhv1.WazuhCluster) error {
	log := logf.FromContext(ctx)
	for i := range cluster.Spec.Indexer.NodePools {
		pool := &cluster.Spec.Indexer.NodePools[i]
		if !pdb.ShouldCreateIndexerNodePoolPDB(pool) {
			continue
		}
		desired := pdb.BuildIndexerNodePoolPDB(cluster, pool)
		if desired.Spec.MinAvailable != nil && desired.Spec.MinAvailable.IntVal >= pool.Replicas {
			log.Info("WARNING: nodePool PDB minAvailable >= pool replicas - all voluntary disruptions will be blocked",
				"pool", pool.Name, "minAvailable", desired.Spec.MinAvailable.IntVal, "replicas", pool.Replicas)
		}
		if err := controllerutil.SetControllerReference(cluster, desired, r.Scheme); err != nil {
			return fmt.Errorf("failed to set controller reference for nodePool PDB %s: %w", desired.Name, err)
		}

		existing := &policyv1.PodDisruptionBudget{}
		err := r.Get(ctx, types.NamespacedName{Name: desired.Name, Namespace: desired.Namespace}, existing)
		if errors.IsNotFound(err) {
			log.Info("Creating nodePool PDB", "name", desired.Name, "pool", pool.Name)
			if err := r.Create(ctx, desired); err != nil {
				return fmt.Errorf("failed to create nodePool PDB %s: %w", desired.Name, err)
			}
			continue
		} else if err != nil {
			return fmt.Errorf("failed to get nodePool PDB %s: %w", desired.Name, err)
		}
		if apiequality.Semantic.DeepEqual(existing.Spec, desired.Spec) && mapsEqualStr(existing.Labels, desired.Labels) {
			continue
		}
		desired.SetResourceVersion(existing.GetResourceVersion())
		log.Info("Updating nodePool PDB", "name", desired.Name, "pool", pool.Name)
		if err := r.Update(ctx, desired); err != nil {
			return fmt.Errorf("failed to update nodePool PDB %s: %w", desired.Name, err)
		}
	}
	return nil
}

// allNodePoolsExcluded reports whether every declared nodePool has its own PDB, leaving the
// cluster-wide PDB nothing to select.
func allNodePoolsExcluded(cluster *wazuhv1.WazuhCluster, excluded []string) bool {
	if len(excluded) == 0 || cluster.Spec.Indexer == nil || len(cluster.Spec.Indexer.NodePools) == 0 {
		return false
	}
	for _, pool := range cluster.Spec.Indexer.NodePools {
		if !slices.Contains(excluded, pool.Name) {
			return false
		}
	}
	return true
}
