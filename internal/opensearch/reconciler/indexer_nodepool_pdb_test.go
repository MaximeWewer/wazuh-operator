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
	"testing"

	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// TestNodePoolPDBs asserts a pool with podDisruptionBudget gets its own PDB, left out of the
// cluster-wide one, and that the PDB goes away when the pool no longer sets it.
func TestNodePoolPDBs(t *testing.T) {
	ctx := context.Background()
	cluster := nodePoolFieldsCluster()
	cluster.Spec.Indexer.NodePools[0].PodDisruptionBudget = &wazuhv1.PodDisruptionBudgetSpec{Enabled: true, MaxUnavailable: new(int32(1))}
	r, c, _ := newNodePoolFieldsReconciler(t, cluster)
	getPDB := func(name string) *policyv1.PodDisruptionBudget {
		p := &policyv1.PodDisruptionBudget{}
		if err := c.Get(ctx, types.NamespacedName{Name: name, Namespace: "ns"}, p); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			t.Fatal(err)
		}
		return p
	}

	if err := r.reconcileIndexerPDB(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	hot := getPDB("c-indexer-hot")
	if hot == nil {
		t.Fatal("no PDB for the hot pool")
	}
	if hot.Spec.Selector.MatchLabels[constants.LabelNodePool] != "hot" || hot.Spec.MaxUnavailable.IntVal != 1 {
		t.Errorf("hot PDB = %+v", hot.Spec)
	}
	if len(hot.OwnerReferences) != 1 {
		t.Error("hot PDB has no owner reference")
	}
	if getPDB("c-indexer-warm") != nil {
		t.Error("a PDB was created for a pool without podDisruptionBudget")
	}
	all := getPDB("c-indexer")
	if all == nil {
		t.Fatal("no cluster-wide PDB")
	}
	exprs := all.Spec.Selector.MatchExpressions
	if len(exprs) != 1 || exprs[0].Operator != metav1.LabelSelectorOpNotIn || exprs[0].Values[0] != "hot" {
		t.Errorf("cluster-wide PDB still selects the hot pods: %+v", all.Spec.Selector)
	}

	// Unchanged spec: nothing is rewritten.
	hotRV, allRV := hot.ResourceVersion, all.ResourceVersion
	if err := r.reconcileIndexerPDB(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	if getPDB("c-indexer-hot").ResourceVersion != hotRV || getPDB("c-indexer").ResourceVersion != allRV {
		t.Error("PDBs updated by a reconcile with an unchanged spec")
	}

	// Every pool has its own PDB: the cluster-wide one would select nothing.
	cluster.Spec.Indexer.NodePools[1].PodDisruptionBudget = &wazuhv1.PodDisruptionBudgetSpec{Enabled: true}
	if err := r.reconcileIndexerPDB(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	if getPDB("c-indexer") != nil || getPDB("c-indexer-warm") == nil {
		t.Error("expected only the per-pool PDBs")
	}

	// The pools drop their PDB: deleted, the cluster-wide PDB covers every pod again.
	cluster.Spec.Indexer.NodePools[0].PodDisruptionBudget = nil
	cluster.Spec.Indexer.NodePools[1].PodDisruptionBudget = nil
	if err := r.reconcileIndexerPDB(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	if getPDB("c-indexer-hot") != nil || getPDB("c-indexer-warm") != nil {
		t.Error("per-pool PDBs left after the pools dropped podDisruptionBudget")
	}
	if all := getPDB("c-indexer"); all == nil || len(all.Spec.Selector.MatchExpressions) != 0 {
		t.Errorf("cluster-wide PDB not restored: %+v", all)
	}
}
