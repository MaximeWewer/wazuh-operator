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

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/pdb"
	"github.com/MaximeWewer/wazuh-operator/pkg/dns"
)

// TestSimpleModeNonBlockingPDB asserts the non-blocking reconcile of a simple-mode indexer,
// the one the controller runs, creates the indexer PDB.
func TestSimpleModeNonBlockingPDB(t *testing.T) {
	if err := dns.InitializeWithDomain("cluster.local"); err != nil {
		t.Fatal(err)
	}
	cluster := simpleCertCluster()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{wazuhv1.AddToScheme, appsv1.AddToScheme, corev1.AddToScheme, policyv1.AddToScheme, batchv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster).WithStatusSubresource(&appsv1.StatefulSet{}).Build()
	r := NewIndexerReconciler(c, scheme)

	if res := r.ReconcileNonBlocking(context.Background(), cluster, IndexerCertRollout{}); res.Error != nil {
		t.Fatal(res.Error)
	}
	p := &policyv1.PodDisruptionBudget{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: pdb.GetIndexerPDBName(cluster.Name), Namespace: cluster.Namespace}, p); err != nil {
		t.Fatalf("indexer PDB: %v", err)
	}
}
