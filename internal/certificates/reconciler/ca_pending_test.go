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
	"bytes"
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// A CA renewal that waits for its maintenance window must not hold back a leaf
// certificate that comes due in the meantime.
func TestLeafRenewedWhileCARenewalPending(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = wazuhv1.AddToScheme(scheme)

	cluster := &wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns", UID: "uid"},
		Spec: wazuhv1.WazuhClusterSpec{
			Version: "4.14.1",
			TLS: &wazuhv1.TLSConfig{
				Enabled: new(true),
				CertConfig: &wazuhv1.CertificateConfig{
					// Thresholds above the validity: every reconcile finds the CA and
					// the indexer certificate due.
					CARenewalThreshold:      "3700d",
					IndexerRenewalThreshold: "400d",
				},
				// The CA waits for a manual restart, so its renewal stays pending.
				CAMaintenance: &wazuhv1.CAMaintenanceConfig{AutoRestart: new(false)},
			},
		},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster).Build()
	r := NewCertificateReconciler(c, scheme).WithEventRecorder(record.NewFakeRecorder(100))
	r.PropagationTimeout = time.Millisecond
	ctx := context.Background()

	if _, err := r.ReconcileWithHashes(ctx, cluster); err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	read := func(name, key string) []byte {
		s := &corev1.Secret{}
		if err := c.Get(ctx, types.NamespacedName{Name: name, Namespace: "ns"}, s); err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		return s.Data[key]
	}
	ca := read("c-ca", constants.SecretKeyCACert)
	indexer := read(constants.IndexerCertsName("c"), constants.SecretKeyTLSCert)
	if len(ca) == 0 || len(indexer) == 0 {
		t.Fatal("the first reconcile did not create the CA and the indexer certificate")
	}

	result, err := r.ReconcileWithHashes(ctx, cluster)
	if err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	if !result.CARenewalPending {
		t.Fatal("the CA renewal should be pending")
	}
	if !bytes.Equal(read("c-ca", constants.SecretKeyCACert), ca) {
		t.Fatal("the CA was renewed outside its maintenance window")
	}
	if bytes.Equal(read(constants.IndexerCertsName("c"), constants.SecretKeyTLSCert), indexer) {
		t.Fatal("the indexer certificate was not renewed while the CA renewal was pending")
	}
}
