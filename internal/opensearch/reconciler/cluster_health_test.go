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
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

func TestLastClusterHealth(t *testing.T) {
	r := &IndexerReconciler{}
	cluster := &wazuhv1.WazuhCluster{ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns"}}
	if got := r.LastClusterHealth(cluster); got != "" {
		t.Fatalf("no reading: got %q", got)
	}
	r.clusterHealth.Store("ns/c", clusterHealthReading{status: "red", at: time.Now()})
	if got := r.LastClusterHealth(cluster); got != "red" {
		t.Fatalf("fresh reading: got %q", got)
	}
	r.clusterHealth.Store("ns/c", clusterHealthReading{status: "red", at: time.Now().Add(-clusterHealthMaxAge - time.Minute)})
	if got := r.LastClusterHealth(cluster); got != "" {
		t.Fatalf("stale reading: got %q", got)
	}
}
