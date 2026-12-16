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

package clustertarget

import (
	"context"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

func TestResolve(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := wazuhv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	creds := &wazuhv1.CredentialsSecretRef{SecretName: "api", UsernameKey: "u"}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: "wazuh"},
		Spec: wazuhv1.WazuhClusterSpec{
			Version: "4.14.11",
			Manager: &wazuhv1.WazuhManagerClusterSpec{APICredentials: creds},
		},
	}).Build()

	got, err := Resolve(context.Background(), c, wazuhv1.WazuhClusterRef{Name: "prod", Namespace: "wazuh"})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got.Name != "prod" || got.Namespace != "wazuh" || got.Version != "4.14.11" {
		t.Errorf("unexpected target %+v", got)
	}
	if got.APICredentials == nil || got.APICredentials.SecretName != "api" || got.APICredentials == creds {
		t.Errorf("APICredentials not copied: %+v", got.APICredentials)
	}

	if got.HasDashboard {
		t.Errorf("HasDashboard = true for a cluster without dashboard")
	}

	_, err = Resolve(context.Background(), c, wazuhv1.WazuhClusterRef{Name: "missing", Namespace: "wazuh"})
	if !apierrors.IsNotFound(err) {
		t.Errorf("missing cluster: got %v, want a NotFound error", err)
	}
}

func TestFromWazuhClusterDashboard(t *testing.T) {
	off := false
	tests := []struct {
		name      string
		dashboard *wazuhv1.WazuhDashboardClusterSpec
		has, tls  bool
	}{
		{"none", nil, false, false},
		{"default", &wazuhv1.WazuhDashboardClusterSpec{}, true, true},
		{"plain HTTP", &wazuhv1.WazuhDashboardClusterSpec{EnableSSL: &off}, true, false},
	}
	for _, tt := range tests {
		got := FromWazuhCluster(&wazuhv1.WazuhCluster{Spec: wazuhv1.WazuhClusterSpec{Dashboard: tt.dashboard}})
		if got.HasDashboard != tt.has || got.DashboardHTTPS != tt.tls {
			t.Errorf("%s: HasDashboard=%v DashboardHTTPS=%v, want %v %v", tt.name, got.HasDashboard, got.DashboardHTTPS, tt.has, tt.tls)
		}
	}
}
