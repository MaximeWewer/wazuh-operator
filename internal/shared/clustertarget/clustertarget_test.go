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

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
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

	got, err := Resolve(context.Background(), c, wazuhv1.ClusterTargetRef{WazuhClusterRef: wazuhv1.WazuhClusterRef{Name: "prod", Namespace: "wazuh"}})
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

	_, err = Resolve(context.Background(), c, wazuhv1.ClusterTargetRef{WazuhClusterRef: wazuhv1.WazuhClusterRef{Name: "missing", Namespace: "wazuh"}})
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

func TestResolveDispatchesOnKind(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{wazuhv1.AddToScheme, wazuhv1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&wazuhv1.WazuhCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "v4", Namespace: "wazuh"},
			Spec:       wazuhv1.WazuhClusterSpec{Version: "4.14.11", Dashboard: &wazuhv1.WazuhDashboardClusterSpec{}},
		},
		&wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: "v5", Namespace: "wazuh"},
			Spec:       wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0"},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "v5-credentials-applied", Namespace: "wazuh"},
			Data:       map[string][]byte{"WAZUH_INDEXER_ADMIN_PASSWORD": []byte("pw")},
		},
	).Build()
	ref := func(name, kind string) wazuhv1.ClusterTargetRef {
		return wazuhv1.ClusterTargetRef{WazuhClusterRef: wazuhv1.WazuhClusterRef{Name: name, Namespace: "wazuh"}, Kind: kind}
	}
	ctx := context.Background()

	v4, err := Resolve(ctx, c, ref("v4", ""))
	if err != nil {
		t.Fatal(err)
	}
	if v4.Kind != wazuhv1.ClusterKindWazuhCluster || v4.IndexerURL != "" ||
		v4.AdminUsernameRef == nil || v4.DashboardCARef == nil || len(v4.DashboardCARef.Keys) != 2 {
		t.Errorf("v4 target %+v", v4)
	}

	v5, err := Resolve(ctx, c, ref("v5", wazuhv1.ClusterKindWazuhClusterV5))
	if err != nil {
		t.Fatal(err)
	}
	if v5.Kind != wazuhv1.ClusterKindWazuhClusterV5 || v5.IndexerBaseURL() != "https://v5-indexer.wazuh.svc:9200" ||
		v5.DashboardBaseURL() != "https://v5-dashboard.wazuh.svc:443" || !v5.HasDashboard || v5.APICredentials != nil {
		t.Errorf("v5 target %+v", v5)
	}
	if v5.APIURL != "https://v5-manager-api.wazuh.svc:55000" || v5.APIUsername != "wazuh" ||
		v5.APIPasswordRef == nil || v5.APIPasswordRef.Keys[0] != "WAZUH_MANAGER_API_PASSWORD" || v5.APICARef == nil {
		t.Errorf("v5 Server API target %+v", v5)
	}
	if v4.APIURL != "" || v4.APIPasswordRef != nil || v4.APICARef != nil {
		t.Errorf("v4 Server API target must keep its own logic: %+v", v4)
	}
	user, pw, err := v5.AdminCredentials(ctx, c)
	if err != nil || user != "admin" || pw != "pw" {
		t.Errorf("v5 credentials %q %q %v", user, pw, err)
	}

	if _, err := Resolve(ctx, c, ref("v5", "")); !apierrors.IsNotFound(err) {
		t.Errorf("a ref without kind must not find a WazuhClusterV5, got %v", err)
	}
}
