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

package security

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/api"
)

// The cluster-wide sync must target spec.roleName, not the CR name, and must not
// send null lists, which the security API rejects with "Wrong datatype".
func TestSyncUsesResolvedRoleName(t *testing.T) {
	const (
		rolePath    = "/_plugins/_security/api/roles/my_role"
		mappingPath = "/_plugins/_security/api/rolesmapping/my_role"
	)
	for _, exists := range []bool{true, false} {
		puts := map[string]string{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				body, _ := io.ReadAll(r.Body)
				puts[r.URL.Path] = string(body)
				w.WriteHeader(http.StatusCreated)
				return
			}
			if !exists || (r.URL.Path != rolePath && r.URL.Path != mappingPath) {
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		osClient, err := api.NewClient(api.ClientConfig{BaseURL: srv.URL, Username: "admin", Password: "x"})
		if err != nil {
			t.Fatal(err)
		}

		scheme := runtime.NewScheme()
		if err := wazuhv1.AddToScheme(scheme); err != nil {
			t.Fatal(err)
		}
		refs := []wazuhv1.ClusterTargetRef{{Name: "c", Namespace: "ns"}}
		meta := metav1.ObjectMeta{Name: "my-role", Namespace: "ns"}
		role := &wazuhv1.OpenSearchRole{ObjectMeta: meta, Spec: wazuhv1.OpenSearchRoleSpec{ClusterRefs: refs, RoleName: "my_role"}}
		mapping := &wazuhv1.OpenSearchRoleMapping{ObjectMeta: meta, Spec: wazuhv1.OpenSearchRoleMappingSpec{
			ClusterRefs: refs, RoleName: "my_role", BackendRoles: []string{"admins"},
		}}
		k8s := fake.NewClientBuilder().WithScheme(scheme).WithObjects(role, mapping).WithStatusSubresource(role, mapping).Build()

		s := NewSecurityConfigSynchronizer(k8s, nil, nil)
		cluster := &wazuhv1.WazuhCluster{ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns"}}
		ctx, result := context.Background(), &SyncResult{}
		if err := s.SyncRoles(ctx, cluster, osClient, result); err != nil {
			t.Fatal(err)
		}
		if err := s.SyncRoleMappings(ctx, cluster, osClient, result); err != nil {
			t.Fatal(err)
		}
		srv.Close()

		if exists {
			if len(puts) != 0 {
				t.Errorf("existing objects must not be rewritten, got %v", puts)
			}
			continue
		}
		if _, ok := puts[rolePath]; !ok || len(puts) != 2 {
			t.Errorf("role not written at %s: %v", rolePath, puts)
		}
		if body := puts[mappingPath]; !strings.Contains(body, `"backend_roles":["admins"]`) || strings.Contains(body, "null") {
			t.Errorf("unexpected mapping body: %s", body)
		}
		got := &wazuhv1.OpenSearchRoleMapping{}
		if err := k8s.Get(ctx, client.ObjectKeyFromObject(mapping), got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != wazuhv1.OpenSearchResourcePhaseReady {
			t.Errorf("phase = %s (%s)", got.Status.Phase, got.Status.Message)
		}
	}
}
