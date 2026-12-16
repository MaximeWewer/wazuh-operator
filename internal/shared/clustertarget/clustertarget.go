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

// Package clustertarget resolves the Wazuh cluster a shared CRD points to.
//
// Shared CRDs (OpenSearch*, WazuhUser, WazuhRole, WazuhAgentGroup and its
// assignments) work with any Wazuh major. They only need the cluster's identity,
// its Wazuh version and how to reach its APIs, never its full spec. Resolving
// them here keeps those reconcilers independent of the cluster kind.
package clustertarget

import (
	"context"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

// Target is what a shared CRD needs from the Wazuh cluster it applies to.
type Target struct {
	// Name and Namespace of the cluster resource. Generated resource names
	// (services, secrets) derive from them.
	Name      string
	Namespace string

	// Version is the Wazuh version the cluster runs (spec.version).
	Version string

	// APICredentials, when set, replaces the operator-managed Wazuh API
	// credentials secret.
	APICredentials *wazuhv1.CredentialsSecretRef

	// HasDashboard is true when the cluster deploys a dashboard.
	HasDashboard bool

	// DashboardHTTPS is true when the dashboard serves HTTPS (the default).
	DashboardHTTPS bool
}

// NamespacedName returns the key of the cluster resource.
func (t *Target) NamespacedName() types.NamespacedName {
	return types.NamespacedName{Name: t.Name, Namespace: t.Namespace}
}

// Resolve returns the target of ref. The error of the underlying Get is returned
// unwrapped, so callers can test it with apierrors.IsNotFound.
func Resolve(ctx context.Context, c client.Reader, ref wazuhv1.WazuhClusterRef) (*Target, error) {
	cluster := &wazuhv1.WazuhCluster{}
	if err := c.Get(ctx, types.NamespacedName{Name: ref.Name, Namespace: ref.Namespace}, cluster); err != nil {
		return nil, err
	}
	return FromWazuhCluster(cluster), nil
}

// FromWazuhCluster returns the target of a Wazuh 4 cluster.
func FromWazuhCluster(cluster *wazuhv1.WazuhCluster) *Target {
	t := &Target{
		Name:      cluster.Name,
		Namespace: cluster.Namespace,
		Version:   cluster.Spec.Version,
	}
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.APICredentials != nil {
		t.APICredentials = cluster.Spec.Manager.APICredentials.DeepCopy()
	}
	if d := cluster.Spec.Dashboard; d != nil {
		t.HasDashboard = true
		t.DashboardHTTPS = d.EnableSSL == nil || *d.EnableSSL
	}
	return t
}
