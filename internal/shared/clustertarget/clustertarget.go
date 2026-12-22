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
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// SecretKeyRef points to a value in a Secret of the cluster namespace. The first
// key present in the Secret is used.
type SecretKeyRef struct {
	Name string
	Keys []string
}

// Target is what a shared CRD needs from the Wazuh cluster it applies to.
type Target struct {
	// Kind of the cluster resource: WazuhCluster or WazuhClusterV5.
	Kind string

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

	// APIURL is the in-cluster URL of the Server API; empty means the Wazuh 4 master
	// Service (the caller computes it).
	APIURL string
	// APIUsername and APIPasswordRef, when set, are the Server API credentials,
	// verified against APICARef. Wazuh 5 only; Wazuh 4 uses APICredentials.
	APIUsername    string
	APIPasswordRef *SecretKeyRef
	APICARef       *SecretKeyRef

	// IndexerURL is the in-cluster URL of the indexer REST API; empty means the
	// Wazuh 4 service name (see IndexerBaseURL).
	IndexerURL string
	// AdminUsername is the indexer admin user when AdminUsernameRef is nil.
	AdminUsername    string
	AdminUsernameRef *SecretKeyRef
	AdminPasswordRef SecretKeyRef
	// IndexerCARef holds the CA the indexer certificate is verified against.
	IndexerCARef SecretKeyRef

	// DashboardURL is the in-cluster URL of the dashboard; empty means the Wazuh 4
	// service name (see DashboardBaseURL).
	DashboardURL string
	// DashboardCARef holds the CA of the dashboard certificate; nil when it serves HTTP.
	DashboardCARef *SecretKeyRef
}

// NamespacedName returns the key of the cluster resource.
func (t *Target) NamespacedName() types.NamespacedName {
	return types.NamespacedName{Name: t.Name, Namespace: t.Namespace}
}

// Resolve returns the target of ref. The error of the underlying Get is returned
// unwrapped, so callers can test it with apierrors.IsNotFound.
func Resolve(ctx context.Context, c client.Reader, ref wazuhv1.ClusterTargetRef) (*Target, error) {
	key := types.NamespacedName{Name: ref.Name, Namespace: ref.Namespace}
	switch ref.ClusterKind() {
	case wazuhv1.ClusterKindWazuhClusterV5:
		cluster := &wazuhv1alpha1.WazuhClusterV5{}
		if err := c.Get(ctx, key, cluster); err != nil {
			return nil, err
		}
		return FromWazuhClusterV5(cluster), nil
	case wazuhv1.ClusterKindWazuhCluster:
		cluster := &wazuhv1.WazuhCluster{}
		if err := c.Get(ctx, key, cluster); err != nil {
			return nil, err
		}
		return FromWazuhCluster(cluster), nil
	default:
		return nil, fmt.Errorf("unknown cluster kind %q", ref.Kind)
	}
}

// FromWazuhCluster returns the target of a Wazuh 4 cluster.
func FromWazuhCluster(cluster *wazuhv1.WazuhCluster) *Target {
	t := &Target{
		Kind:      wazuhv1.ClusterKindWazuhCluster,
		Name:      cluster.Name,
		Namespace: cluster.Namespace,
		Version:   cluster.Spec.Version,
		AdminUsernameRef: &SecretKeyRef{
			Name: constants.IndexerCredentialsName(cluster.Name), Keys: []string{constants.SecretKeyAdminUsername},
		},
		AdminPasswordRef: SecretKeyRef{Name: constants.IndexerCredentialsName(cluster.Name), Keys: []string{constants.SecretKeyAdminPassword}},
		IndexerCARef:     SecretKeyRef{Name: constants.IndexerCertsName(cluster.Name), Keys: []string{constants.SecretKeyCACert}},
	}
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.APICredentials != nil {
		t.APICredentials = cluster.Spec.Manager.APICredentials.DeepCopy()
	}
	if d := cluster.Spec.Dashboard; d != nil {
		t.HasDashboard = true
		t.DashboardHTTPS = d.EnableSSL == nil || *d.EnableSSL
		if t.DashboardHTTPS {
			// "ca.crt" is the layout of the certificate reconciler, "root-ca.pem" the
			// legacy builder layout.
			t.DashboardCARef = &SecretKeyRef{
				Name: constants.DashboardCertsName(cluster.Name),
				Keys: []string{constants.SecretKeyCACert, constants.SecretKeyRootCA},
			}
		}
	}
	return t
}

// IndexerBaseURL returns the in-cluster URL of the indexer REST API.
func (t *Target) IndexerBaseURL() string {
	if t.IndexerURL != "" {
		return t.IndexerURL
	}
	// Computed on use: the service FQDN needs the cluster domain, known at runtime.
	return fmt.Sprintf("https://%s:%d", constants.IndexerServiceFQDN(t.Name, t.Namespace), constants.PortIndexerREST)
}

// DashboardBaseURL returns the in-cluster URL of the dashboard.
func (t *Target) DashboardBaseURL() string {
	if t.DashboardURL != "" {
		return t.DashboardURL
	}
	scheme := "http"
	if t.DashboardHTTPS {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s:%d", scheme, constants.DashboardServiceFQDN(t.Name, t.Namespace), constants.PortDashboardHTTP)
}

// FromWazuhClusterV5 returns the target of a Wazuh 5 cluster.
func FromWazuhClusterV5(cluster *wazuhv1alpha1.WazuhClusterV5) *Target {
	n := wazuh5.NamesFor(cluster.Name)
	// The passwords the components use now, which may lag the desired ones
	// while they are rotated.
	credentials := n.AppliedCredentials()
	// The trust bundle of each component, which holds the previous CA during a rotation.
	bundle := func(secret string) *SecretKeyRef {
		return &SecretKeyRef{Name: secret, Keys: []string{wazuh5.KeyRootCA}}
	}
	return &Target{
		Kind:             wazuhv1.ClusterKindWazuhClusterV5,
		Name:             cluster.Name,
		Namespace:        cluster.Namespace,
		Version:          cluster.Spec.Version,
		HasDashboard:     cluster.Spec.Dashboard.DashboardEnabled(),
		DashboardHTTPS:   true,
		IndexerURL:       wazuh5.IndexerURL(n, cluster.Namespace),
		AdminUsername:    wazuh5.IndexerAdminUser,
		AdminPasswordRef: SecretKeyRef{Name: credentials, Keys: []string{wazuh5.KeyIndexerAdmin}},
		IndexerCARef:     *bundle(n.IndexerCerts()),
		DashboardURL:     wazuh5.DashboardURL(n, cluster.Namespace),
		DashboardCARef:   bundle(n.DashboardCerts()),
		APIURL:           wazuh5.ManagerAPIURL(n, cluster.Namespace),
		APIUsername:      wazuh5.ManagerAPIUser,
		APIPasswordRef:   &SecretKeyRef{Name: credentials, Keys: []string{wazuh5.KeyManagerAPI}},
		APICARef:         bundle(n.ManagerCerts()),
	}
}

// ReadSecretKey returns the value ref points to in the target namespace.
func (t *Target) ReadSecretKey(ctx context.Context, c client.Reader, ref SecretKeyRef) ([]byte, error) {
	s := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Name: ref.Name, Namespace: t.Namespace}, s); err != nil {
		return nil, fmt.Errorf("get secret %s: %w", ref.Name, err)
	}
	for _, k := range ref.Keys {
		if v, ok := s.Data[k]; ok {
			return v, nil
		}
	}
	return nil, fmt.Errorf("none of %v found in secret %s", ref.Keys, ref.Name)
}

// AdminCredentials returns the indexer admin user and password.
func (t *Target) AdminCredentials(ctx context.Context, c client.Reader) (username, password string, err error) {
	username = t.AdminUsername
	if t.AdminUsernameRef != nil {
		u, err := t.ReadSecretKey(ctx, c, *t.AdminUsernameRef)
		if err != nil {
			return "", "", err
		}
		username = string(u)
	}
	p, err := t.ReadSecretKey(ctx, c, t.AdminPasswordRef)
	if err != nil {
		return "", "", err
	}
	return username, string(p), nil
}
