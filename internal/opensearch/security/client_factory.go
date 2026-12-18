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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/api"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/clustertarget"
)

// cachedClient holds a cached api.Client and the hash of the credentials
// used to create it. When credentials or CA rotate, the hash changes and
// the client is recreated.
type cachedClient struct {
	client    *api.Client
	credsHash string
}

// OpenSearchClientFactory creates OpenSearch clients from cluster references.
// Clients are cached per cluster (namespace/name) and reused across reconciliations
// as long as credentials and CA certificate remain unchanged.
type OpenSearchClientFactory struct {
	k8sClient client.Client
	mu        sync.RWMutex
	cache     map[string]*cachedClient
}

// NewOpenSearchClientFactory creates a new OpenSearchClientFactory
func NewOpenSearchClientFactory(k8sClient client.Client) *OpenSearchClientFactory {
	return &OpenSearchClientFactory{
		k8sClient: k8sClient,
		cache:     make(map[string]*cachedClient),
	}
}

// GetClient returns an authenticated OpenSearch client for a cluster by reference
func (f *OpenSearchClientFactory) GetClient(ctx context.Context, clusterRef types.NamespacedName) (*api.Client, error) {
	target, err := clustertarget.Resolve(ctx, f.k8sClient, wazuhv1.ClusterTargetRef{WazuhClusterRef: wazuhv1.WazuhClusterRef{Name: clusterRef.Name, Namespace: clusterRef.Namespace}})
	if err != nil {
		return nil, fmt.Errorf("failed to get WazuhCluster %s: %w", clusterRef, err)
	}

	return f.getClient(ctx, target)
}

// GetClientForCluster returns an authenticated OpenSearch client using cluster object directly.
func (f *OpenSearchClientFactory) GetClientForCluster(ctx context.Context, cluster *wazuhv1.WazuhCluster) (*api.Client, error) {
	return f.getClient(ctx, clustertarget.FromWazuhCluster(cluster))
}

// getClient returns an authenticated OpenSearch client for a cluster target.
// Clients are cached and reused across calls; a new client is created only when
// credentials or CA certificate change.
func (f *OpenSearchClientFactory) getClient(ctx context.Context, cluster *clustertarget.Target) (*api.Client, error) {
	// Get credentials from secret
	username, password, err := f.getCredentials(ctx, cluster)
	if err != nil {
		return nil, fmt.Errorf("failed to get credentials: %w", err)
	}

	// Get CA certificate from secret
	caCert, err := f.getCACertificate(ctx, cluster)
	if err != nil {
		return nil, fmt.Errorf("failed to get CA certificate: %w", err)
	}

	// Compute a hash over credentials + CA to detect rotation
	hash := computeCredsHash(username, password, caCert)
	cacheKey := cluster.Kind + "/" + cluster.Namespace + "/" + cluster.Name

	// Fast path: check cache under read lock
	f.mu.RLock()
	if cached, ok := f.cache[cacheKey]; ok && cached.credsHash == hash {
		f.mu.RUnlock()
		return cached.client, nil
	}
	f.mu.RUnlock()

	// Slow path: create a new client and store it
	baseURL := f.buildServiceURL(cluster)
	config := api.ClientConfig{
		BaseURL:  baseURL,
		Username: username,
		Password: password,
		CACert:   caCert,
		Insecure: false, // Always verify TLS in production
	}

	newClient, err := api.NewClient(config)
	if err != nil {
		return nil, err
	}

	f.mu.Lock()
	f.cache[cacheKey] = &cachedClient{client: newClient, credsHash: hash}
	f.mu.Unlock()

	return newClient, nil
}

// getCredentials returns the indexer admin credentials of the target.
func (f *OpenSearchClientFactory) getCredentials(ctx context.Context, cluster *clustertarget.Target) (username, password string, err error) {
	return cluster.AdminCredentials(ctx, f.k8sClient)
}

// getCACertificate returns the CA the indexer certificate is verified against.
func (f *OpenSearchClientFactory) getCACertificate(ctx context.Context, cluster *clustertarget.Target) ([]byte, error) {
	return cluster.ReadSecretKey(ctx, f.k8sClient, cluster.IndexerCARef)
}

// buildServiceURL returns the in-cluster URL of the indexer REST API.
func (f *OpenSearchClientFactory) buildServiceURL(cluster *clustertarget.Target) string {
	return cluster.IndexerBaseURL()
}

// GetConnectionInfoForRef returns raw connection parameters for a cluster
// addressed by a WazuhClusterRef (mandatory name and namespace). Cross-namespace safe.
func (f *OpenSearchClientFactory) GetConnectionInfoForRef(ctx context.Context, ref wazuhv1.ClusterTargetRef) (baseURL, username, password string, caCert []byte, err error) {
	cluster, err := clustertarget.Resolve(ctx, f.k8sClient, ref)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("failed to get %s %s/%s: %w", ref.ClusterKind(), ref.Namespace, ref.Name, err)
	}

	username, password, err = f.getCredentials(ctx, cluster)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("failed to get credentials: %w", err)
	}

	caCert, err = f.getCACertificate(ctx, cluster)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("failed to get CA certificate: %w", err)
	}

	baseURL = f.buildServiceURL(cluster)
	return baseURL, username, password, caCert, nil
}

// GetClientForClusterRef returns an authenticated OpenSearch client for a cluster
// addressed by a WazuhClusterRef. Cross-namespace safe.
func (f *OpenSearchClientFactory) GetClientForClusterRef(ctx context.Context, ref wazuhv1.ClusterTargetRef) (*api.Client, error) {
	target, err := clustertarget.Resolve(ctx, f.k8sClient, ref)
	if err != nil {
		return nil, fmt.Errorf("failed to get %s %s/%s: %w", ref.ClusterKind(), ref.Namespace, ref.Name, err)
	}
	return f.getClient(ctx, target)
}

// computeCredsHash produces a short hash over the material that determines
// whether an existing cached client is still valid.
func computeCredsHash(username, password string, caCert []byte) string {
	h := sha256.New()
	h.Write([]byte(username))
	h.Write([]byte{0})
	h.Write([]byte(password))
	h.Write([]byte{0})
	h.Write(caCert)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// DashboardConnectionInfo holds what is needed to call the OpenSearch Dashboards HTTP API
// of a cluster: its in-cluster URL, the indexer admin credentials (the dashboard
// authenticates them against the indexer) and the CA of its HTTPS certificate.
type DashboardConnectionInfo struct {
	BaseURL  string
	Username string
	Password string
	// CACert is empty when the dashboard serves plain HTTP (spec.dashboard.enableSSL: false).
	CACert []byte
}

// GetDashboardConnectionInfoForRef returns the Dashboards API connection info for a cluster
// addressed by a WazuhClusterRef. It fails when the cluster has no dashboard.
func (f *OpenSearchClientFactory) GetDashboardConnectionInfoForRef(ctx context.Context, ref wazuhv1.ClusterTargetRef) (*DashboardConnectionInfo, error) {
	cluster, err := clustertarget.Resolve(ctx, f.k8sClient, ref)
	if err != nil {
		return nil, fmt.Errorf("failed to get %s %s/%s: %w", ref.ClusterKind(), ref.Namespace, ref.Name, err)
	}
	if !cluster.HasDashboard {
		return nil, fmt.Errorf("%s %s/%s has no dashboard", cluster.Kind, ref.Namespace, ref.Name)
	}

	username, password, err := f.getCredentials(ctx, cluster)
	if err != nil {
		return nil, fmt.Errorf("failed to get credentials: %w", err)
	}

	info := &DashboardConnectionInfo{BaseURL: cluster.DashboardBaseURL(), Username: username, Password: password}
	if cluster.DashboardCARef != nil {
		if info.CACert, err = cluster.ReadSecretKey(ctx, f.k8sClient, *cluster.DashboardCARef); err != nil {
			return nil, fmt.Errorf("dashboard CA certificate: %w", err)
		}
	}
	return info, nil
}
