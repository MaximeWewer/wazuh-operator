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
	"fmt"
	"io"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/adapters"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/api"
)

// SyncResult holds the results of a security synchronization operation
type SyncResult struct {
	UsersCreated        int
	UsersUpdated        int
	UsersFailed         int
	RolesCreated        int
	RolesUpdated        int
	RolesFailed         int
	MappingsCreated     int
	MappingsUpdated     int
	MappingsFailed      int
	TenantsCreated      int
	TenantsUpdated      int
	TenantsFailed       int
	ActionGroupsCreated int
	ActionGroupsUpdated int
	ActionGroupsFailed  int
	Errors              []error
}

// HasErrors returns true if any errors occurred during sync
func (r *SyncResult) HasErrors() bool {
	return len(r.Errors) > 0
}

// TotalSynced returns the total number of successfully synced resources
func (r *SyncResult) TotalSynced() int {
	return r.UsersCreated + r.UsersUpdated +
		r.RolesCreated + r.RolesUpdated +
		r.MappingsCreated + r.MappingsUpdated +
		r.TenantsCreated + r.TenantsUpdated +
		r.ActionGroupsCreated + r.ActionGroupsUpdated
}

// SecurityConfigSynchronizer synchronizes security CRDs to OpenSearch
type SecurityConfigSynchronizer struct {
	k8sClient     client.Client
	clientFactory *OpenSearchClientFactory
	recorder      record.EventRecorder
}

// NewSecurityConfigSynchronizer creates a new SecurityConfigSynchronizer
func NewSecurityConfigSynchronizer(k8sClient client.Client, factory *OpenSearchClientFactory, recorder record.EventRecorder) *SecurityConfigSynchronizer {
	return &SecurityConfigSynchronizer{
		k8sClient:     k8sClient,
		clientFactory: factory,
		recorder:      recorder,
	}
}

// SyncAllForCluster syncs all security CRDs for a cluster
func (s *SecurityConfigSynchronizer) SyncAllForCluster(ctx context.Context, cluster *wazuhv1.WazuhCluster) (*SyncResult, error) {
	logger := log.FromContext(ctx).WithValues("cluster", cluster.Name)
	result := &SyncResult{}

	// Get OpenSearch client
	osClient, err := s.clientFactory.GetClientForCluster(ctx, cluster)
	if err != nil {
		return nil, fmt.Errorf("failed to create OpenSearch client: %w", err)
	}

	// Check if security is initialized
	checker := NewSecurityInitializationChecker(osClient)
	initialized, err := checker.CheckInitialized(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to check security initialization: %w", err)
	}
	if !initialized {
		return nil, fmt.Errorf("security not initialized, cannot sync")
	}

	logger.Info("Starting security CRD synchronization")

	// Sync users
	if err := s.SyncUsers(ctx, cluster, osClient, result); err != nil {
		result.Errors = append(result.Errors, fmt.Errorf("users sync error: %w", err))
	}

	// Sync roles
	if err := s.SyncRoles(ctx, cluster, osClient, result); err != nil {
		result.Errors = append(result.Errors, fmt.Errorf("roles sync error: %w", err))
	}

	// Sync role mappings
	if err := s.SyncRoleMappings(ctx, cluster, osClient, result); err != nil {
		result.Errors = append(result.Errors, fmt.Errorf("role mappings sync error: %w", err))
	}

	// Sync tenants
	if err := s.SyncTenants(ctx, cluster, osClient, result); err != nil {
		result.Errors = append(result.Errors, fmt.Errorf("tenants sync error: %w", err))
	}

	// Sync action groups
	if err := s.SyncActionGroups(ctx, cluster, osClient, result); err != nil {
		result.Errors = append(result.Errors, fmt.Errorf("action groups sync error: %w", err))
	}

	logger.Info("Security CRD synchronization completed",
		"totalSynced", result.TotalSynced(),
		"errors", len(result.Errors))

	return result, nil
}

// SyncUsers syncs all OpenSearchUser CRDs for a cluster
func (s *SecurityConfigSynchronizer) SyncUsers(ctx context.Context, cluster *wazuhv1.WazuhCluster, osClient *api.Client, result *SyncResult) error {
	logger := log.FromContext(ctx).WithValues("cluster", cluster.Name, "resourceType", "user")

	// List all users for this cluster
	var userList wazuhv1.OpenSearchUserList
	if err := s.k8sClient.List(ctx, &userList /* cross-namespace */); err != nil {
		return fmt.Errorf("failed to list OpenSearchUser CRDs: %w", err)
	}

	for _, user := range userList.Items {
		if !matchesCluster(user.Spec.ClusterRefs, cluster.Name, cluster.Namespace) {
			continue
		}

		logger.V(1).Info("Syncing user", "user", user.Name)

		// Presence-only: skip when the user already exists - the per-CR OpenSearchUser
		// controller owns its content (including password changes). This also avoids an
		// unnecessary password-secret read.
		if exists, err := s.securityResourceExists(ctx, osClient, "/_plugins/_security/api/internalusers/"+user.Name); err == nil && exists {
			result.UsersUpdated++
			continue
		}

		// Build the user request
		secUser, err := s.buildSecurityUser(ctx, &user)
		if err != nil {
			logger.Error(err, "Failed to build security user", "user", user.Name)
			result.UsersFailed++
			result.Errors = append(result.Errors, fmt.Errorf("user %s: %w", user.Name, err))
			s.updateUserStatus(ctx, &user, wazuhv1.OpenSearchResourcePhaseFailed, err.Error())
			continue
		}

		// Create or update the user in OpenSearch
		if err := s.createOrUpdateUser(ctx, osClient, user.Name, secUser); err != nil {
			logger.Error(err, "Failed to sync user", "user", user.Name)
			result.UsersFailed++
			result.Errors = append(result.Errors, fmt.Errorf("user %s: %w", user.Name, err))
			s.updateUserStatus(ctx, &user, wazuhv1.OpenSearchResourcePhaseFailed, err.Error())
			continue
		}

		// Update status to Ready
		s.updateUserStatus(ctx, &user, wazuhv1.OpenSearchResourcePhaseReady, "User synced successfully")
		result.UsersUpdated++ // We use updated since create/update is idempotent
	}

	return nil
}

// buildSecurityUser builds an adapters.SecurityUser from an OpenSearchUser CRD
func (s *SecurityConfigSynchronizer) buildSecurityUser(ctx context.Context, user *wazuhv1.OpenSearchUser) (*adapters.SecurityUser, error) {
	secUser := &adapters.SecurityUser{
		BackendRoles:            user.Spec.BackendRoles,
		Attributes:              user.Spec.Attributes,
		Description:             user.Spec.Description,
		OpendistroSecurityRoles: user.Spec.OpenSearchRoles,
	}

	// Get password or hash
	if user.Spec.Hash != "" {
		secUser.Hash = user.Spec.Hash
	} else if user.Spec.PasswordSecret != nil {
		// Get password from secret and OpenSearch will hash it
		credManager := NewCredentialManager(s.k8sClient, s.recorder)
		password, err := credManager.GetPasswordFromCRD(ctx, user)
		if err != nil {
			return nil, fmt.Errorf("failed to get password: %w", err)
		}
		secUser.Password = password
	} else {
		return nil, fmt.Errorf("user %s has no password or hash configured", user.Name)
	}

	return secUser, nil
}

// securityResourceExists reports whether a security resource already exists in OpenSearch.
// The synchronizer's role is to guarantee presence (bootstrap and recovery after a
// securityadmin reset); the per-CR controllers own the content and its updates. Skipping
// the write when the resource already exists avoids redundant writes to the single
// .opendistro_security config document, which would otherwise make the security plugin
// reload the whole config on every cluster reconcile. On an unexpected status the check
// returns an error so the caller falls back to writing (fail safe).
func (s *SecurityConfigSynchronizer) securityResourceExists(ctx context.Context, osClient *api.Client, path string) (bool, error) {
	resp, err := osClient.Get(ctx, path)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 404:
		return false, nil
	case 200:
		return true, nil
	default:
		body, _ := io.ReadAll(resp.Body)
		return false, fmt.Errorf("unexpected status checking %s: HTTP %d: %s", path, resp.StatusCode, string(body))
	}
}

// putSecurity performs a PUT to the .opendistro_security config API under the per-cluster
// security write lock, so the synchronizer's writes serialize with the per-CR controllers'
// writes (both target the same single config document with optimistic concurrency).
func (s *SecurityConfigSynchronizer) putSecurity(ctx context.Context, osClient *api.Client, path string, body any) (int, []byte, error) {
	var status int
	var respBody []byte
	err := api.WithSecurityWriteLock(osClient.SecurityKey(), func() error {
		resp, err := osClient.Put(ctx, path, body)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		status = resp.StatusCode
		respBody, _ = io.ReadAll(resp.Body)
		return nil
	})
	return status, respBody, err
}

// createOrUpdateUser creates or updates a user in OpenSearch
func (s *SecurityConfigSynchronizer) createOrUpdateUser(ctx context.Context, osClient *api.Client, username string, user *adapters.SecurityUser) error {
	// The OpenSearch API is idempotent - PUT will create or update
	status, body, err := s.putSecurity(ctx, osClient, "/_plugins/_security/api/internalusers/"+username, user)
	if err != nil {
		return err
	}
	if status != 200 && status != 201 {
		return fmt.Errorf("failed to create/update user: HTTP %d: %s", status, string(body))
	}
	return nil
}

// updateUserStatus updates the status of an OpenSearchUser CRD.
// Skips the write when phase, message and generation are unchanged.
func (s *SecurityConfigSynchronizer) updateUserStatus(ctx context.Context, user *wazuhv1.OpenSearchUser, phase wazuhv1.OpenSearchResourcePhase, message string) {
	if user.Status.Phase == phase && user.Status.Message == message && user.Status.ObservedGeneration == user.Generation {
		return
	}
	user.Status.Phase = phase
	user.Status.Message = message
	user.Status.LastSyncTime = &metav1.Time{Time: time.Now()}
	user.Status.ObservedGeneration = user.Generation

	if err := s.k8sClient.Status().Update(ctx, user); err != nil {
		log.FromContext(ctx).Error(err, "Failed to update user status", "user", user.Name)
	}
}

// SyncRoles syncs all OpenSearchRole CRDs for a cluster
func (s *SecurityConfigSynchronizer) SyncRoles(ctx context.Context, cluster *wazuhv1.WazuhCluster, osClient *api.Client, result *SyncResult) error {
	logger := log.FromContext(ctx).WithValues("cluster", cluster.Name, "resourceType", "role")

	// List all roles for this cluster
	var roleList wazuhv1.OpenSearchRoleList
	if err := s.k8sClient.List(ctx, &roleList /* cross-namespace */); err != nil {
		return fmt.Errorf("failed to list OpenSearchRole CRDs: %w", err)
	}

	for _, role := range roleList.Items {
		if !matchesCluster(role.Spec.ClusterRefs, cluster.Name, cluster.Namespace) {
			continue
		}

		logger.V(1).Info("Syncing role", "role", role.Name)

		rolePath := "/_plugins/_security/api/roles/" + role.ResolveRoleName()

		// Presence-only: skip the write when the role already exists - the per-CR
		// OpenSearchRole controller owns its content. This avoids the redundant writes
		// that reload the whole security config every reconcile.
		if exists, err := s.securityResourceExists(ctx, osClient, rolePath); err == nil && exists {
			result.RolesUpdated++
			continue
		}

		// Build the role request
		secRole := s.buildSecurityRole(&role)

		// Create the role in OpenSearch (serialized via the security write lock)
		status, body, err := s.putSecurity(ctx, osClient, rolePath, secRole)
		if err != nil {
			logger.Error(err, "Failed to sync role", "role", role.Name)
			result.RolesFailed++
			result.Errors = append(result.Errors, fmt.Errorf("role %s: %w", role.Name, err))
			s.updateRoleStatus(ctx, &role, wazuhv1.OpenSearchResourcePhaseFailed, err.Error())
			continue
		}
		if status != 200 && status != 201 {
			result.RolesFailed++
			errMsg := fmt.Sprintf("HTTP %d: %s", status, string(body))
			s.updateRoleStatus(ctx, &role, wazuhv1.OpenSearchResourcePhaseFailed, errMsg)
			continue
		}

		s.updateRoleStatus(ctx, &role, wazuhv1.OpenSearchResourcePhaseReady, "Role synced successfully")
		result.RolesUpdated++
	}

	return nil
}

// buildSecurityRole builds an adapters.SecurityRole from an OpenSearchRole CRD
func (s *SecurityConfigSynchronizer) buildSecurityRole(role *wazuhv1.OpenSearchRole) *adapters.SecurityRole {
	secRole := &adapters.SecurityRole{
		Description:        role.Spec.Description,
		ClusterPermissions: role.Spec.ClusterPermissions,
	}

	// Convert index permissions
	for _, ip := range role.Spec.IndexPermissions {
		secRole.IndexPermissions = append(secRole.IndexPermissions, adapters.IndexPermission{
			IndexPatterns:  ip.IndexPatterns,
			AllowedActions: ip.AllowedActions,
		})
	}

	// Convert tenant permissions
	for _, tp := range role.Spec.TenantPermissions {
		secRole.TenantPermissions = append(secRole.TenantPermissions, adapters.TenantPermission{
			TenantPatterns: tp.TenantPatterns,
			AllowedActions: tp.AllowedActions,
		})
	}

	return secRole
}

// updateRoleStatus updates the status of an OpenSearchRole CRD.
// Skips the write when phase, message and generation are unchanged.
func (s *SecurityConfigSynchronizer) updateRoleStatus(ctx context.Context, role *wazuhv1.OpenSearchRole, phase wazuhv1.OpenSearchResourcePhase, message string) {
	if role.Status.Phase == phase && role.Status.Message == message && role.Status.ObservedGeneration == role.Generation {
		return
	}
	role.Status.Phase = phase
	role.Status.Message = message
	role.Status.LastSyncTime = &metav1.Time{Time: time.Now()}
	role.Status.ObservedGeneration = role.Generation

	if err := s.k8sClient.Status().Update(ctx, role); err != nil {
		log.FromContext(ctx).Error(err, "Failed to update role status", "role", role.Name)
	}
}

// SyncRoleMappings syncs all OpenSearchRoleMapping CRDs for a cluster
func (s *SecurityConfigSynchronizer) SyncRoleMappings(ctx context.Context, cluster *wazuhv1.WazuhCluster, osClient *api.Client, result *SyncResult) error {
	logger := log.FromContext(ctx).WithValues("cluster", cluster.Name, "resourceType", "rolemapping")

	// List all role mappings for this cluster
	var mappingList wazuhv1.OpenSearchRoleMappingList
	if err := s.k8sClient.List(ctx, &mappingList /* cross-namespace */); err != nil {
		return fmt.Errorf("failed to list OpenSearchRoleMapping CRDs: %w", err)
	}

	for _, mapping := range mappingList.Items {
		if !matchesCluster(mapping.Spec.ClusterRefs, cluster.Name, cluster.Namespace) {
			continue
		}

		logger.V(1).Info("Syncing role mapping", "mapping", mapping.Name)

		mappingPath := "/_plugins/_security/api/rolesmapping/" + mapping.ResolveRoleName()

		// Presence-only: skip when the mapping already exists - the per-CR controller owns content.
		if exists, err := s.securityResourceExists(ctx, osClient, mappingPath); err == nil && exists {
			result.MappingsUpdated++
			continue
		}

		// Build the mapping request. Unset lists are omitted: the security API rejects null.
		reqBody := api.RoleMapping{
			Description:     mapping.Spec.Description,
			BackendRoles:    mapping.Spec.BackendRoles,
			Hosts:           mapping.Spec.Hosts,
			Users:           mapping.Spec.Users,
			AndBackendRoles: mapping.Spec.AndBackendRoles,
		}

		// Create the role mapping in OpenSearch (serialized via the security write lock)
		status, body, err := s.putSecurity(ctx, osClient, mappingPath, reqBody)
		if err != nil {
			logger.Error(err, "Failed to sync role mapping", "mapping", mapping.Name)
			result.MappingsFailed++
			result.Errors = append(result.Errors, fmt.Errorf("mapping %s: %w", mapping.Name, err))
			s.updateRoleMappingStatus(ctx, &mapping, wazuhv1.OpenSearchResourcePhaseFailed, err.Error())
			continue
		}
		if status != 200 && status != 201 {
			result.MappingsFailed++
			errMsg := fmt.Sprintf("HTTP %d: %s", status, string(body))
			s.updateRoleMappingStatus(ctx, &mapping, wazuhv1.OpenSearchResourcePhaseFailed, errMsg)
			continue
		}

		s.updateRoleMappingStatus(ctx, &mapping, wazuhv1.OpenSearchResourcePhaseReady, "Role mapping synced successfully")
		result.MappingsUpdated++
	}

	return nil
}

// updateRoleMappingStatus updates the status of an OpenSearchRoleMapping CRD.
// Skips the write when phase, message and generation are unchanged.
func (s *SecurityConfigSynchronizer) updateRoleMappingStatus(ctx context.Context, mapping *wazuhv1.OpenSearchRoleMapping, phase wazuhv1.OpenSearchResourcePhase, message string) {
	if mapping.Status.Phase == phase && mapping.Status.Message == message && mapping.Status.ObservedGeneration == mapping.Generation {
		return
	}
	mapping.Status.Phase = phase
	mapping.Status.Message = message
	mapping.Status.LastSyncTime = &metav1.Time{Time: time.Now()}
	mapping.Status.ObservedGeneration = mapping.Generation

	if err := s.k8sClient.Status().Update(ctx, mapping); err != nil {
		log.FromContext(ctx).Error(err, "Failed to update role mapping status", "mapping", mapping.Name)
	}
}

// SyncTenants syncs all OpenSearchTenant CRDs for a cluster
func (s *SecurityConfigSynchronizer) SyncTenants(ctx context.Context, cluster *wazuhv1.WazuhCluster, osClient *api.Client, result *SyncResult) error {
	logger := log.FromContext(ctx).WithValues("cluster", cluster.Name, "resourceType", "tenant")

	// List all tenants for this cluster
	var tenantList wazuhv1.OpenSearchTenantList
	if err := s.k8sClient.List(ctx, &tenantList /* cross-namespace */); err != nil {
		return fmt.Errorf("failed to list OpenSearchTenant CRDs: %w", err)
	}

	for _, tenant := range tenantList.Items {
		if !matchesCluster(tenant.Spec.ClusterRefs, cluster.Name, cluster.Namespace) {
			continue
		}

		logger.V(1).Info("Syncing tenant", "tenant", tenant.Name)

		tenantPath := "/_plugins/_security/api/tenants/" + tenant.Name

		// Presence-only: skip when the tenant already exists - the per-CR controller owns content.
		if exists, err := s.securityResourceExists(ctx, osClient, tenantPath); err == nil && exists {
			result.TenantsUpdated++
			continue
		}

		// Build the tenant request
		reqBody := map[string]any{
			"description": tenant.Spec.Description,
		}

		// Create the tenant in OpenSearch (serialized via the security write lock)
		status, body, err := s.putSecurity(ctx, osClient, tenantPath, reqBody)
		if err != nil {
			logger.Error(err, "Failed to sync tenant", "tenant", tenant.Name)
			result.TenantsFailed++
			result.Errors = append(result.Errors, fmt.Errorf("tenant %s: %w", tenant.Name, err))
			s.updateTenantStatus(ctx, &tenant, wazuhv1.OpenSearchResourcePhaseFailed, err.Error())
			continue
		}
		if status != 200 && status != 201 {
			result.TenantsFailed++
			errMsg := fmt.Sprintf("HTTP %d: %s", status, string(body))
			s.updateTenantStatus(ctx, &tenant, wazuhv1.OpenSearchResourcePhaseFailed, errMsg)
			continue
		}

		s.updateTenantStatus(ctx, &tenant, wazuhv1.OpenSearchResourcePhaseReady, "Tenant synced successfully")
		result.TenantsUpdated++
	}

	return nil
}

// updateTenantStatus updates the status of an OpenSearchTenant CRD.
// Skips the write when phase, message and generation are unchanged.
func (s *SecurityConfigSynchronizer) updateTenantStatus(ctx context.Context, tenant *wazuhv1.OpenSearchTenant, phase wazuhv1.OpenSearchResourcePhase, message string) {
	if tenant.Status.Phase == phase && tenant.Status.Message == message && tenant.Status.ObservedGeneration == tenant.Generation {
		return
	}
	tenant.Status.Phase = phase
	tenant.Status.Message = message
	tenant.Status.LastSyncTime = &metav1.Time{Time: time.Now()}
	tenant.Status.ObservedGeneration = tenant.Generation

	if err := s.k8sClient.Status().Update(ctx, tenant); err != nil {
		log.FromContext(ctx).Error(err, "Failed to update tenant status", "tenant", tenant.Name)
	}
}

// SyncActionGroups syncs all OpenSearchActionGroup CRDs for a cluster
func (s *SecurityConfigSynchronizer) SyncActionGroups(ctx context.Context, cluster *wazuhv1.WazuhCluster, osClient *api.Client, result *SyncResult) error {
	logger := log.FromContext(ctx).WithValues("cluster", cluster.Name, "resourceType", "actiongroup")

	// List all action groups for this cluster
	var actionGroupList wazuhv1.OpenSearchActionGroupList
	if err := s.k8sClient.List(ctx, &actionGroupList /* cross-namespace */); err != nil {
		return fmt.Errorf("failed to list OpenSearchActionGroup CRDs: %w", err)
	}

	for _, ag := range actionGroupList.Items {
		if !matchesCluster(ag.Spec.ClusterRefs, cluster.Name, cluster.Namespace) {
			continue
		}

		logger.V(1).Info("Syncing action group", "actionGroup", ag.Name)

		agPath := "/_plugins/_security/api/actiongroups/" + ag.Name

		// Presence-only: skip when the action group already exists - the per-CR controller owns content.
		if exists, err := s.securityResourceExists(ctx, osClient, agPath); err == nil && exists {
			result.ActionGroupsUpdated++
			continue
		}

		// Build the action group request
		reqBody := map[string]any{
			"allowed_actions": ag.Spec.AllowedActions,
		}

		// Create the action group in OpenSearch (serialized via the security write lock)
		status, body, err := s.putSecurity(ctx, osClient, agPath, reqBody)
		if err != nil {
			logger.Error(err, "Failed to sync action group", "actionGroup", ag.Name)
			result.ActionGroupsFailed++
			result.Errors = append(result.Errors, fmt.Errorf("actiongroup %s: %w", ag.Name, err))
			s.updateActionGroupStatus(ctx, &ag, wazuhv1.OpenSearchResourcePhaseFailed, err.Error())
			continue
		}
		if status != 200 && status != 201 {
			result.ActionGroupsFailed++
			errMsg := fmt.Sprintf("HTTP %d: %s", status, string(body))
			s.updateActionGroupStatus(ctx, &ag, wazuhv1.OpenSearchResourcePhaseFailed, errMsg)
			continue
		}

		s.updateActionGroupStatus(ctx, &ag, wazuhv1.OpenSearchResourcePhaseReady, "Action group synced successfully")
		result.ActionGroupsUpdated++
	}

	return nil
}

// updateActionGroupStatus updates the status of an OpenSearchActionGroup CRD.
// Skips the write when phase, message and generation are unchanged.
func (s *SecurityConfigSynchronizer) updateActionGroupStatus(ctx context.Context, ag *wazuhv1.OpenSearchActionGroup, phase wazuhv1.OpenSearchResourcePhase, message string) {
	if ag.Status.Phase == phase && ag.Status.Message == message && ag.Status.ObservedGeneration == ag.Generation {
		return
	}
	ag.Status.Phase = phase
	ag.Status.Message = message
	ag.Status.LastSyncTime = &metav1.Time{Time: time.Now()}
	ag.Status.ObservedGeneration = ag.Generation

	if err := s.k8sClient.Status().Update(ctx, ag); err != nil {
		log.FromContext(ctx).Error(err, "Failed to update action group status", "actionGroup", ag.Name)
	}
}
