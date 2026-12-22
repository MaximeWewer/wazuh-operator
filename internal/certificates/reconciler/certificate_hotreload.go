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

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/hotreload"
)

// HotReloadResult contains the result of a hot reload operation
type HotReloadResult = hotreload.HotReloadResult

// ShouldTriggerHotReload determines if hot reload should be triggered based on cluster config
func (r *CertificateReconciler) ShouldTriggerHotReload(cluster *wazuhv1.WazuhCluster) bool {
	return r.HotReloader.ShouldTriggerHotReload(cluster)
}

// ShouldForceAPIReload determines if API reload should be forced
func (r *CertificateReconciler) ShouldForceAPIReload(cluster *wazuhv1.WazuhCluster) bool {
	return r.HotReloader.ShouldForceAPIReload(cluster)
}

// TriggerCertificateHotReload triggers the appropriate hot reload mechanism based on version.
// Whether the pods then serve the new certificate is checked by the indexer reconciler.
func (r *CertificateReconciler) TriggerCertificateHotReload(ctx context.Context, cluster *wazuhv1.WazuhCluster) *HotReloadResult {
	return r.HotReloader.TriggerHotReload(ctx, cluster)
}
