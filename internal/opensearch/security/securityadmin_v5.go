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
	"encoding/base64"
	"fmt"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
)

// Wazuh 5 indexer layout (V1): its own security plugin directory, and the admin
// pair next to the node certificates, readable by root only.
const (
	v5IndexerContainer = "wazuh-indexer"
	v5SecurityAdmin    = "/usr/share/wazuh-indexer/plugins/wazuh-indexer-security/tools/securityadmin.sh"
	v5CertsDir         = "/usr/share/wazuh-indexer/config/certs"
)

// buildInlineSecurityConfigCommandV5 pushes config.yml with the admin pair of a
// Wazuh 5 indexer node.
func buildInlineSecurityConfigCommandV5(securityConfigYML string) []string {
	encoded := base64.StdEncoding.EncodeToString([]byte(securityConfigYML))
	return []string{"bash", "-c", fmt.Sprintf(
		"umask 077; echo '%[1]s' | base64 -d > /tmp/config.yml; "+
			"OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk %[2]s -f /tmp/config.yml -t config -icl -nhnv "+
			"-cacert %[3]s/root-ca.pem -cert %[3]s/admin.pem -key %[3]s/admin-key.pem; "+
			"rc=$?; rm -f /tmp/config.yml; exit $rc",
		encoded, v5SecurityAdmin, v5CertsDir)}
}

// ApplySecurityConfigV5 pushes config.yml to a WazuhClusterV5 through
// securityadmin.sh in one of its indexer pods.
func (e *SecurityAdminExecutor) ApplySecurityConfigV5(ctx context.Context, clusterName, namespace, securityConfigYML string) error {
	if securityConfigYML == "" {
		return fmt.Errorf("empty security config content for cluster %s/%s", namespace, clusterName)
	}
	pod, err := e.runningPod(ctx, clusterName, namespace, wazuh5.SelectorLabels(clusterName, wazuh5.ComponentIndexer))
	if err != nil {
		return err
	}
	logf.FromContext(ctx).Info("Executing securityadmin.sh", "cluster", clusterName, "namespace", namespace, "pod", pod)
	stdout, stderr, err := e.execInContainer(ctx, namespace, pod, v5IndexerContainer, buildInlineSecurityConfigCommandV5(securityConfigYML))
	if err != nil {
		return fmt.Errorf("securityadmin.sh failed: %w (stdout: %s, stderr: %s)", err, stdout, stderr)
	}
	return nil
}
