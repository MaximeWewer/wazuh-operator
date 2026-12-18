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

package wazuh5

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"

	"github.com/MaximeWewer/wazuh-operator/internal/shared/patch"
)

// AnnotationCredentialsHash restarts the pods of a component once its passwords
// were rotated. The applied credentials Secret carries one per component.
const AnnotationCredentialsHash = "resources.wazuh.com/credentials-hash"

// IndexerContainer is the indexer container of an indexer pod.
const IndexerContainer = "wazuh-indexer"

// Indexer users of the passwords, as the 5.0 internal_users.yml names them.
var indexerUsers = map[string]string{
	KeyIndexerAdmin:        IndexerAdminUser,
	KeyIndexerKibanaserver: "kibanaserver",
	KeyIndexerManager:      "wazuh-manager",
}

// Server API users of the passwords.
var apiUsers = map[string]string{
	KeyManagerAPI: ManagerAPIUser,
	KeyManagerWUI: "wazuh-internal-client",
}

// RestartKeys are the passwords a running component reads from its credentials
// file: a rotation of one of them restarts the component. The indexer reads its
// file only to create its security index, and probes with the admin certificate.
var RestartKeys = map[string][]string{
	ComponentManager:   ManagerPasswordKeys,
	ComponentDashboard: DashboardPasswordKeys,
}

// ChangedPasswords returns the keys whose desired password differs from the applied one.
func ChangedPasswords(applied, desired map[string][]byte) []string {
	var out []string
	for _, k := range AllPasswordKeys {
		if !bytes.Equal(applied[k], desired[k]) {
			out = append(out, k)
		}
	}
	return out
}

// RestartStamp returns the credentials hash of a component, or "" when none of
// its restart keys is among the changed ones.
func RestartStamp(component string, changed []string, passwords map[string][]byte) string {
	keys := RestartKeys[component]
	if !slices.ContainsFunc(changed, func(k string) bool { return slices.Contains(keys, k) }) {
		return ""
	}
	sub := make(map[string][]byte, len(keys))
	for _, k := range keys {
		sub[k] = passwords[k]
	}
	return patch.ComputeSecretHash(sub)
}

// StampCredentials sets the credentials hash on a pod template; an empty stamp
// leaves the template as it is, so that a cluster never rotated keeps its pods.
func StampCredentials(t *corev1.PodTemplateSpec, stamp string) {
	if stamp == "" {
		return
	}
	if t.Annotations == nil {
		t.Annotations = map[string]string{}
	}
	t.Annotations[AnnotationCredentialsHash] = stamp
}

// IndexerPasswordsPatch returns the internalusers PATCH that sets the indexer
// passwords among changed. The indexer hashes them.
func IndexerPasswordsPatch(changed []string, desired map[string][]byte) ([]byte, bool) {
	var ops []map[string]any
	for _, k := range changed {
		if user, ok := indexerUsers[k]; ok {
			ops = append(ops, map[string]any{"op": "add", "path": "/" + user + "/password", "value": string(desired[k])})
		}
	}
	if len(ops) == 0 {
		return nil, false
	}
	body, _ := json.Marshal(ops)
	return body, true
}

// IndexerPasswordsCommand sends the PATCH read on stdin to the security REST API
// with the admin certificate, which may change the reserved users.
func IndexerPasswordsCommand() []string {
	return []string{"/bin/sh", "-c", fmt.Sprintf(
		`curl -sS -k --fail-with-body --cert %[1]s/%[2]s --key %[1]s/%[3]s -X PATCH `+
			`-H 'Content-Type: application/json' --data-binary @- https://localhost:%[4]d/_plugins/_security/api/internalusers`,
		indexerCertsPath, KeyAdminCert, KeyAdminKey, portIndexerHTTP)}
}

// APIUser returns the Server API user of a password key, if it is one.
func APIUser(key string) (string, bool) {
	u, ok := apiUsers[key]
	return u, ok
}

// APIPasswordCommand sets the password read on stdin for a Server API user.
func APIPasswordCommand(user string) []string {
	return []string{managerHome + "/bin/rbac_control", "change-password", "-u", user, "-p", "-"}
}

// ManagerKeystoreCommand stores the indexer password read on stdin in the
// manager keystore, which keeps it on the data volume: the credentials file
// only seeds an empty keystore.
func ManagerKeystoreCommand() []string {
	return []string{"/usr/bin/env", "-i", "WAZUH_MANAGER_HOME=" + managerHome, "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C",
		managerHome + "/bin/wazuh-manager-keystore", "-f", "indexer", "-k", "password"}
}
