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
	"encoding/json"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestRotationHelpers(t *testing.T) {
	applied := map[string][]byte{KeyIndexerAdmin: []byte("a"), KeyIndexerKibanaserver: []byte("k"),
		KeyIndexerManager: []byte("m"), KeyManagerAPI: []byte("p"), KeyManagerWUI: []byte("w")}
	desired := map[string][]byte{KeyIndexerAdmin: []byte("a"), KeyIndexerKibanaserver: []byte("k2"),
		KeyIndexerManager: []byte("m"), KeyManagerAPI: []byte("p"), KeyManagerWUI: []byte("w2")}

	changed := ChangedPasswords(applied, desired)
	if len(changed) != 2 || changed[0] != KeyIndexerKibanaserver || changed[1] != KeyManagerWUI {
		t.Fatalf("changed: %v", changed)
	}
	if ChangedPasswords(applied, applied) != nil {
		t.Fatal("no change expected")
	}

	// kibanaserver and the WUI password: the dashboard reads both, the manager the WUI one.
	if RestartStamp(ComponentDashboard, changed, desired) == "" || RestartStamp(ComponentManager, changed, desired) == "" {
		t.Fatal("dashboard and manager restart")
	}
	if RestartStamp(ComponentIndexer, changed, desired) != "" {
		t.Fatal("the indexer never restarts for a password")
	}
	if RestartStamp(ComponentManager, []string{KeyIndexerKibanaserver}, desired) != "" {
		t.Fatal("the manager does not read kibanaserver")
	}

	body, ok := IndexerPasswordsPatch(changed, desired)
	var ops []map[string]string
	if !ok || json.Unmarshal(body, &ops) != nil || len(ops) != 1 ||
		ops[0]["path"] != "/kibanaserver/password" || ops[0]["value"] != "k2" || ops[0]["op"] != "add" {
		t.Fatalf("patch: %s", body)
	}
	if _, ok := IndexerPasswordsPatch([]string{KeyManagerAPI}, desired); ok {
		t.Fatal("no indexer user for the API password")
	}

	tpl := &corev1.PodTemplateSpec{}
	StampCredentials(tpl, "")
	if tpl.Annotations != nil {
		t.Fatal("an empty stamp changes the template")
	}
	StampCredentials(tpl, "h")
	if tpl.Annotations[AnnotationCredentialsHash] != "h" {
		t.Fatal("stamp not set")
	}
}
