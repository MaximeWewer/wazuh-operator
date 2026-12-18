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
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
)

func TestIndexerSetup(t *testing.T) {
	c := &wazuhv1alpha1.WazuhClusterV5{ObjectMeta: metav1.ObjectMeta{Name: "lab", Namespace: "w5"},
		Spec: wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0"}}
	if cm, err := BuildIndexerSetupConfigMap(c); err != nil || cm != nil {
		t.Fatalf("no setup: %v %v", cm, err)
	}
	sts := BuildIndexerStatefulSet(IndexerParams{Cluster: c})
	if _, ok := sts.Spec.Template.Annotations[AnnotationSetupHash]; ok {
		t.Fatal("setup hash without setup")
	}

	j := func(s string) apiextensionsv1.JSON { return apiextensionsv1.JSON{Raw: []byte(s)} }
	c.Spec.Indexer.Setup = &wazuhv1alpha1.IndexerSetupV5{
		Settings: map[string]apiextensionsv1.JSON{
			"templates.streams.events.settings.index.number_of_shards":     j(`3`),
			"templates.streams.events.settings.index.auto_expand_replicas": j(`"0-2"`),
		},
		Policies: map[string]apiextensionsv1.JSON{"stream-events-policy": j(`{"policy":{"last_updated_time":1}}`)},
	}
	cm, err := BuildIndexerSetupConfigMap(c)
	if err != nil {
		t.Fatal(err)
	}
	want := "# Written by wazuh-operator from spec.indexer.setup\n" +
		"policies.stream-events-policy.custom: true\n" +
		"templates.streams.events.settings.index.auto_expand_replicas: 0-2\n" +
		"templates.streams.events.settings.index.number_of_shards: 3\n"
	if cm.Data["setup.yml"] != want {
		t.Fatalf("setup.yml:\n%s", cm.Data["setup.yml"])
	}
	if cm.Data["stream-events-policy.json"] != `{"policy":{"last_updated_time":1}}` {
		t.Fatalf("policy: %q", cm.Data["stream-events-policy.json"])
	}

	sts = BuildIndexerStatefulSet(IndexerParams{Cluster: c, Setup: cm})
	if sts.Spec.Template.Annotations[AnnotationSetupHash] == "" {
		t.Fatal("no setup hash")
	}
	mounted := map[string]string{}
	for _, m := range sts.Spec.Template.Spec.Containers[0].VolumeMounts {
		if m.Name == volSetup {
			mounted[m.MountPath] = m.SubPath
		}
	}
	if len(mounted) != 2 || mounted[indexerSetupPath+"/setup.yml"] != "setup.yml" {
		t.Fatalf("mounts: %v", mounted)
	}

	c.Spec.Indexer.Setup.Settings["index.codec"] = j(`"zstd"`)
	if _, err := BuildIndexerSetupConfigMap(c); err == nil {
		t.Fatal("a key outside templates. and policies. was accepted")
	}
	delete(c.Spec.Indexer.Setup.Settings, "index.codec")
	c.Spec.Indexer.Setup.Policies["bad"] = j(`[1]`)
	if _, err := BuildIndexerSetupConfigMap(c); err == nil {
		t.Fatal("a policy that is not an object was accepted")
	}
}
