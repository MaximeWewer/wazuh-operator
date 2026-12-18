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
	"fmt"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/patch"
)

const (
	indexerSetupPath = indexerHome + "/config/wazuh-indexer-setup"
	setupFile        = "setup.yml"
	volSetup         = "setup"
	// AnnotationSetupHash restarts the indexer nodes when setup.yml or a policy changes.
	AnnotationSetupHash = "resources.wazuh.com/setup-hash"
)

var policyID = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)

// IndexerSetupConfigMapName holds setup.yml and the replaced ISM policies.
func IndexerSetupConfigMapName(cluster string) string {
	return cluster + "-indexer-setup"
}

// BuildIndexerSetupConfigMap returns the setup.yml of the cluster and its
// policy files, or nil when the cluster customizes nothing.
func BuildIndexerSetupConfigMap(c *wazuhv1alpha1.WazuhClusterV5) (*corev1.ConfigMap, error) {
	setup := c.Spec.Indexer.Setup
	if setup == nil || len(setup.Settings)+len(setup.Policies) == 0 {
		return nil, nil
	}
	values := map[string]any{}
	for key, raw := range setup.Settings {
		if !strings.HasPrefix(key, "templates.") && !strings.HasPrefix(key, "policies.") {
			return nil, fmt.Errorf("indexer.setup.settings[%s]: keys start with \"templates\" or \"policies\"", key)
		}
		var v any
		if err := json.Unmarshal(raw.Raw, &v); err != nil {
			return nil, fmt.Errorf("indexer.setup.settings[%s]: %w", key, err)
		}
		values[key] = v
	}
	data := map[string]string{}
	for id, raw := range setup.Policies {
		if !policyID.MatchString(id) {
			return nil, fmt.Errorf("indexer.setup.policies[%s]: a policy id is a lowercase name", id)
		}
		var policy map[string]any
		if err := json.Unmarshal(raw.Raw, &policy); err != nil {
			return nil, fmt.Errorf("indexer.setup.policies[%s] is not a JSON object: %w", id, err)
		}
		data[id+".json"] = string(raw.Raw)
		values["policies."+id+".custom"] = true
	}

	// One flat key per line, as in the shipped file; a key set twice stops the setup.
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString("# Written by wazuh-operator from spec.indexer.setup\n")
	for _, k := range keys {
		line, err := yaml.Marshal(map[string]any{k: values[k]})
		if err != nil {
			return nil, err
		}
		b.Write(line)
	}
	data[setupFile] = b.String()

	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: IndexerSetupConfigMapName(c.Name), Namespace: c.Namespace,
			Labels: Labels(c.Name, ComponentIndexer, c.Spec.Version)},
		Data: data,
	}, nil
}

// indexerSetupMounts mounts each file on its own, so that the README and the
// default policy copies of the image stay in the directory.
func indexerSetupMounts(cm *corev1.ConfigMap) (corev1.Volume, []corev1.VolumeMount, string) {
	files := make([]string, 0, len(cm.Data))
	for f := range cm.Data {
		files = append(files, f)
	}
	slices.Sort(files)
	mounts := make([]corev1.VolumeMount, 0, len(files))
	for _, f := range files {
		mounts = append(mounts, corev1.VolumeMount{Name: volSetup, MountPath: indexerSetupPath + "/" + f, SubPath: f, ReadOnly: true})
	}
	volume := corev1.Volume{Name: volSetup, VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
		LocalObjectReference: corev1.LocalObjectReference{Name: cm.Name}}}}
	return volume, mounts, patch.ComputeConfigHash(cm.Data)
}
