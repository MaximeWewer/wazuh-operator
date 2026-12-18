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

package content

import (
	"encoding/json"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/runtime"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
)

// IntegrationTitle is the Content Manager name of an integration.
func IntegrationTitle(i *wazuhv1alpha1.WazuhIntegrationV5) string {
	if i.Spec.Title != "" {
		return i.Spec.Title
	}
	return i.Name
}

// KVDBTitle is the Content Manager name of a KVDB.
func KVDBTitle(k *wazuhv1alpha1.WazuhKVDB) string {
	if k.Spec.Title != "" {
		return k.Spec.Title
	}
	return k.Name
}

func metadata(title string, m wazuhv1alpha1.ContentMetadata) map[string]any {
	out := map[string]any{"title": title}
	if m.Author != "" {
		out["author"] = m.Author
	}
	if m.Description != "" {
		out["description"] = m.Description
	}
	if m.Documentation != "" {
		out["documentation"] = m.Documentation
	}
	if len(m.References) > 0 {
		out["references"] = m.References
	}
	return out
}

func enabled(b *bool) bool {
	return b == nil || *b
}

// IntegrationResource is the resource of an integration. An update also
// carries the current rule, decoder and KVDB lists, which the Content
// Manager keeps up to date itself.
func IntegrationResource(i *wazuhv1alpha1.WazuhIntegrationV5, current *Document) map[string]any {
	category := i.Spec.Category
	if category == "" {
		category = "other"
	}
	res := map[string]any{
		"metadata": metadata(IntegrationTitle(i), i.Spec.ContentMetadata),
		"category": category,
		"enabled":  enabled(i.Spec.Enabled),
	}
	if current != nil {
		for _, field := range []string{"rules", "decoders", "kvdbs"} {
			res[field] = current.StringList(field)
		}
	}
	return res
}

// KVDBResource is the resource of a KVDB.
func KVDBResource(k *wazuhv1alpha1.WazuhKVDB) (map[string]any, error) {
	content, err := object(k.Spec.Content, "content")
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"metadata": metadata(KVDBTitle(k), k.Spec.ContentMetadata),
		"enabled":  enabled(k.Spec.Enabled),
		"content":  content,
	}, nil
}

// DecoderResource is the resource of a decoder, as written in the spec.
func DecoderResource(d *wazuhv1alpha1.WazuhDecoderV5) (map[string]any, error) {
	res, err := object(d.Spec.Decoder, "decoder")
	if err != nil {
		return nil, err
	}
	if name, _ := res["name"].(string); !strings.HasPrefix(name, "decoder/") {
		return nil, fmt.Errorf("decoder.name must be decoder/<name>/<version>")
	}
	return res, nil
}

// DecoderName is the Content Manager name of a decoder.
func DecoderName(d *wazuhv1alpha1.WazuhDecoderV5) string {
	res, _ := object(d.Spec.Decoder, "decoder")
	name, _ := res["name"].(string)
	return name
}

// RuleResource is the resource of a rule. logsource.product must name the
// integration: it defaults to it. enabled defaults to true, and status to
// experimental: Security Analytics refuses a rule without one.
func RuleResource(r *wazuhv1alpha1.WazuhRuleV5, integrationTitle string) (map[string]any, error) {
	res, err := object(r.Spec.Rule, "rule")
	if err != nil {
		return nil, err
	}
	if RuleTitle(r) == "" {
		return nil, fmt.Errorf("rule.metadata.title is required")
	}
	if _, ok := res["detection"].(map[string]any); !ok {
		return nil, fmt.Errorf("rule.detection is required")
	}
	logsource, _ := res["logsource"].(map[string]any)
	if logsource == nil {
		logsource = map[string]any{}
	}
	if _, ok := logsource["product"]; !ok {
		logsource["product"] = integrationTitle
	}
	res["logsource"] = logsource
	if _, ok := res["enabled"]; !ok {
		res["enabled"] = true
	}
	if s, _ := res["status"].(string); s == "" {
		res["status"] = "experimental"
	}
	return res, nil
}

// RuleTitle is the Content Manager name of a rule.
func RuleTitle(r *wazuhv1alpha1.WazuhRuleV5) string {
	res, _ := object(r.Spec.Rule, "rule")
	meta, _ := res["metadata"].(map[string]any)
	title, _ := meta["title"].(string)
	return title
}

func object(raw runtime.RawExtension, field string) (map[string]any, error) {
	out := map[string]any{}
	if len(raw.Raw) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw.Raw, &out); err != nil {
		return nil, fmt.Errorf("%s is not a JSON object: %w", field, err)
	}
	return out, nil
}
