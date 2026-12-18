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

package content_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5/content"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5/content/contenttest"
)

func integrationBody(title string) map[string]any {
	return map[string]any{"resource": map[string]any{"metadata": map[string]any{"title": title}, "category": "other", "enabled": true}}
}

func TestCreateGetDelete(t *testing.T) {
	ctx := context.Background()
	fake := contenttest.New()
	api := &content.Client{HTTP: fake}

	id, err := api.Create(ctx, content.Integrations, integrationBody("apache"))
	if err != nil || id == "" {
		t.Fatalf("create: %q %v", id, err)
	}
	if _, err := api.Create(ctx, content.Integrations, integrationBody("apache")); !errors.Is(err, content.ErrExists) {
		t.Fatalf("second create: want ErrExists, got %v", err)
	}
	doc, err := api.FindByName(ctx, content.Integrations, "apache")
	if err != nil || doc == nil || doc.ID != id || doc.Hash == "" {
		t.Fatalf("find by name: %+v %v", doc, err)
	}
	if got := doc.StringList("decoders"); len(got) != 0 {
		t.Fatalf("decoders: %v", got)
	}
	if err := api.Delete(ctx, content.Integrations, id); err != nil {
		t.Fatal(err)
	}
	if err := api.Delete(ctx, content.Integrations, id); err != nil {
		t.Fatalf("deleting a missing resource: %v", err)
	}
	if doc, err := api.Get(ctx, content.Integrations, id); err != nil || doc != nil {
		t.Fatalf("get after delete: %+v %v", doc, err)
	}
}

func TestPromoteOnlyWhenChanged(t *testing.T) {
	ctx := context.Background()
	fake := contenttest.New()
	api := &content.Client{HTTP: fake}

	if moved, err := api.Promote(ctx, content.SpaceDraft); err != nil || moved {
		t.Fatalf("empty promotion: %v %v", moved, err)
	}
	if _, err := api.Create(ctx, content.Integrations, integrationBody("apache")); err != nil {
		t.Fatal(err)
	}
	if moved, err := api.Promote(ctx, content.SpaceDraft); err != nil || !moved {
		t.Fatalf("promotion: %v %v", moved, err)
	}
	if fake.Promotions["draft"] != 1 {
		t.Fatalf("promotions: %v", fake.Promotions)
	}
}

// replay answers every request with the same response.
type replay struct {
	status int
	body   string
	calls  []string
}

func (r *replay) Request(_ context.Context, method, path string, _ any) (*http.Response, error) {
	r.calls = append(r.calls, method+" "+path)
	body := r.body
	if method == http.MethodGet {
		body = `{"changes":{"decoders":[{"operation":"add","id":"x"}],"rules":[]}}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewBufferString(body))}, nil
	}
	return &http.Response{StatusCode: r.status, Body: io.NopCloser(bytes.NewBufferString(body))}, nil
}

func TestPromoteStalePreview(t *testing.T) {
	r := &replay{status: http.StatusBadRequest, body: `{"message":"The promotion does not match the content of the spaces: [integrations] update [x] is not in the 'draft' space.","status":400}`}
	_, err := (&content.Client{HTTP: r}).Promote(context.Background(), content.SpaceDraft)
	if !errors.Is(err, content.ErrStalePromotion) {
		t.Fatalf("want ErrStalePromotion, got %v", err)
	}

	r = &replay{status: http.StatusBadRequest, body: `{"message":"Failed to create the testing environment: Missing root decoder","status":400}`}
	_, err = (&content.Client{HTTP: r}).Promote(context.Background(), content.SpaceDraft)
	var apiErr *content.APIError
	if !errors.As(err, &apiErr) || apiErr.Message != "Failed to create the testing environment: Missing root decoder" {
		t.Fatalf("want the API message, got %v", err)
	}
}

func TestSetRootDecoderKeepsThePolicy(t *testing.T) {
	ctx := context.Background()
	fake := contenttest.New()
	api := &content.Client{HTTP: fake}
	iid, _ := api.Create(ctx, content.Integrations, integrationBody("core"))
	did, err := api.Create(ctx, content.Decoders, map[string]any{"integration": iid,
		"resource": map[string]any{"name": "decoder/core/0"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := api.SetRootDecoder(ctx, did); err != nil {
		t.Fatal(err)
	}
	if got, _ := api.RootDecoder(ctx); got != did {
		t.Fatalf("root decoder: %q", got)
	}
	writes := fake.Writes
	if err := api.SetRootDecoder(ctx, did); err != nil || fake.Writes != writes {
		t.Fatalf("setting the same root decoder wrote again: %v", err)
	}
	if err := api.SetRootDecoder(ctx, ""); err != nil || fake.RootDecoder != "" {
		t.Fatalf("unset: %v %q", err, fake.RootDecoder)
	}
}

func TestRuleResourceDefaults(t *testing.T) {
	rule := &wazuhv1alpha1.WazuhRuleV5{ObjectMeta: metav1.ObjectMeta{Name: "r"}, Spec: wazuhv1alpha1.WazuhRuleV5Spec{
		Rule: runtime.RawExtension{Raw: []byte(`{"metadata":{"title":"T"},"detection":{"condition":"s","s":{"a":1}}}`)}}}
	res, err := content.RuleResource(rule, "apache")
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(res)
	if string(out) != `{"detection":{"condition":"s","s":{"a":1}},"enabled":true,"logsource":{"product":"apache"},"metadata":{"title":"T"},"status":"experimental"}` {
		t.Fatalf("rule: %s", out)
	}

	rule.Spec.Rule = runtime.RawExtension{Raw: []byte(`{"metadata":{"title":"T"},"enabled":false,"status":"stable","logsource":{"product":"other"},"detection":{}}`)}
	res, _ = content.RuleResource(rule, "apache")
	if res["enabled"] != false || res["status"] != "stable" || res["logsource"].(map[string]any)["product"] != "other" {
		t.Fatalf("explicit values overridden: %v", res)
	}

	rule.Spec.Rule = runtime.RawExtension{Raw: []byte(`{"detection":{}}`)}
	if _, err := content.RuleResource(rule, "apache"); err == nil {
		t.Fatal("rule without title accepted")
	}
}

func TestDecoderAndKVDBResources(t *testing.T) {
	d := &wazuhv1alpha1.WazuhDecoderV5{Spec: wazuhv1alpha1.WazuhDecoderV5Spec{
		Decoder: runtime.RawExtension{Raw: []byte(`{"name":"apache/0"}`)}}}
	if _, err := content.DecoderResource(d); err == nil {
		t.Fatal("decoder name without decoder/ prefix accepted")
	}

	disabled := false
	k := &wazuhv1alpha1.WazuhKVDB{ObjectMeta: metav1.ObjectMeta{Name: "users"}, Spec: wazuhv1alpha1.WazuhKVDBSpec{
		Enabled:         &disabled,
		ContentMetadata: wazuhv1alpha1.ContentMetadata{Author: "me"},
		Content:         runtime.RawExtension{Raw: []byte(`{"alice":["a",1]}`)}}}
	res, err := content.KVDBResource(k)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(res)
	if string(out) != `{"content":{"alice":["a",1]},"enabled":false,"metadata":{"author":"me","title":"users"}}` {
		t.Fatalf("kvdb: %s", out)
	}
}
