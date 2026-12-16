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

// Package contenttest is an in-memory Content Manager for tests. It follows
// what a 5.0.0 indexer does: names are unique per kind, an integration lists
// its content, and promotions move the draft space to test, then to custom.
package contenttest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// Doc is a resource of the draft space.
type Doc struct {
	Kind        string
	ID          string
	Integration string
	Resource    map[string]any
	Hash        string
}

// Name is the unique name of the resource in its kind.
func (d *Doc) Name() string {
	if d.Kind == "decoders" {
		name, _ := d.Resource["name"].(string)
		return name
	}
	meta, _ := d.Resource["metadata"].(map[string]any)
	title, _ := meta["title"].(string)
	return title
}

// Fake is an in-memory Content Manager.
type Fake struct {
	mu          sync.Mutex
	next        int
	Docs        map[string]*Doc
	RootDecoder string
	// Writes counts the creates, updates and deletes.
	Writes int
	// Promotions counts the promotions that moved something, per source space.
	Promotions map[string]int
	// pending holds the ids changed since the last promotion, per source space.
	pending map[string]map[string]bool
	// Custom is the content of the custom space, by id.
	Custom map[string]Doc
}

// New returns an empty Content Manager.
func New() *Fake {
	return &Fake{Docs: map[string]*Doc{}, Promotions: map[string]int{},
		pending: map[string]map[string]bool{"draft": {}, "test": {}}, Custom: map[string]Doc{}}
}

// Edit changes a draft resource as someone in the dashboard would.
func (f *Fake) Edit(id string, change func(res map[string]any)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.Docs[id]
	change(d.Resource)
	f.touch(d)
}

// ByName returns the draft resource of that kind and name.
func (f *Fake) ByName(kind, name string) *Doc {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.Docs {
		if d.Kind == kind && d.Name() == name {
			return d
		}
	}
	return nil
}

func (f *Fake) touch(d *Doc) {
	f.Writes++
	raw, _ := json.Marshal(map[string]any{"r": d.Resource, "w": f.Writes})
	sum := sha256.Sum256(raw)
	d.Hash = hex.EncodeToString(sum[:])
	f.pending["draft"][d.ID] = true
}

func reply(status int, body any) *http.Response {
	raw, _ := json.Marshal(body)
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(raw)), Header: http.Header{}}
}

func message(status int, msg string) *http.Response {
	return reply(status, map[string]any{"message": msg, "status": status})
}

var kinds = map[string]string{
	"wazuh-threatintel-integrations": "integrations",
	"wazuh-threatintel-decoders":     "decoders",
	"wazuh-threatintel-rules":        "rules",
	"wazuh-threatintel-kvdbs":        "kvdbs",
}

// Request serves the Content Manager API and the searches on its indices.
func (f *Fake) Request(_ context.Context, method, path string, body any) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var in map[string]any
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &in)
	}
	const prefix = "/_plugins/_content_manager/"
	if rest, ok := strings.CutPrefix(path, prefix); ok {
		return f.api(method, rest, in), nil
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) == 2 && parts[1] == "_refresh" {
		return reply(http.StatusOK, map[string]any{}), nil
	}
	if len(parts) == 2 && parts[1] == "_search" {
		if parts[0] == "wazuh-threatintel-policies" {
			var root any
			if f.RootDecoder != "" {
				root = f.RootDecoder
			}
			return f.hits([]map[string]any{{"document": map[string]any{
				"id": "policy", "root_decoder": root, "enabled": true,
				"index_unclassified_events": false, "index_discarded_events": false,
				"metadata": map[string]any{"title": "Custom space", "author": "Custom"},
			}}}), nil
		}
		return f.search(kinds[parts[0]], in), nil
	}
	return message(http.StatusNotFound, "no route "+method+" "+path), nil
}

func (f *Fake) hits(sources []map[string]any) *http.Response {
	hits := make([]any, 0, len(sources))
	for _, s := range sources {
		hits = append(hits, map[string]any{"_source": s})
	}
	return reply(http.StatusOK, map[string]any{"hits": map[string]any{"hits": hits}})
}

func (f *Fake) search(kind string, in map[string]any) *http.Response {
	var field, value string
	query, _ := in["query"].(map[string]any)
	boolQ, _ := query["bool"].(map[string]any)
	filters, _ := boolQ["filter"].([]any)
	for _, fl := range filters {
		term, _ := fl.(map[string]any)["term"].(map[string]any)
		for k, v := range term {
			if k != "space.name" {
				field, value = k, fmt.Sprint(v)
			}
		}
	}
	var out []map[string]any
	for _, d := range f.Docs {
		if d.Kind != kind {
			continue
		}
		match := false
		switch field {
		case "document.id":
			match = d.ID == value
		case "document.name", "document.metadata.title":
			match = d.Name() == value
		}
		if match {
			out = append(out, map[string]any{"document": f.document(d), "hash": map[string]any{"sha256": d.Hash}})
		}
	}
	return f.hits(out)
}

func (f *Fake) document(d *Doc) map[string]any {
	doc := map[string]any{"id": d.ID}
	maps.Copy(doc, d.Resource)
	if d.Kind == "integrations" {
		for _, kind := range []string{"rules", "decoders", "kvdbs"} {
			ids := []any{}
			for _, c := range f.sorted() {
				if c.Kind == kind && c.Integration == d.ID {
					ids = append(ids, c.ID)
				}
			}
			doc[kind] = ids
		}
	}
	return doc
}

func (f *Fake) sorted() []*Doc {
	out := make([]*Doc, 0, len(f.Docs))
	for _, d := range f.Docs {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b *Doc) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func (f *Fake) api(method, rest string, in map[string]any) *http.Response {
	path, query, _ := strings.Cut(rest, "?")
	parts := strings.Split(path, "/")
	switch {
	case path == "promote" && method == http.MethodGet:
		return f.preview(strings.TrimPrefix(query, "space="))
	case path == "promote" && method == http.MethodPost:
		space, _ := in["space"].(string)
		return f.promote(space)
	case path == "policy/draft" && method == http.MethodPut:
		res, _ := in["resource"].(map[string]any)
		root, _ := res["root_decoder"].(string)
		if root != "" && f.Docs[root] == nil {
			return message(http.StatusBadRequest, "root decoder not found")
		}
		f.RootDecoder = root
		f.Writes++
		f.pending["draft"]["policy"] = true
		return message(http.StatusOK, "policy")
	case len(parts) == 1 && method == http.MethodPost:
		return f.create(parts[0], in)
	case len(parts) == 2 && method == http.MethodPut:
		return f.update(parts[0], parts[1], in)
	case len(parts) == 2 && method == http.MethodDelete:
		return f.remove(parts[0], parts[1])
	}
	return message(http.StatusNotFound, "no route "+method+" "+rest)
}

func (f *Fake) create(kind string, in map[string]any) *http.Response {
	res, _ := in["resource"].(map[string]any)
	d := &Doc{Kind: kind, Resource: res}
	if kind != "integrations" {
		d.Integration, _ = in["integration"].(string)
		parent := f.Docs[d.Integration]
		if parent == nil || parent.Kind != "integrations" {
			return message(http.StatusBadRequest, "integration not found")
		}
		if kind == "rules" {
			logsource, _ := res["logsource"].(map[string]any)
			if logsource["product"] != parent.Name() {
				return message(http.StatusBadRequest, "Rule logsource.product must match the integration's metadata.title")
			}
		}
	}
	for _, other := range f.Docs {
		if other.Kind == kind && other.Name() == d.Name() {
			return message(http.StatusConflict, fmt.Sprintf("A %s with the name '%s' already exists in the draft space.", kind, d.Name()))
		}
	}
	f.next++
	d.ID = fmt.Sprintf("00000000-0000-4000-8000-%012d", f.next)
	f.Docs[d.ID] = d
	f.touch(d)
	return message(http.StatusCreated, d.ID)
}

func (f *Fake) update(kind, id string, in map[string]any) *http.Response {
	d := f.Docs[id]
	if d == nil || d.Kind != kind {
		return message(http.StatusNotFound, "Resource not found.")
	}
	if _, ok := in["integration"]; ok {
		return message(http.StatusBadRequest, "integration is not allowed on update")
	}
	res, _ := in["resource"].(map[string]any)
	if kind == "integrations" {
		for _, list := range []string{"rules", "decoders", "kvdbs"} {
			if _, ok := res[list]; !ok {
				return message(http.StatusBadRequest, "Missing ["+list+"] field.")
			}
			delete(res, list)
		}
	}
	d.Resource = res
	f.touch(d)
	return message(http.StatusOK, id)
}

func (f *Fake) remove(kind, id string) *http.Response {
	d := f.Docs[id]
	if d == nil || d.Kind != kind {
		return message(http.StatusNotFound, "Resource not found.")
	}
	if id == f.RootDecoder {
		return message(http.StatusBadRequest, "Cannot remove decoder ["+id+"] as it is set as root decoder.")
	}
	for _, c := range f.Docs {
		if c.Integration == id {
			return message(http.StatusBadRequest, "integration still has content")
		}
	}
	delete(f.Docs, id)
	f.Writes++
	f.pending["draft"][id] = true
	return message(http.StatusOK, id)
}

func (f *Fake) preview(space string) *http.Response {
	changes := map[string]any{"policy": []any{}, "integrations": []any{}, "decoders": []any{},
		"rules": []any{}, "kvdbs": []any{}, "filters": []any{}}
	for id := range f.pending[space] {
		changes["policy"] = []any{map[string]any{"operation": "update", "id": id}}
	}
	return reply(http.StatusOK, map[string]any{"changes": changes})
}

func (f *Fake) promote(space string) *http.Response {
	if len(f.pending[space]) == 0 {
		return message(http.StatusOK, "Promotion completed successfully.")
	}
	hasContent := false
	for _, d := range f.Docs {
		if d.Kind == "decoders" || d.Kind == "kvdbs" {
			hasContent = true
		}
	}
	if hasContent && f.RootDecoder == "" {
		return message(http.StatusBadRequest, "Failed to create the testing environment: Missing root decoder")
	}
	f.Promotions[space]++
	if space == "draft" {
		for id := range f.pending["draft"] {
			f.pending["test"][id] = true
		}
	} else {
		f.Custom = map[string]Doc{}
		for id, d := range f.Docs {
			f.Custom[id] = *d
		}
	}
	f.pending[space] = map[string]bool{}
	return message(http.StatusOK, "Promotion completed successfully.")
}
