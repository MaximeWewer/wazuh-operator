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

// Package content talks to the Content Manager API of a Wazuh 5 indexer:
// detection content (integrations, decoders, rules, KVDBs) is written to the
// draft space, then promoted to the test and custom spaces, from which the
// manager loads it.
package content

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const apiPrefix = "/_plugins/_content_manager"

// Space names of the Content Manager.
const (
	SpaceDraft  = "draft"
	SpaceTest   = "test"
	SpaceCustom = "custom"
)

// HTTP is the indexer client the Content Manager API needs.
type HTTP interface {
	Request(ctx context.Context, method, path string, body any) (*http.Response, error)
}

// Kind is a type of content.
type Kind struct {
	// Path is the API collection, as in POST /_plugins/_content_manager/<Path>.
	Path string
	// Index is the alias holding the documents of all spaces.
	Index string
	// NameField is the document field that must be unique in a space.
	NameField string
}

// Content kinds.
var (
	Integrations = Kind{Path: "integrations", Index: "wazuh-threatintel-integrations", NameField: "document.metadata.title"}
	Decoders     = Kind{Path: "decoders", Index: "wazuh-threatintel-decoders", NameField: "document.name"}
	Rules        = Kind{Path: "rules", Index: "wazuh-threatintel-rules", NameField: "document.metadata.title"}
	KVDBs        = Kind{Path: "kvdbs", Index: "wazuh-threatintel-kvdbs", NameField: "document.metadata.title"}
)

var (
	// ErrExists is returned on create when the draft space already holds a
	// resource of that name.
	ErrExists = errors.New("already exists in the draft space")
	// ErrStalePromotion is returned when the spaces changed between the
	// promotion preview and the promotion: try again.
	ErrStalePromotion = errors.New("promotion preview is stale")
)

// APIError is a refused request.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("content manager: %d: %s", e.Status, e.Message)
}

// Document is a resource as the indexer stores it in one space.
type Document struct {
	ID string
	// Hash changes with every write to the resource.
	Hash string
	Body map[string]any
}

// StringList returns a list field of the document, such as the decoders of an integration.
func (d *Document) StringList(field string) []string {
	raw, _ := d.Body[field].([]any)
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Client is a Content Manager client.
type Client struct {
	HTTP HTTP
}

type apiReply struct {
	Message string `json:"message"`
	Status  int    `json:"status"`
}

func (c *Client) call(ctx context.Context, method, path string, body any) (string, error) {
	resp, err := c.HTTP.Request(ctx, method, apiPrefix+path, body)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var reply apiReply
	_ = json.Unmarshal(raw, &reply)
	if resp.StatusCode >= 300 {
		msg := reply.Message
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return "", &APIError{Status: resp.StatusCode, Message: msg}
	}
	return reply.Message, nil
}

// Create writes a resource to the draft space and returns its id. It returns
// ErrExists when a resource of that name is already there.
func (c *Client) Create(ctx context.Context, k Kind, body any) (string, error) {
	id, err := c.call(ctx, http.MethodPost, "/"+k.Path, body)
	if apiErr, ok := errors.AsType[*APIError](err); ok && apiErr.Status == http.StatusConflict {
		return "", fmt.Errorf("%w: %s", ErrExists, apiErr.Message)
	}
	return id, err
}

// Update replaces a resource of the draft space.
func (c *Client) Update(ctx context.Context, k Kind, id string, body any) error {
	_, err := c.call(ctx, http.MethodPut, "/"+k.Path+"/"+id, body)
	return err
}

// Delete removes a resource from the draft space; a missing one is not an error.
func (c *Client) Delete(ctx context.Context, k Kind, id string) error {
	_, err := c.call(ctx, http.MethodDelete, "/"+k.Path+"/"+id, nil)
	if apiErr, ok := errors.AsType[*APIError](err); ok && apiErr.Status == http.StatusNotFound {
		return nil
	}
	return err
}

// Get returns the draft copy of a resource, or nil when there is none.
func (c *Client) Get(ctx context.Context, k Kind, id string) (*Document, error) {
	return c.findOne(ctx, k.Index, SpaceDraft, "document.id", id)
}

// FindByName returns the draft resource of that name, or nil.
func (c *Client) FindByName(ctx context.Context, k Kind, name string) (*Document, error) {
	return c.findOne(ctx, k.Index, SpaceDraft, k.NameField, name)
}

func (c *Client) findOne(ctx context.Context, index, space, field, value string) (*Document, error) {
	query := map[string]any{
		"size": 1,
		"query": map[string]any{"bool": map[string]any{"filter": []any{
			map[string]any{"term": map[string]any{"space.name": space}},
			map[string]any{"term": map[string]any{field: value}},
		}}},
	}
	resp, err := c.HTTP.Request(ctx, http.MethodPost, "/"+index+"/_search", query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		return nil, &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	var out struct {
		Hits struct {
			Hits []struct {
				Source struct {
					Document map[string]any `json:"document"`
					Hash     struct {
						SHA256 string `json:"sha256"`
					} `json:"hash"`
				} `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode %s search: %w", index, err)
	}
	if len(out.Hits.Hits) == 0 {
		return nil, nil
	}
	src := out.Hits.Hits[0].Source
	id, _ := src.Document["id"].(string)
	return &Document{ID: id, Hash: src.Hash.SHA256, Body: src.Document}, nil
}

// Policy returns the policy of a space.
func (c *Client) Policy(ctx context.Context, space string) (*Document, error) {
	query := map[string]any{"size": 1, "query": map[string]any{"term": map[string]any{"space.name": space}}}
	resp, err := c.HTTP.Request(ctx, http.MethodPost, "/wazuh-threatintel-policies/_search", query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		return nil, &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	var out struct {
		Hits struct {
			Hits []struct {
				Source struct {
					Document map[string]any `json:"document"`
				} `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode policy search: %w", err)
	}
	if len(out.Hits.Hits) == 0 {
		return nil, fmt.Errorf("no policy in the %s space yet", space)
	}
	doc := out.Hits.Hits[0].Source.Document
	id, _ := doc["id"].(string)
	return &Document{ID: id, Body: doc}, nil
}

// SetRootDecoder points the draft policy at a decoder; an empty id unsets it.
// Everything else in the policy is kept.
func (c *Client) SetRootDecoder(ctx context.Context, id string) error {
	policy, err := c.Policy(ctx, SpaceDraft)
	if err != nil {
		return err
	}
	if current, _ := policy.Body["root_decoder"].(string); current == id {
		return nil
	}
	return c.updatePolicy(ctx, policy.Body, id)
}

// RootDecoder returns the root decoder id of the draft policy.
func (c *Client) RootDecoder(ctx context.Context) (string, error) {
	policy, err := c.Policy(ctx, SpaceDraft)
	if err != nil {
		return "", err
	}
	id, _ := policy.Body["root_decoder"].(string)
	return id, nil
}

func (c *Client) updatePolicy(ctx context.Context, current map[string]any, rootDecoder string) error {
	meta, _ := current["metadata"].(map[string]any)
	metadata := map[string]any{"documentation": "", "references": []any{}}
	for _, key := range []string{"title", "author", "description", "documentation", "references"} {
		if v, ok := meta[key]; ok && v != nil {
			metadata[key] = v
		}
	}
	resource := map[string]any{"metadata": metadata}
	for _, key := range []string{"integrations", "filters", "enrichments", "enabled",
		"index_unclassified_events", "index_discarded_events"} {
		if v, ok := current[key]; ok && v != nil {
			resource[key] = v
		}
	}
	if rootDecoder != "" {
		resource["root_decoder"] = rootDecoder
	}
	_, err := c.call(ctx, http.MethodPut, "/policy/"+SpaceDraft, map[string]any{"resource": resource})
	return err
}

// Promote moves the pending changes of a space (draft or test) to the next
// one. It returns false when there was nothing to promote.
func (c *Client) Promote(ctx context.Context, space string) (bool, error) {
	resp, err := c.HTTP.Request(ctx, http.MethodGet, apiPrefix+"/promote?space="+space, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return false, &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	var preview struct {
		Changes map[string]json.RawMessage `json:"changes"`
	}
	if err := json.Unmarshal(raw, &preview); err != nil {
		return false, fmt.Errorf("decode promotion preview: %w", err)
	}
	pending := false
	for _, list := range preview.Changes {
		var items []json.RawMessage
		if json.Unmarshal(list, &items) == nil && len(items) > 0 {
			pending = true
		}
	}
	if !pending {
		return false, nil
	}
	_, err = c.call(ctx, http.MethodPost, "/promote", map[string]any{"space": space, "changes": preview.Changes})
	if apiErr, ok := errors.AsType[*APIError](err); ok && apiErr.Status == http.StatusBadRequest &&
		strings.Contains(apiErr.Message, "does not match the content of the spaces") {
		return false, fmt.Errorf("%w: %s", ErrStalePromotion, apiErr.Message)
	}
	return err == nil, err
}

// Refresh makes the last writes to a kind visible to searches, so that a
// hash read right after a write is the new one.
func (c *Client) Refresh(ctx context.Context, k Kind) error {
	resp, err := c.HTTP.Request(ctx, http.MethodPost, "/"+k.Index+"/_refresh", nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(resp.Body)
		return &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	return nil
}
