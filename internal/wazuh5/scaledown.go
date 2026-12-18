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
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// IndexerHTTP is the part of the OpenSearch client the scale-down uses.
type IndexerHTTP interface {
	Request(ctx context.Context, method, path string, body any) (*http.Response, error)
}

// ScaleDownStep is the outcome of one scale-down check.
type ScaleDownStep struct {
	// Remove is true when the node holds nothing the cluster still needs: the
	// StatefulSet can lose it.
	Remove bool
	// Message describes the wait, for the status.
	Message string
}

// excludeSetting is the allocation filter that moves shards off the node leaving.
const excludeSetting = "cluster.routing.allocation.exclude._name"

// PrepareNodeRemoval excludes node from shard allocation and from the voting
// configuration, then reports whether it can be removed: it holds no primary and no
// shard without a started copy on another node. Calling it again is safe.
func PrepareNodeRemoval(ctx context.Context, c IndexerHTTP, node string) (ScaleDownStep, error) {
	if err := expectOK(c.Request(ctx, http.MethodPut, "/_cluster/settings", map[string]any{
		"persistent": map[string]any{excludeSetting: node},
	})); err != nil {
		return ScaleDownStep{}, fmt.Errorf("exclude %s from allocation: %w", node, err)
	}
	// Returns once the node has left the voting configuration (30 s at most).
	if err := expectOK(c.Request(ctx, http.MethodPost,
		"/_cluster/voting_config_exclusions?node_names="+url.QueryEscape(node)+"&timeout=30s", nil)); err != nil {
		return ScaleDownStep{Message: fmt.Sprintf("waiting for %s to leave the voting configuration", node)}, nil
	}

	resp, err := c.Request(ctx, http.MethodGet, "/_cat/shards?format=json&h=index,shard,prirep,state,node", nil)
	if err != nil {
		return ScaleDownStep{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return ScaleDownStep{}, fmt.Errorf("list shards: status %d: %s", resp.StatusCode, b)
	}
	var shards []struct{ Index, Shard, Prirep, State, Node string }
	if err := json.NewDecoder(resp.Body).Decode(&shards); err != nil {
		return ScaleDownStep{}, fmt.Errorf("decode shards: %w", err)
	}
	return nodeRemovable(node, shards), nil
}

func nodeRemovable(node string, shards []struct{ Index, Shard, Prirep, State, Node string }) ScaleDownStep {
	startedElsewhere := map[string]bool{}
	for _, s := range shards {
		if s.Node != node && s.Node != "" && s.State == "STARTED" {
			startedElsewhere[s.Index+"/"+s.Shard] = true
		}
	}
	blocking := 0
	for _, s := range shards {
		if s.Node != node {
			continue
		}
		if s.Prirep == "p" || !startedElsewhere[s.Index+"/"+s.Shard] {
			blocking++
		}
	}
	if blocking > 0 {
		return ScaleDownStep{Message: fmt.Sprintf("moving %d shard(s) off %s", blocking, node)}
	}
	return ScaleDownStep{Remove: true}
}

// ClearNodeExclusions lifts the allocation filter and the voting exclusions once the
// excluded nodes have left the cluster.
func ClearNodeExclusions(ctx context.Context, c IndexerHTTP) error {
	if err := expectOK(c.Request(ctx, http.MethodPut, "/_cluster/settings", map[string]any{
		"persistent": map[string]any{excludeSetting: nil},
	})); err != nil {
		return fmt.Errorf("clear the allocation filter: %w", err)
	}
	// wait_for_removal=false: the node is gone already, or this clears a stale entry.
	if err := expectOK(c.Request(ctx, http.MethodDelete, "/_cluster/voting_config_exclusions?wait_for_removal=false", nil)); err != nil {
		return fmt.Errorf("clear the voting exclusions: %w", err)
	}
	return nil
}

// ExcludedNodes returns the nodes of the allocation filter.
func ExcludedNodes(ctx context.Context, c IndexerHTTP) ([]string, error) {
	resp, err := c.Request(ctx, http.MethodGet, "/_cluster/settings?flat_settings=true", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("get cluster settings: status %d: %s", resp.StatusCode, b)
	}
	var s struct {
		Persistent map[string]string `json:"persistent"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		return nil, fmt.Errorf("decode cluster settings: %w", err)
	}
	v := s.Persistent[excludeSetting]
	if v == "" {
		return nil, nil
	}
	return strings.Split(v, ","), nil
}

// expectOK closes the response and turns a non-2xx status into an error.
func expectOK(resp *http.Response, err error) error {
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("status %d: %s", resp.StatusCode, b)
	}
	return nil
}
