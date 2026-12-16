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
	"io"
	"net/http"
	"strings"
	"testing"
)

// fakeIndexer answers the scale-down requests and records them.
type fakeIndexer struct {
	shards   string
	excluded string
	calls    []string
}

func (f *fakeIndexer) Request(_ context.Context, method, path string, body any) (*http.Response, error) {
	f.calls = append(f.calls, method+" "+path)
	out := `{}`
	switch {
	case method == http.MethodPut && path == "/_cluster/settings":
		b, _ := json.Marshal(body)
		if strings.Contains(string(b), "null") {
			f.excluded = ""
		} else {
			var v struct{ Persistent map[string]string }
			_ = json.Unmarshal(b, &v)
			f.excluded = v.Persistent[excludeSetting]
		}
	case strings.HasPrefix(path, "/_cat/shards"):
		out = f.shards
	case strings.HasPrefix(path, "/_cluster/settings?"):
		b, _ := json.Marshal(map[string]any{"persistent": map[string]string{excludeSetting: f.excluded}})
		out = string(b)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(out))}, nil
}

func TestPrepareNodeRemoval(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		shards string
		remove bool
	}{
		{"empty node", `[{"index":"a","shard":"0","prirep":"p","state":"STARTED","node":"n0"}]`, true},
		{"primary on the node", `[{"index":"a","shard":"0","prirep":"p","state":"STARTED","node":"n2"},{"index":"a","shard":"0","prirep":"r","state":"STARTED","node":"n0"}]`, false},
		{"replica with a started primary elsewhere", `[{"index":"a","shard":"0","prirep":"p","state":"STARTED","node":"n0"},{"index":"a","shard":"0","prirep":"r","state":"STARTED","node":"n2"}]`, true},
		{"replica whose other copy is still initializing", `[{"index":"a","shard":"0","prirep":"p","state":"INITIALIZING","node":"n0"},{"index":"a","shard":"0","prirep":"r","state":"STARTED","node":"n2"}]`, false},
		{"only copy relocating away", `[{"index":"a","shard":"0","prirep":"r","state":"STARTED","node":"n2"},{"index":"a","shard":"0","prirep":"r","state":"UNASSIGNED","node":""}]`, false},
	} {
		f := &fakeIndexer{shards: tc.shards}
		step, err := PrepareNodeRemoval(ctx, f, "n2")
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if step.Remove != tc.remove {
			t.Errorf("%s: remove=%v (%s), want %v", tc.name, step.Remove, step.Message, tc.remove)
		}
		if f.excluded != "n2" || !strings.Contains(strings.Join(f.calls, " "), "POST /_cluster/voting_config_exclusions?node_names=n2") {
			t.Errorf("%s: the node must be excluded from allocation and voting: %v", tc.name, f.calls)
		}
	}
}

func TestClearNodeExclusions(t *testing.T) {
	f := &fakeIndexer{excluded: "n2"}
	if err := ClearNodeExclusions(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	nodes, err := ExcludedNodes(context.Background(), f)
	if err != nil || len(nodes) != 0 {
		t.Errorf("excluded %v %v", nodes, err)
	}
	if !strings.Contains(strings.Join(f.calls, " "), "DELETE /_cluster/voting_config_exclusions") {
		t.Errorf("voting exclusions must be cleared: %v", f.calls)
	}
}
