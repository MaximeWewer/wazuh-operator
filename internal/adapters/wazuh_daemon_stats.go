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

package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
)

// ErrNodeNotInCluster tells the node is not part of the manager cluster.
var ErrNodeNotInCluster = fmt.Errorf("node is not in the manager cluster")

// GetNodeQueuedEvents returns the events a 5.x manager node holds but has not indexed
// yet: the remoted input queue, the analysisd router queue and its indexer queue.
func (a *WazuhAPIAdapter) GetNodeQueuedEvents(ctx context.Context, node string) (int64, error) {
	path := "/cluster/" + url.PathEscape(node) + "/daemons/stats?daemons_list=wazuh-manager-remoted,wazuh-manager-analysisd"
	resp, err := a.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return 0, fmt.Errorf("failed to get daemon stats: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var apiErr struct {
		Error int `json:"error"`
	}
	if resp.StatusCode == http.StatusNotFound && json.Unmarshal(raw, &apiErr) == nil && apiErr.Error == 1730 {
		return 0, ErrNodeNotInCluster
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("failed to get daemon stats of %s (status %d): %s", node, resp.StatusCode, string(raw))
	}
	return parseQueuedEvents(raw)
}

func parseQueuedEvents(raw []byte) (int64, error) {
	var out struct {
		Data struct {
			AffectedItems []struct {
				Metrics struct {
					Queues struct {
						Received struct {
							Usage float64 `json:"usage"`
						} `json:"received"`
					} `json:"queues"`
				} `json:"metrics"`
				Global []struct {
					Name string `json:"name"`
					// Rates such as router.eps.5m, in the same list, are fractional.
					Value float64 `json:"value"`
				} `json:"global"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return 0, fmt.Errorf("decode daemon stats: %w", err)
	}
	var queued float64
	for _, item := range out.Data.AffectedItems {
		queued += item.Metrics.Queues.Received.Usage
		for _, m := range item.Global {
			if m.Name == "router.queue.size" || m.Name == "indexer.queue.size" {
				queued += m.Value
			}
		}
	}
	return int64(math.Ceil(queued)), nil
}
