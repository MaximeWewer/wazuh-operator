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

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// AlertingAPI manages Notifications channels and Alerting monitors.
type AlertingAPI struct {
	client *Client
}

// NewAlertingAPI returns an AlertingAPI.
func NewAlertingAPI(client *Client) *AlertingAPI {
	return &AlertingAPI{client: client}
}

const (
	notificationConfigsPath = "/_plugins/_notifications/configs"
	alertingMonitorsPath    = "/_plugins/_alerting/monitors"
)

// do sends a request and returns the body of a 2xx response; notFound reports a 404.
func (a *AlertingAPI) do(ctx context.Context, method, path string, body any) (out []byte, notFound bool, err error) {
	resp, err := a.client.Request(ctx, method, path, body)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return out, true, nil
	case resp.StatusCode >= 300:
		return out, false, fmt.Errorf("%s %s: %d: %s", method, path, resp.StatusCode, truncate(out))
	}
	return out, false, nil
}

func truncate(b []byte) string {
	if len(b) > 512 {
		return string(b[:512]) + "..."
	}
	return string(b)
}

// ApplyChannel creates the notification config, or replaces it when it exists.
// config is the "config" object of the Notifications API.
func (a *AlertingAPI) ApplyChannel(ctx context.Context, id string, config map[string]any) error {
	path := notificationConfigsPath + "/" + url.PathEscape(id)
	_, notFound, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if notFound {
		_, _, err = a.do(ctx, http.MethodPost, notificationConfigsPath, map[string]any{"config_id": id, "config": config})
		return err
	}
	_, _, err = a.do(ctx, http.MethodPut, path, map[string]any{"config": config})
	return err
}

// DeleteChannel deletes the notification config; a missing one is not an error.
func (a *AlertingAPI) DeleteChannel(ctx context.Context, id string) error {
	_, _, err := a.do(ctx, http.MethodDelete, notificationConfigsPath+"/"+url.PathEscape(id), nil)
	return err
}

// FindMonitors returns the ids of the monitors with this exact name.
func (a *AlertingAPI) FindMonitors(ctx context.Context, name string) ([]string, error) {
	query := map[string]any{"size": 100, "query": map[string]any{"bool": map[string]any{"filter": []any{
		map[string]any{"term": map[string]any{"monitor.name.keyword": name}},
	}}}}
	out, notFound, err := a.do(ctx, http.MethodPost, alertingMonitorsPath+"/_search", query)
	if err != nil || notFound {
		// The alerting config index does not exist before the first monitor.
		return nil, err
	}
	var res struct {
		Hits struct {
			Hits []struct {
				ID     string `json:"_id"`
				Source struct {
					Monitor struct {
						Name string `json:"name"`
					} `json:"monitor"`
					Name string `json:"name"`
				} `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, fmt.Errorf("monitor search: %w", err)
	}
	var ids []string
	for _, h := range res.Hits.Hits {
		if h.Source.Monitor.Name == name || h.Source.Name == name {
			ids = append(ids, h.ID)
		}
	}
	return ids, nil
}

// ApplyMonitor creates the monitor, or updates the one of the same name.
// Extra monitors of that name are deleted, so the name stays unique.
func (a *AlertingAPI) ApplyMonitor(ctx context.Context, name string, monitor map[string]any) (string, error) {
	ids, err := a.FindMonitors(ctx, name)
	if err != nil {
		return "", err
	}
	if len(ids) == 0 {
		out, _, err := a.do(ctx, http.MethodPost, alertingMonitorsPath+"?refresh=true", monitor)
		if err != nil {
			return "", err
		}
		var created struct {
			ID string `json:"_id"`
		}
		if err := json.Unmarshal(out, &created); err != nil {
			return "", fmt.Errorf("monitor create: %w", err)
		}
		return created.ID, nil
	}
	for _, extra := range ids[1:] {
		if err := a.DeleteMonitor(ctx, extra); err != nil {
			return "", err
		}
	}
	if _, _, err := a.do(ctx, http.MethodPut, alertingMonitorsPath+"/"+url.PathEscape(ids[0])+"?refresh=true", monitor); err != nil {
		return "", err
	}
	return ids[0], nil
}

// DeleteMonitor deletes a monitor by id; a missing one is not an error.
func (a *AlertingAPI) DeleteMonitor(ctx context.Context, id string) error {
	_, _, err := a.do(ctx, http.MethodDelete, alertingMonitorsPath+"/"+url.PathEscape(id), nil)
	return err
}

// DeleteMonitorsNamed deletes every monitor with this name.
func (a *AlertingAPI) DeleteMonitorsNamed(ctx context.Context, name string) error {
	ids, err := a.FindMonitors(ctx, name)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := a.DeleteMonitor(ctx, id); err != nil {
			return err
		}
	}
	return nil
}
