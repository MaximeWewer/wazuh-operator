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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// EnrollmentTokenRequest is the body of POST /agents/enrollment-tokens (Wazuh 5).
type EnrollmentTokenRequest struct {
	Address     string `json:"address"`
	TTL         string `json:"ttl,omitempty"`
	MaxUses     int64  `json:"max_uses,omitempty"`
	Description string `json:"description,omitempty"`
}

// EnrollmentToken is a minted token. Token is only known at creation: the API never
// returns it again.
type EnrollmentToken struct {
	Token   string    `json:"token"`
	ID      string    `json:"id"`
	Address string    `json:"address"`
	Expires time.Time `json:"expires"`
}

// EnrollmentTokenInfo is a listed token.
type EnrollmentTokenInfo struct {
	ID      string    `json:"id"`
	Address string    `json:"address"`
	Expires time.Time `json:"expires"`
	MaxUses int64     `json:"max_uses"`
	Uses    int64     `json:"uses"`
	Revoked bool      `json:"revoked"`
}

// CreateEnrollmentToken mints a token agents enroll with on the HTTPS listener.
func (a *WazuhAPIAdapter) CreateEnrollmentToken(ctx context.Context, req EnrollmentTokenRequest) (*EnrollmentToken, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	resp, err := a.doRequest(ctx, http.MethodPost, "/agents/enrollment-tokens", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create enrollment token: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to create enrollment token (status %d): %s", resp.StatusCode, string(raw))
	}
	var out struct {
		Data  EnrollmentToken `json:"data"`
		Error int             `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode enrollment token: %w", err)
	}
	if out.Error != 0 || out.Data.Token == "" || out.Data.ID == "" {
		return nil, fmt.Errorf("failed to create enrollment token: %s", string(raw))
	}
	return &out.Data, nil
}

// GetEnrollmentToken returns a listed token, or nil when the manager does not know it.
func (a *WazuhAPIAdapter) GetEnrollmentToken(ctx context.Context, id string) (*EnrollmentTokenInfo, error) {
	resp, err := a.doRequest(ctx, http.MethodGet, "/agents/enrollment-tokens?limit=1&q="+url.QueryEscape("id="+id), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to get enrollment token: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to get enrollment token (status %d): %s", resp.StatusCode, string(raw))
	}
	var out struct {
		Data struct {
			AffectedItems []EnrollmentTokenInfo `json:"affected_items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode enrollment tokens: %w", err)
	}
	for i := range out.Data.AffectedItems {
		if out.Data.AffectedItems[i].ID == id {
			return &out.Data.AffectedItems[i], nil
		}
	}
	return nil, nil
}

// RevokeEnrollmentToken revokes a token. Revoking a revoked or unknown token is not
// an error: the token enrolls nobody either way.
func (a *WazuhAPIAdapter) RevokeEnrollmentToken(ctx context.Context, id string) error {
	resp, err := a.doRequest(ctx, http.MethodDelete, "/agents/enrollment-tokens/"+url.PathEscape(id), nil)
	if err != nil {
		return fmt.Errorf("failed to revoke enrollment token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	raw, _ := io.ReadAll(resp.Body)
	return fmt.Errorf("failed to revoke enrollment token (status %d): %s", resp.StatusCode, string(raw))
}
