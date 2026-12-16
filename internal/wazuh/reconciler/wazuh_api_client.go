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

package reconciler

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/MaximeWewer/wazuh-operator/internal/adapters"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/clustertarget"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
	"github.com/MaximeWewer/wazuh-operator/pkg/dns"
)

// wazuhAPIBaseURL is the Wazuh Manager API URL of a cluster: its master service.
func wazuhAPIBaseURL(t *clustertarget.Target) string {
	if t.APIURL != "" {
		return t.APIURL
	}
	return fmt.Sprintf("https://%s:%d",
		dns.ServiceFQDN(t.Name+"-manager-master", t.Namespace), constants.PortManagerAPI)
}

// buildWazuhAPIClient builds a Wazuh Manager API client for the given cluster.
func buildWazuhAPIClient(ctx context.Context, c client.Client, t *clustertarget.Target) (*adapters.WazuhAPIAdapter, error) {
	username, password, err := getWazuhAPICredentials(ctx, c, t)
	if err != nil {
		return nil, fmt.Errorf("failed to get Wazuh API credentials: %w", err)
	}

	cfg := adapters.WazuhAPIConfig{
		BaseURL:  wazuhAPIBaseURL(t),
		Username: username,
		Password: password,
		Insecure: true,
	}
	if t.APICARef != nil {
		ca, err := t.ReadSecretKey(ctx, c, *t.APICARef)
		if err != nil {
			return nil, fmt.Errorf("server API CA: %w", err)
		}
		cfg.CACert, cfg.Insecure = ca, false
	}
	return adapters.SharedWazuhAPIAdapter(cfg), nil
}

// getWazuhAPICredentials resolves the Wazuh API credentials for the cluster,
// preferring an explicit API credentials secret and falling back to the
// operator-managed default API credentials secret.
func getWazuhAPICredentials(ctx context.Context, c client.Client, t *clustertarget.Target) (string, string, error) {
	if t.APIPasswordRef != nil {
		password, err := t.ReadSecretKey(ctx, c, *t.APIPasswordRef)
		if err != nil {
			return "", "", err
		}
		return t.APIUsername, string(password), nil
	}
	if t.APICredentials != nil {
		secretName := t.APICredentials.GetSecretName()
		if secretName != "" {
			secret := &corev1.Secret{}
			if err := c.Get(ctx, types.NamespacedName{Name: secretName, Namespace: t.Namespace}, secret); err != nil {
				return "", "", fmt.Errorf("failed to get API credentials secret: %w", err)
			}
			usernameKey := t.APICredentials.UsernameKey
			if usernameKey == "" {
				usernameKey = "username"
			}
			passwordKey := t.APICredentials.PasswordKey
			if passwordKey == "" {
				passwordKey = "password"
			}
			return string(secret.Data[usernameKey]), string(secret.Data[passwordKey]), nil
		}
	}

	defaultSecretName := constants.APICredentialsName(t.Name)
	secret := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Name: defaultSecretName, Namespace: t.Namespace}, secret); err != nil {
		if errors.IsNotFound(err) {
			return constants.DefaultWazuhAPIUsername, "wazuh", nil
		}
		return "", "", fmt.Errorf("failed to get default API credentials secret: %w", err)
	}

	return string(secret.Data[constants.SecretKeyAPIUsername]), string(secret.Data[constants.SecretKeyAPIPassword]), nil
}

// NewWazuhAPIClient builds a Server API client for a cluster target, with the
// credentials and CA its kind uses.
func NewWazuhAPIClient(ctx context.Context, c client.Client, t *clustertarget.Target) (*adapters.WazuhAPIAdapter, error) {
	return buildWazuhAPIClient(ctx, c, t)
}
