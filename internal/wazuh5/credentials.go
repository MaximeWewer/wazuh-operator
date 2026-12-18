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
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"math/big"
	"sort"
	"strings"
)

// Password keys of the deployment credentials, as the 5.0 images read them.
const (
	KeyIndexerAdmin        = "WAZUH_INDEXER_ADMIN_PASSWORD"
	KeyIndexerKibanaserver = "WAZUH_INDEXER_KIBANASERVER_PASSWORD"
	KeyIndexerManager      = "WAZUH_INDEXER_MANAGER_PASSWORD"
	KeyManagerAPI          = "WAZUH_MANAGER_API_PASSWORD"
	KeyManagerWUI          = "WAZUH_MANAGER_WUI_PASSWORD"

	// CredentialsFileKey is the Secret key the credentials file is stored under,
	// copied by an init container to CredentialsFilePath.
	CredentialsFileKey  = "wazuh-credentials"
	CredentialsFilePath = "/run/secrets/wazuh-credentials"
)

// AllPasswordKeys lists every password of a deployment.
var AllPasswordKeys = []string{KeyIndexerAdmin, KeyIndexerKibanaserver, KeyIndexerManager, KeyManagerAPI, KeyManagerWUI}

// Passwords each component reads. A component only receives its own.
var (
	IndexerPasswordKeys   = []string{KeyIndexerAdmin, KeyIndexerKibanaserver, KeyIndexerManager}
	DashboardPasswordKeys = []string{KeyIndexerKibanaserver, KeyManagerWUI}
	ManagerPasswordKeys   = []string{KeyIndexerManager, KeyManagerAPI, KeyManagerWUI}
)

// Password policy of the 5.0 images (password-policy.sh): 12 to 64 characters from
// this set, with a lower case letter, an upper case letter, a digit and a symbol.
const (
	pwLower   = "abcdefghijklmnopqrstuvwxyz"
	pwUpper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	pwDigits  = "0123456789"
	pwSymbols = ".,_+:@%^=~-"
	pwLength  = 32
)

// GeneratePassword returns a random password that meets the 5.0 password policy.
func GeneratePassword() (string, error) {
	sets := []string{pwLower, pwUpper, pwDigits, pwSymbols}
	all := strings.Join(sets, "")
	out := make([]byte, pwLength)
	for i := range out {
		set := all
		if i < len(sets) {
			set = sets[i]
		}
		c, err := randIndex(len(set))
		if err != nil {
			return "", err
		}
		out[i] = set[c]
	}
	for i := len(out) - 1; i > 0; i-- {
		j, err := randIndex(i + 1)
		if err != nil {
			return "", err
		}
		out[i], out[j] = out[j], out[i]
	}
	return string(out), nil
}

func randIndex(n int) (int, error) {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, fmt.Errorf("generate password: %w", err)
	}
	return int(v.Int64()), nil
}

// ValidatePassword checks a password against the 5.0 password policy.
func ValidatePassword(p string) error {
	if len(p) < 12 || len(p) > 64 {
		return fmt.Errorf("must contain between 12 and 64 characters")
	}
	allowed := pwLower + pwUpper + pwDigits + pwSymbols
	for _, r := range p {
		if !strings.ContainsRune(allowed, r) {
			return fmt.Errorf("must only contain characters from A-Z a-z 0-9 %s", pwSymbols)
		}
	}
	for _, set := range []struct{ chars, what string }{
		{pwLower, "a lower case letter"}, {pwUpper, "an upper case letter"},
		{pwDigits, "a digit"}, {pwSymbols, "a symbol from " + pwSymbols},
	} {
		if !strings.ContainsAny(p, set.chars) {
			return fmt.Errorf("must contain %s", set.what)
		}
	}
	return nil
}

// FillPasswords returns data with a generated password for every missing key.
// Existing values are kept as they are.
func FillPasswords(data map[string][]byte) (map[string][]byte, bool, error) {
	out := make(map[string][]byte, len(AllPasswordKeys))
	maps.Copy(out, data)
	changed := false
	for _, k := range AllPasswordKeys {
		if len(out[k]) > 0 {
			continue
		}
		p, err := GeneratePassword()
		if err != nil {
			return nil, false, err
		}
		out[k] = []byte(p)
		changed = true
	}
	return out, changed, nil
}

// CredentialsFile renders the KEY=value file a component reads, with only its keys.
// Every key must be present and valid.
func CredentialsFile(passwords map[string][]byte, keys []string) ([]byte, error) {
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted)
	var b strings.Builder
	for _, k := range sorted {
		v := string(passwords[k])
		if v == "" {
			return nil, fmt.Errorf("credentials: %s is missing", k)
		}
		if err := ValidatePassword(v); err != nil {
			return nil, fmt.Errorf("credentials: %s %w", k, err)
		}
		fmt.Fprintf(&b, "%s=%s\n", k, v)
	}
	return []byte(b.String()), nil
}

// GenerateClusterKey returns the key the manager nodes share: 32 hexadecimal
// characters, as the 5.0 entrypoint generates.
func GenerateClusterKey() (string, error) {
	b := make([]byte, clusterKeyLength/2)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
