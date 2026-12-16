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
	"strings"
	"testing"
)

func TestGeneratePasswordMeetsPolicy(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		p, err := GeneratePassword()
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidatePassword(p); err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		seen[p] = true
	}
	if len(seen) != 200 {
		t.Errorf("duplicate passwords")
	}
}

func TestValidatePassword(t *testing.T) {
	for p, ok := range map[string]bool{
		"Abcdefghij1.":                   true,
		"Abcdefgh1.":                     false, // too short
		"abcdefghijk1.":                  false, // no upper case
		"ABCDEFGHIJK1.":                  false, // no lower case
		"Abcdefghijkl.":                  false, // no digit
		"Abcdefghijkl1":                  false, // no symbol
		"Abcdefghijk1$":                  false, // symbol outside the policy
		strings.Repeat("Aa1.", 16) + "x": false, // 65 characters
	} {
		if err := ValidatePassword(p); (err == nil) != ok {
			t.Errorf("%q: got %v", p, err)
		}
	}
}

func TestFillPasswordsKeepsExisting(t *testing.T) {
	in := map[string][]byte{KeyIndexerAdmin: []byte("Keep-me-12345")}
	out, changed, err := FillPasswords(in)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if string(out[KeyIndexerAdmin]) != "Keep-me-12345" {
		t.Errorf("admin password replaced")
	}
	for _, k := range AllPasswordKeys {
		if len(out[k]) == 0 {
			t.Errorf("%s missing", k)
		}
	}
	if _, changed, _ := FillPasswords(out); changed {
		t.Errorf("second fill changed the data")
	}
}

func TestCredentialsFileHasOnlyComponentKeys(t *testing.T) {
	all, _, _ := FillPasswords(nil)
	f, err := CredentialsFile(all, DashboardPasswordKeys)
	if err != nil {
		t.Fatal(err)
	}
	s := string(f)
	if strings.Count(s, "\n") != 2 || !strings.HasPrefix(s, KeyIndexerKibanaserver+"=") ||
		!strings.Contains(s, "\n"+KeyManagerWUI+"=") || strings.Contains(s, KeyIndexerAdmin) {
		t.Errorf("unexpected file:\n%s", s)
	}
	delete(all, KeyManagerWUI)
	if _, err := CredentialsFile(all, DashboardPasswordKeys); err == nil {
		t.Errorf("expected an error for a missing key")
	}
}

func TestIndexerPodHost(t *testing.T) {
	got := NamesFor("w").IndexerPodHost(12, "ns")
	if got != "w-indexer-12.w-indexer-nodes.ns.svc.cluster.local" {
		t.Errorf("got %s", got)
	}
}
