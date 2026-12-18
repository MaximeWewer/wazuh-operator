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
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func parseCert(t *testing.T, p []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(p)
	if b == nil {
		t.Fatal("no PEM block")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCertificatesAreStableAndCoverTheNodes(t *testing.T) {
	n := NamesFor("w")
	ca, caData, changed, err := EnsureCA("w", nil)
	if err != nil || !changed {
		t.Fatalf("CA: changed=%v err=%v", changed, err)
	}
	if _, _, changed, err := EnsureCA("w", caData); err != nil || changed {
		t.Fatalf("CA reload: changed=%v err=%v", changed, err)
	}

	idx, changed, err := IndexerCertData(ca, n, "ns", nil)
	if err != nil || !changed {
		t.Fatalf("indexer: changed=%v err=%v", changed, err)
	}
	node := parseCert(t, idx[KeyIndexerCert])
	for _, h := range []string{n.IndexerPodHost(0, "ns"), n.IndexerPodHost(7, "ns"), "w-indexer", "w-indexer.ns.svc"} {
		if err := node.VerifyHostname(h); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	if _, changed, _ := IndexerCertData(ca, n, "ns", idx); changed {
		t.Errorf("indexer certificates regenerated without reason")
	}
	if _, changed, _ := IndexerCertData(ca, n, "other", idx); !changed {
		t.Errorf("indexer certificate kept for another namespace")
	}

	dash, _, err := DashboardCertData(ca, n, "ns", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseCert(t, dash[KeyDashCert]).VerifyHostname("w-dashboard.ns.svc"); err != nil {
		t.Error(err)
	}

	other, _, _, _ := EnsureCA("w", nil)
	if _, changed, _ := DashboardCertData(other, n, "ns", dash); !changed {
		t.Errorf("dashboard certificate kept after a CA change")
	}
}
