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
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	certcommon "github.com/MaximeWewer/wazuh-operator/internal/certificates/common"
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

	idx, changed, err := IndexerCertData(trustOf(ca), n, "ns", nil)
	if err != nil || !changed {
		t.Fatalf("indexer: changed=%v err=%v", changed, err)
	}
	node := parseCert(t, idx[KeyIndexerCert])
	for _, h := range []string{n.IndexerPodHost(0, "ns"), n.IndexerPodHost(7, "ns"), "w-indexer", "w-indexer.ns.svc"} {
		if err := node.VerifyHostname(h); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	if _, changed, _ := IndexerCertData(trustOf(ca), n, "ns", idx); changed {
		t.Errorf("indexer certificates regenerated without reason")
	}
	if _, changed, _ := IndexerCertData(trustOf(ca), n, "other", idx); !changed {
		t.Errorf("indexer certificate kept for another namespace")
	}

	dash, _, err := DashboardCertData(trustOf(ca), n, "ns", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseCert(t, dash[KeyDashCert]).VerifyHostname("w-dashboard.ns.svc"); err != nil {
		t.Error(err)
	}

	other, _, _, _ := EnsureCA("w", nil)
	if _, changed, _ := DashboardCertData(trustOf(other), n, "ns", dash); !changed {
		t.Errorf("dashboard certificate kept after a CA change")
	}
}

func trustOf(ca *certcommon.CAResult) *Trust {
	return &Trust{CA: ca, Bundle: ca.CertificatePEM, Resign: true}
}

// expiringCA returns CA Secret data whose CA expires within caRenewBefore.
func expiringCA(t *testing.T) (*certcommon.CAResult, map[string][]byte) {
	t.Helper()
	cfg := certcommon.DefaultCAConfig("old")
	cfg.Validity = 40 * 24 * time.Hour
	ca, err := certcommon.GenerateCA(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return ca, map[string][]byte{KeyCACert: ca.CertificatePEM, KeyCAKey: ca.PrivateKeyPEM}
}

// A CA close to its expiry is renewed; the pods trust both CAs, and the leaves move to
// the new one only once the pods restarted.
func TestCARotation(t *testing.T) {
	n := NamesFor("w")
	old, data := expiringCA(t)
	idx, _, err := IndexerCertData(trustOf(old), n, "ns", nil)
	if err != nil {
		t.Fatal(err)
	}
	ca, caData, changed, err := EnsureCA("w", data)
	if err != nil || !changed || ca.Certificate.Equal(old.Certificate) {
		t.Fatalf("CA not renewed: changed=%v err=%v", changed, err)
	}
	if !bytes.Equal(caData[KeyCAPrevious], old.CertificatePEM) || len(caData[KeyCARotatedAt]) == 0 {
		t.Fatal("the previous CA is not kept")
	}
	if _, _, changed, _ := EnsureCA("w", caData); changed {
		t.Fatal("the renewed CA changed again")
	}

	waiting, err := NewTrust(ca, caData, func(time.Time) (bool, error) { return false, nil })
	if err != nil || waiting.Resign {
		t.Fatalf("resign=%v err=%v, want waiting for the pods", waiting.Resign, err)
	}
	step1, changed, _ := IndexerCertData(waiting, n, "ns", idx)
	if !changed || !bytes.Equal(step1[KeyRootCA], append(append([]byte{}, ca.CertificatePEM...), old.CertificatePEM...)) {
		t.Fatal("root-ca.pem does not trust both CAs")
	}
	if !bytes.Equal(step1[KeyIndexerCert], idx[KeyIndexerCert]) {
		t.Fatal("the indexer certificate was re-signed before the pods trust the new CA")
	}

	mgr, _, err := ManagerCertData(trustOf(old), n, "ns", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mgr, _, _ = ManagerCertData(waiting, n, "ns", nil, mgr)
	if !bytes.Equal(mgr[KeyManagerCA], old.CertificatePEM) {
		t.Fatal("manager-ca.pem is not the single CA that signed the manager certificates")
	}

	ready, _ := NewTrust(ca, caData, func(time.Time) (bool, error) { return true, nil })
	mgr, _, _ = ManagerCertData(ready, n, "ns", nil, mgr)
	if !bytes.Equal(mgr[KeyManagerCA], ca.CertificatePEM) {
		t.Fatal("manager-ca.pem did not move to the new CA with the manager certificates")
	}
	step2, _, _ := IndexerCertData(ready, n, "ns", step1)
	if err := parseCert(t, step2[KeyIndexerCert]).CheckSignatureFrom(ca.Certificate); err != nil {
		t.Fatalf("the indexer certificate is not signed by the new CA: %v", err)
	}
}

// A leaf capped at the CA expiry is not issued again on every reconcile.
func TestCappedLeafIsStable(t *testing.T) {
	cfg := certcommon.DefaultCAConfig("short")
	cfg.Validity = 20 * 24 * time.Hour
	ca, err := certcommon.GenerateCA(cfg)
	if err != nil {
		t.Fatal(err)
	}
	n := NamesFor("w")
	d, _, err := DashboardCertData(trustOf(ca), n, "ns", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, changed, _ := DashboardCertData(trustOf(ca), n, "ns", d); changed {
		t.Fatal("a certificate capped at the CA expiry was issued again")
	}
}
