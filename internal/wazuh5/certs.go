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
	"fmt"
	"maps"
	"net"
	"time"

	certcommon "github.com/MaximeWewer/wazuh-operator/internal/certificates/common"
	opensearchcerts "github.com/MaximeWewer/wazuh-operator/internal/certificates/opensearch"
)

// Secret keys of the certificates. The file names are those the 5.0 images expect.
const (
	KeyCACert = "ca.crt"
	KeyCAKey  = "ca.key"
	KeyRootCA = "root-ca.pem"
	// KeyManagerCA is the single CA that signed the manager certificates: the manager
	// refuses a bundle in etc/ca/root-ca.pem, which it publishes to the agents.
	KeyManagerCA    = "manager-ca.pem"
	KeyIndexerCert  = "indexer.pem"
	KeyIndexerKey   = "indexer-key.pem"
	KeyAdminCert    = "admin.pem"
	KeyAdminKey     = "admin-key.pem"
	KeyDashCert     = "dashboard.pem"
	KeyDashKey      = "dashboard-key.pem"
	KeyRemotedCert  = "remoted.pem"
	KeyRemotedKey   = "remoted-key.pem"
	KeyAPICert      = "apid.pem"
	KeyAPIKey       = "apid-key.pem"
	renewBefore     = 30 * 24 * time.Hour
	caCommonNameFmt = "%s-wazuh5-ca"
	// KeyCAPrevious and KeyCARotatedAt keep, in the CA Secret, the CA the last rotation
	// replaced and when (RFC 3339): it stays trusted until it expires.
	KeyCAPrevious  = "ca-previous.crt"
	KeyCARotatedAt = "ca-rotated-at"
	// caRenewBefore renews the CA this long before it expires, leaving its leaves time
	// to move to the new one.
	caRenewBefore = 60 * 24 * time.Hour
	// caRotationMaxWait bounds the wait for the pods to restart with the CA bundle.
	caRotationMaxWait = 24 * time.Hour
	// caRotationExpiryMargin re-signs the leaves regardless of the pods once the previous
	// CA is this close to its expiry.
	caRotationExpiryMargin = 7 * 24 * time.Hour
)

// EnsureCA returns the cluster CA stored in data, a new one when data holds none, or a
// renewed one when it expires within caRenewBefore. A renewal keeps the replaced CA under
// KeyCAPrevious until it expires, so the pods trust both while the leaves move over.
func EnsureCA(cluster string, data map[string][]byte) (*certcommon.CAResult, map[string][]byte, bool, error) {
	now := time.Now()
	var old *certcommon.CAResult
	if len(data[KeyCACert]) > 0 && len(data[KeyCAKey]) > 0 {
		ca, err := certcommon.ParseCA(data[KeyCACert], data[KeyCAKey])
		if err != nil {
			return nil, nil, false, fmt.Errorf("parse CA: %w", err)
		}
		if ca.Certificate.NotAfter.Sub(now) > caRenewBefore {
			out, changed := data, false
			if prev := firstCert(data[KeyCAPrevious]); len(data[KeyCAPrevious]) > 0 && (prev == nil || now.After(prev.NotAfter)) {
				out = copyData(data)
				delete(out, KeyCAPrevious)
				delete(out, KeyCARotatedAt)
				changed = true
			}
			return ca, out, changed, nil
		}
		old = ca
	}
	ca, err := certcommon.GenerateCA(certcommon.DefaultCAConfig(fmt.Sprintf(caCommonNameFmt, cluster)))
	if err != nil {
		return nil, nil, false, fmt.Errorf("generate CA: %w", err)
	}
	out := map[string][]byte{KeyCACert: ca.CertificatePEM, KeyCAKey: ca.PrivateKeyPEM}
	if old != nil && now.Before(old.Certificate.NotAfter) {
		out[KeyCAPrevious] = old.CertificatePEM
		out[KeyCARotatedAt] = []byte(now.UTC().Format(time.RFC3339))
	}
	return ca, out, true, nil
}

// Trust is the CA the leaves are issued with and what the pods trust.
type Trust struct {
	CA *certcommon.CAResult
	// Previous is the CA the last rotation replaced, nil once it expired.
	Previous *x509.Certificate
	// Bundle goes to root-ca.pem: the current CA, then the previous one.
	Bundle []byte
	// Resign allows re-issuing the leaves the previous CA signed: the pods trust the current CA.
	Resign bool
}

// NewTrust works out the trust bundle from the CA Secret data. podsReady tells whether
// every pod restarted after since, the rotation time; it is only called during a rotation.
func NewTrust(ca *certcommon.CAResult, caData map[string][]byte, podsReady func(since time.Time) (bool, error)) (*Trust, error) {
	t := &Trust{CA: ca, Bundle: ca.CertificatePEM, Resign: true}
	prev := firstCert(caData[KeyCAPrevious])
	now := time.Now()
	if prev == nil || now.After(prev.NotAfter) {
		return t, nil
	}
	t.Previous = prev
	t.Bundle = append(append([]byte{}, ca.CertificatePEM...), caData[KeyCAPrevious]...)
	rotatedAt, err := time.Parse(time.RFC3339, string(caData[KeyCARotatedAt]))
	if err != nil || now.Sub(rotatedAt) >= caRotationMaxWait || prev.NotAfter.Sub(now) <= caRotationExpiryMargin {
		return t, nil //nolint:nilerr // without a rotation date there is nothing to wait for
	}
	ready, err := podsReady(rotatedAt)
	if err != nil {
		return nil, err
	}
	t.Resign = ready
	return t, nil
}

// firstCert parses the first certificate of a PEM bundle, nil when there is none.
func firstCert(data []byte) *x509.Certificate {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

// IndexerDNSNames are the names the indexer certificate carries: the Services and,
// through a wildcard, every node of the headless Service, so scaling needs no new certificate.
func IndexerDNSNames(n Names, namespace string) []string {
	names := []string{"localhost"}
	for _, svc := range []string{n.Indexer(), n.IndexerHeadless()} {
		names = append(names, svc, svc+"."+namespace, svc+"."+namespace+".svc", svc+"."+namespace+".svc.cluster.local")
	}
	return append(names, "*."+n.IndexerHeadless()+"."+namespace+".svc.cluster.local")
}

// DashboardDNSNames are the names the dashboard certificate carries.
func DashboardDNSNames(n Names, namespace string) []string {
	svc := n.Dashboard()
	return []string{"localhost", svc, svc + "." + namespace, svc + "." + namespace + ".svc", svc + "." + namespace + ".svc.cluster.local"}
}

// IndexerCertData returns the indexer Secret data: node and admin pairs and the CA
// certificate. Pairs that are valid, signed by ca and cover the names are kept.
func IndexerCertData(t *Trust, n Names, namespace string, data map[string][]byte) (map[string][]byte, bool, error) {
	out := copyData(data)
	ca := t.CA
	changed := setIfDifferent(out, KeyRootCA, t.Bundle)
	dns := IndexerDNSNames(n, namespace)
	if leafNeedsRenewal(out[KeyIndexerCert], out[KeyIndexerKey], t, dns, x509.ExtKeyUsageServerAuth) {
		cfg := opensearchcerts.DefaultNodeCertConfig("indexer")
		cfg.DNSNames = dns
		c, err := opensearchcerts.GenerateNodeCert(cfg, ca)
		if err != nil {
			return nil, false, fmt.Errorf("generate indexer certificate: %w", err)
		}
		out[KeyIndexerCert], out[KeyIndexerKey], changed = c.CertificatePEM, c.PrivateKeyPEM, true
	}
	if leafNeedsRenewal(out[KeyAdminCert], out[KeyAdminKey], t, nil, x509.ExtKeyUsageClientAuth) {
		c, err := opensearchcerts.GenerateAdminCert(opensearchcerts.DefaultAdminCertConfig(), ca)
		if err != nil {
			return nil, false, fmt.Errorf("generate admin certificate: %w", err)
		}
		out[KeyAdminCert], out[KeyAdminKey], changed = c.CertificatePEM, c.PrivateKeyPEM, true
	}
	return out, changed, nil
}

// serviceNames returns the in-cluster names of a Service.
func serviceNames(svc, namespace string) []string {
	return []string{svc, svc + "." + namespace, svc + "." + namespace + ".svc", svc + "." + namespace + ".svc.cluster.local"}
}

// loopbackNames are in both manager certificates: the manager reaches itself on them.
var loopbackNames = []string{"localhost"}

// ManagerRemotedDNSNames are the names agents reach the manager on: the agent and
// enrollment Services, and each node through the cluster Service. Extra addresses of
// the spec are added by ManagerCertData.
func ManagerRemotedDNSNames(n Names, namespace string) []string {
	dns := append(serviceNames(n.ManagerAgents(), namespace), serviceNames(n.ManagerEnrollment(), namespace)...)
	dns = append(dns,
		"*."+n.ManagerCluster()+"."+namespace+".svc", "*."+n.ManagerCluster()+"."+namespace+".svc.cluster.local")
	return append(dns, loopbackNames...)
}

// ManagerAPIDNSNames are the names the Server API is reached on.
func ManagerAPIDNSNames(n Names, namespace string) []string {
	return append(serviceNames(n.ManagerAPI(), namespace), loopbackNames...)
}

// ManagerCertData returns the manager Secret data: the remoted (agents) and apid
// (Server API) server pairs and the CA certificate. Both carry 127.0.0.1 and ::1.
func ManagerCertData(t *Trust, n Names, namespace string, agentAddresses []string, data map[string][]byte) (map[string][]byte, bool, error) {
	out := copyData(data)
	ca := t.CA
	changed := setIfDifferent(out, KeyRootCA, t.Bundle)
	remotedDNS, remotedIPs := ManagerRemotedDNSNames(n, namespace), []net.IP(nil)
	for _, a := range agentAddresses {
		if ip := net.ParseIP(a); ip != nil {
			remotedIPs = append(remotedIPs, ip)
		} else {
			remotedDNS = append(remotedDNS, a)
		}
	}
	for _, pair := range []struct {
		cn, cert, key string
		dns           []string
		ips           []net.IP
	}{
		{"wazuh-manager-remoted", KeyRemotedCert, KeyRemotedKey, remotedDNS, remotedIPs},
		{"wazuh-manager-apid", KeyAPICert, KeyAPIKey, ManagerAPIDNSNames(n, namespace), nil},
	} {
		if !leafNeedsRenewal(out[pair.cert], out[pair.key], t, pair.dns, x509.ExtKeyUsageServerAuth) &&
			certHasIPs(out[pair.cert], pair.ips) {
			continue
		}
		cfg := opensearchcerts.DefaultNodeCertConfig(pair.cn)
		cfg.DNSNames = pair.dns
		cfg.IPAddresses = append([]net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}, pair.ips...)
		c, err := opensearchcerts.GenerateNodeCert(cfg, ca)
		if err != nil {
			return nil, false, fmt.Errorf("generate %s certificate: %w", pair.cn, err)
		}
		out[pair.cert], out[pair.key], changed = c.CertificatePEM, c.PrivateKeyPEM, true
	}
	issuer := ca.CertificatePEM
	if t.Previous != nil {
		if remoted := firstCert(out[KeyRemotedCert]); remoted != nil && remoted.CheckSignatureFrom(ca.Certificate) != nil &&
			remoted.CheckSignatureFrom(t.Previous) == nil {
			issuer = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: t.Previous.Raw})
		}
	}
	if setIfDifferent(out, KeyManagerCA, issuer) {
		changed = true
	}
	return out, changed, nil
}

// DashboardCertData returns the dashboard Secret data: its pair and the CA certificate.
func DashboardCertData(t *Trust, n Names, namespace string, data map[string][]byte) (map[string][]byte, bool, error) {
	out := copyData(data)
	ca := t.CA
	changed := setIfDifferent(out, KeyRootCA, t.Bundle)
	dns := DashboardDNSNames(n, namespace)
	if leafNeedsRenewal(out[KeyDashCert], out[KeyDashKey], t, dns, x509.ExtKeyUsageServerAuth) {
		cfg := opensearchcerts.DefaultDashboardCertConfig()
		cfg.DNSNames = dns
		c, err := opensearchcerts.GenerateDashboardCert(cfg, ca)
		if err != nil {
			return nil, false, fmt.Errorf("generate dashboard certificate: %w", err)
		}
		out[KeyDashCert], out[KeyDashKey], changed = c.CertificatePEM, c.PrivateKeyPEM, true
	}
	return out, changed, nil
}

// leafNeedsRenewal reports whether a pair is missing, unparsable, signed by a CA the
// pods may not use, due for renewal (when a new one would last longer: no leaf outlives
// its CA), or missing one of the names.
func leafNeedsRenewal(certPEM, keyPEM []byte, t *Trust, dns []string, usage x509.ExtKeyUsage) bool {
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return true
	}
	cert := firstCert(certPEM)
	if cert == nil {
		return true
	}
	now := time.Now()
	verifies := func(root *x509.Certificate) bool {
		pool := x509.NewCertPool()
		pool.AddCert(root)
		_, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{usage}, CurrentTime: now})
		return err == nil
	}
	switch {
	case verifies(t.CA.Certificate):
		if cert.NotAfter.Before(now.Add(renewBefore)) && cert.NotAfter.Before(t.CA.Certificate.NotAfter.Add(-time.Hour)) {
			return true
		}
	case t.Previous != nil && !t.Resign && verifies(t.Previous):
		// Signed by the previous CA: kept until every pod trusts the current one.
	default:
		return true
	}
	for _, name := range dns {
		if cert.VerifyHostname(sampleHost(name)) != nil {
			return true
		}
	}
	return false
}

// sampleHost turns a wildcard name into a host it must match.
func sampleHost(name string) string {
	if len(name) > 2 && name[:2] == "*." {
		return "node-0" + name[1:]
	}
	return name
}

func copyData(data map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(data))
	maps.Copy(out, data)
	return out
}

func setIfDifferent(data map[string][]byte, key string, value []byte) bool {
	if bytes.Equal(data[key], value) {
		return false
	}
	data[key] = value
	return true
}

// certHasIPs reports whether the certificate carries every address of ips.
func certHasIPs(certPEM []byte, ips []net.IP) bool {
	if len(ips) == 0 {
		return true
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	for _, ip := range ips {
		if cert.VerifyHostname(ip.String()) != nil {
			return false
		}
	}
	return true
}
