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
	KeyCACert       = "ca.crt"
	KeyCAKey        = "ca.key"
	KeyRootCA       = "root-ca.pem"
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
)

// EnsureCA returns the cluster CA stored in data, or a new one when data holds none.
func EnsureCA(cluster string, data map[string][]byte) (*certcommon.CAResult, map[string][]byte, bool, error) {
	if len(data[KeyCACert]) > 0 && len(data[KeyCAKey]) > 0 {
		ca, err := certcommon.ParseCA(data[KeyCACert], data[KeyCAKey])
		if err != nil {
			return nil, nil, false, fmt.Errorf("parse CA: %w", err)
		}
		return ca, data, false, nil
	}
	ca, err := certcommon.GenerateCA(certcommon.DefaultCAConfig(fmt.Sprintf(caCommonNameFmt, cluster)))
	if err != nil {
		return nil, nil, false, fmt.Errorf("generate CA: %w", err)
	}
	return ca, map[string][]byte{KeyCACert: ca.CertificatePEM, KeyCAKey: ca.PrivateKeyPEM}, true, nil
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
func IndexerCertData(ca *certcommon.CAResult, n Names, namespace string, data map[string][]byte) (map[string][]byte, bool, error) {
	out := copyData(data)
	changed := setIfDifferent(out, KeyRootCA, ca.CertificatePEM)
	dns := IndexerDNSNames(n, namespace)
	if leafNeedsRenewal(out[KeyIndexerCert], out[KeyIndexerKey], ca, dns, x509.ExtKeyUsageServerAuth) {
		cfg := opensearchcerts.DefaultNodeCertConfig("indexer")
		cfg.DNSNames = dns
		c, err := opensearchcerts.GenerateNodeCert(cfg, ca)
		if err != nil {
			return nil, false, fmt.Errorf("generate indexer certificate: %w", err)
		}
		out[KeyIndexerCert], out[KeyIndexerKey], changed = c.CertificatePEM, c.PrivateKeyPEM, true
	}
	if leafNeedsRenewal(out[KeyAdminCert], out[KeyAdminKey], ca, nil, x509.ExtKeyUsageClientAuth) {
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
func ManagerCertData(ca *certcommon.CAResult, n Names, namespace string, agentAddresses []string, data map[string][]byte) (map[string][]byte, bool, error) {
	out := copyData(data)
	changed := setIfDifferent(out, KeyRootCA, ca.CertificatePEM)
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
		if !leafNeedsRenewal(out[pair.cert], out[pair.key], ca, pair.dns, x509.ExtKeyUsageServerAuth) &&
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
	return out, changed, nil
}

// DashboardCertData returns the dashboard Secret data: its pair and the CA certificate.
func DashboardCertData(ca *certcommon.CAResult, n Names, namespace string, data map[string][]byte) (map[string][]byte, bool, error) {
	out := copyData(data)
	changed := setIfDifferent(out, KeyRootCA, ca.CertificatePEM)
	dns := DashboardDNSNames(n, namespace)
	if leafNeedsRenewal(out[KeyDashCert], out[KeyDashKey], ca, dns, x509.ExtKeyUsageServerAuth) {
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

// leafNeedsRenewal reports whether a pair is missing, unparsable, not signed by ca,
// close to expiry, or missing one of the names.
func leafNeedsRenewal(certPEM, keyPEM []byte, ca *certcommon.CAResult, dns []string, usage x509.ExtKeyUsage) bool {
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return true
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return true
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return true
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Certificate)
	opts := x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{usage}, CurrentTime: time.Now().Add(renewBefore)}
	if _, err := cert.Verify(opts); err != nil {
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
