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
	"bytes"
	"context"
	"crypto/x509"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/certificates"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

type certFixture struct {
	t       *testing.T
	ctx     context.Context
	c       client.Client
	r       *CertificateReconciler
	cluster *wazuhv1.WazuhCluster
}

// newCertFixture returns a reconciler whose CA Secret holds a CA valid for caValidity,
// below the 60-day default renewal threshold: the CA is due from the start.
func newCertFixture(t *testing.T, autoRestart bool, caValidity time.Duration) (*certFixture, *certificates.CAResult) {
	t.Helper()
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = wazuhv1.AddToScheme(scheme)
	cluster := &wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns", UID: "uid"},
		Spec: wazuhv1.WazuhClusterSpec{
			Version: "4.14.1",
			TLS: &wazuhv1.TLSConfig{
				Enabled:       new(true),
				CAMaintenance: &wazuhv1.CAMaintenanceConfig{AutoRestart: new(autoRestart)},
			},
		},
	}
	cfg := certificates.DefaultCAConfig("c-ca")
	cfg.Validity = caValidity
	ca, err := certificates.GenerateCA(cfg)
	if err != nil {
		t.Fatal(err)
	}
	caSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "c-ca", Namespace: "ns"},
		Data: map[string][]byte{
			constants.SecretKeyCACert: ca.CertificatePEM, constants.SecretKeyCAKey: ca.PrivateKeyPEM,
			constants.SecretKeyTLSCert: ca.CertificatePEM, constants.SecretKeyTLSKey: ca.PrivateKeyPEM,
		},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster, caSecret).Build()
	r := NewCertificateReconciler(c, scheme).WithEventRecorder(record.NewFakeRecorder(1000))
	r.PropagationTimeout = time.Millisecond
	return &certFixture{t: t, ctx: context.Background(), c: c, r: r, cluster: cluster}, ca
}

func (f *certFixture) reconcile() *CertHashResult {
	f.t.Helper()
	res, err := f.r.ReconcileWithHashes(f.ctx, f.cluster)
	if err != nil {
		f.t.Fatalf("reconcile: %v", err)
	}
	return res
}

func (f *certFixture) secret(name string) *corev1.Secret {
	f.t.Helper()
	s := &corev1.Secret{}
	if err := f.c.Get(f.ctx, types.NamespacedName{Name: name, Namespace: "ns"}, s); err != nil {
		f.t.Fatalf("get %s: %v", name, err)
	}
	return s
}

func (f *certFixture) leaf(name string) *x509.Certificate {
	f.t.Helper()
	cert := firstCertificate(f.secret(name).Data[constants.SecretKeyTLSCert])
	if cert == nil {
		f.t.Fatalf("no certificate in %s", name)
	}
	return cert
}

// A CA renewal that waits for its maintenance window must not hold back a leaf
// certificate that comes due in the meantime.
func TestLeafRenewedWhileCARenewalPending(t *testing.T) {
	f, ca := newCertFixture(t, false, 40*24*time.Hour)

	// An indexer certificate valid for 10 days: due under the 30-day default threshold,
	// and a renewal can extend it up to the CA expiry.
	cfg := certificates.DefaultNodeCertConfig("c-indexer")
	cfg.DNSNames = certificates.GenerateClusterIndexerSANs(f.cluster)
	cfg.Validity = 10 * 24 * time.Hour
	leaf, err := certificates.GenerateNodeCert(cfg, ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.c.Create(f.ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: constants.IndexerCertsName("c"), Namespace: "ns"},
		Data: map[string][]byte{
			constants.SecretKeyCACert: ca.CertificatePEM, constants.SecretKeyTLSCert: leaf.CertificatePEM,
			constants.SecretKeyTLSKey: leaf.PrivateKeyPEM,
		},
	}); err != nil {
		t.Fatal(err)
	}

	if res := f.reconcile(); !res.CARenewalPending {
		t.Fatal("the CA renewal should be pending")
	}
	if !bytes.Equal(f.secret("c-ca").Data[constants.SecretKeyCACert], ca.CertificatePEM) {
		t.Fatal("the CA was renewed outside its maintenance window")
	}
	renewed := f.leaf(constants.IndexerCertsName("c"))
	if renewed.Equal(leaf.Certificate) {
		t.Fatal("the indexer certificate was not renewed while the CA renewal was pending")
	}
	if !renewed.NotAfter.Equal(ca.Certificate.NotAfter) {
		t.Fatalf("renewed NotAfter = %v, want the CA expiry %v", renewed.NotAfter, ca.Certificate.NotAfter)
	}

	// The renewed certificate is due too, but no renewal can outlast the CA: it is kept.
	f.reconcile()
	if !f.leaf(constants.IndexerCertsName("c")).Equal(renewed) {
		t.Fatal("a certificate capped at the CA expiry was issued again")
	}
}

// A CA rotation first spreads a bundle trusting both CAs, and re-signs the leaves only
// once the pods restarted with it.
func TestCARotationTwoSteps(t *testing.T) {
	f, oldCA := newCertFixture(t, false, 40*24*time.Hour)
	f.reconcile() // leaves issued by the old CA, the CA renewal pending
	leafSecrets := []string{
		constants.IndexerCertsName("c"), constants.ManagerMasterCertsName("c"), constants.ManagerWorkerCertsName("c"),
		constants.DashboardCertsName("c"), constants.FilebeatCertsName("c"), constants.AdminCertsName("c"),
	}
	before := map[string]*x509.Certificate{}
	for _, name := range leafSecrets {
		before[name] = f.leaf(name)
	}

	// An indexer pod running since before the rotation.
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "c-indexer-0", Namespace: "ns",
			Labels: map[string]string{constants.LabelWazuhCluster: "c"}},
		Spec: corev1.PodSpec{Volumes: []corev1.Volume{{Name: "certs", VolumeSource: corev1.VolumeSource{
			Secret: &corev1.SecretVolumeSource{SecretName: constants.IndexerCertsName("c")}}}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, StartTime: &metav1.Time{Time: time.Now().Add(-time.Hour)}},
	}
	if err := f.c.Create(f.ctx, pod); err != nil {
		t.Fatal(err)
	}

	// Step 1: the CA rotates, every Secret trusts both CAs, the leaves stay.
	f.cluster.Spec.TLS.CAMaintenance.AutoRestart = new(true)
	if res := f.reconcile(); !res.CARenewed {
		t.Fatal("the CA was not renewed")
	}
	caSecret := f.secret("c-ca")
	if !bytes.Equal(caSecret.Data[constants.SecretKeyCAPrevious], oldCA.CertificatePEM) {
		t.Fatal("the CA Secret does not keep the previous CA")
	}
	newCA := firstCertificate(caSecret.Data[constants.SecretKeyCACert])
	want := joinPEM(caSecret.Data[constants.SecretKeyCACert], oldCA.CertificatePEM)
	for _, name := range leafSecrets {
		if !bytes.Equal(f.secret(name).Data[constants.SecretKeyCACert], want) {
			t.Errorf("%s does not trust both CAs", name)
		}
		if !f.leaf(name).Equal(before[name]) {
			t.Errorf("%s was re-signed before the pods trust the new CA", name)
		}
	}

	// Step 2: once the pod restarted with the bundle, every leaf moves to the new CA.
	pod.Status.StartTime = &metav1.Time{Time: time.Now().Add(time.Second)}
	if err := f.c.Status().Update(f.ctx, pod); err != nil {
		t.Fatal(err)
	}
	f.reconcile()
	for _, name := range leafSecrets {
		if err := f.leaf(name).CheckSignatureFrom(newCA); err != nil {
			t.Errorf("%s is not signed by the new CA: %v", name, err)
		}
		if !bytes.Equal(f.secret(name).Data[constants.SecretKeyCACert], want) {
			t.Errorf("%s stopped trusting the previous CA before it expired", name)
		}
	}
}

// The previous CA leaves the bundle once it has expired.
func TestExpiredPreviousCADropped(t *testing.T) {
	f, _ := newCertFixture(t, true, 3650*24*time.Hour)
	f.reconcile()
	cfg := certificates.DefaultCAConfig("old")
	cfg.Validity = time.Millisecond
	expired, err := certificates.GenerateCA(cfg)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	caSecret := f.secret("c-ca")
	caSecret.Data[constants.SecretKeyCAPrevious] = expired.CertificatePEM
	caSecret.Annotations = map[string]string{constants.AnnotationCARotatedAt: time.Now().UTC().Format(time.RFC3339)}
	if err := f.c.Update(f.ctx, caSecret); err != nil {
		t.Fatal(err)
	}

	f.reconcile()
	if _, ok := f.secret("c-ca").Data[constants.SecretKeyCAPrevious]; ok {
		t.Fatal("the expired previous CA is still kept")
	}
	current := f.secret("c-ca").Data[constants.SecretKeyCACert]
	if got := f.secret(constants.IndexerCertsName("c")).Data[constants.SecretKeyCACert]; !bytes.Equal(got, current) {
		t.Fatal("the indexer Secret still trusts the expired CA")
	}
}

// staleCAClient serves a fixed copy of the CA Secret, as the informer cache does until it
// sees the update the reconcile just made.
type staleCAClient struct {
	client.Client
	snapshot *corev1.Secret
}

func (c staleCAClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if s, ok := obj.(*corev1.Secret); ok && key.Name == c.snapshot.Name {
		c.snapshot.DeepCopyInto(s)
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// A CA renewed in a pass that reads the CA Secret back from a stale cache must still hold
// the leaves until the pods trust the new CA.
func TestCARotationWithStaleCache(t *testing.T) {
	f, oldCA := newCertFixture(t, false, 40*24*time.Hour)
	f.reconcile()
	before := f.leaf(constants.IndexerCertsName("c"))
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "c-indexer-0", Namespace: "ns",
			Labels: map[string]string{constants.LabelWazuhCluster: "c"}},
		Spec: corev1.PodSpec{Volumes: []corev1.Volume{{Name: "certs", VolumeSource: corev1.VolumeSource{
			Secret: &corev1.SecretVolumeSource{SecretName: constants.IndexerCertsName("c")}}}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, StartTime: &metav1.Time{Time: time.Now().Add(-time.Hour)}},
	}
	if err := f.c.Create(f.ctx, pod); err != nil {
		t.Fatal(err)
	}

	f.r.Client = staleCAClient{Client: f.c, snapshot: f.secret("c-ca")}
	f.cluster.Spec.TLS.CAMaintenance.AutoRestart = new(true)
	if res := f.reconcile(); !res.CARenewed {
		t.Fatal("the CA was not renewed")
	}
	newCAPEM := f.secret("c-ca").Data[constants.SecretKeyCACert]
	idx := f.secret(constants.IndexerCertsName("c"))
	if !f.leaf(constants.IndexerCertsName("c")).Equal(before) {
		t.Fatal("the indexer certificate was re-signed before the pods trust the new CA")
	}
	if !bytes.Equal(idx.Data[constants.SecretKeyCACert], joinPEM(newCAPEM, oldCA.CertificatePEM)) {
		t.Fatal("the indexer Secret does not trust both CAs")
	}
}
