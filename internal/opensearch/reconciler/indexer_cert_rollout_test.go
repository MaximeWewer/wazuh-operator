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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
	"github.com/MaximeWewer/wazuh-operator/pkg/dns"
)

var certSerial atomic.Int64

// testCert returns a self-signed certificate issued at notBefore, and its PEM.
func testCert(t *testing.T, notBefore time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(certSerial.Add(1)),
		Subject:      pkix.Name{CommonName: "indexer"},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestStaleCertPod(t *testing.T) {
	now := time.Now()
	caNotBefore := now.Add(-30 * 24 * time.Hour)
	oldLeaf, _ := testCert(t, now.Add(-60*24*time.Hour))
	renewed, _ := testCert(t, now.Add(-time.Hour))
	fresh, _ := testCert(t, now.Add(-time.Minute))
	beforeRenewal := now.Add(-2 * time.Hour)
	afterRenewal := now.Add(-30 * time.Minute)

	tests := []struct {
		name       string
		pods       []podCertState
		leaf       *x509.Certificate
		ca         time.Time
		wantPod    string
		wantReason string
	}{
		{
			name: "served certificate matches",
			pods: []podCertState{{Name: "p0", Served: renewed, StartedAt: beforeRenewal}},
			leaf: renewed, ca: caNotBefore,
		},
		{
			name: "mismatch within the grace period",
			pods: []podCertState{{Name: "p0", Served: oldLeaf, StartedAt: beforeRenewal}},
			leaf: fresh, ca: caNotBefore,
		},
		{
			name: "mismatch after the grace period",
			pods: []podCertState{
				{Name: "p0", Served: renewed, StartedAt: beforeRenewal},
				{Name: "p1", Served: oldLeaf, StartedAt: beforeRenewal},
			},
			leaf: renewed, ca: caNotBefore, wantPod: "p1", wantReason: certStaleReasonServed,
		},
		{
			name: "not probed, started before the certificate",
			pods: []podCertState{{Name: "p0", StartedAt: beforeRenewal}},
			leaf: renewed, ca: caNotBefore, wantPod: "p0", wantReason: certStaleReasonStarted,
		},
		{
			name: "not probed, started after the certificate",
			pods: []podCertState{{Name: "p0", StartedAt: afterRenewal}},
			leaf: renewed, ca: caNotBefore,
		},
		{
			name: "not probed, start time unknown",
			pods: []podCertState{{Name: "p0"}},
			leaf: renewed, ca: caNotBefore,
		},
		{
			name: "started before the CA, even within the grace period",
			pods: []podCertState{{Name: "p0", Served: fresh, StartedAt: now.Add(-time.Hour)}},
			leaf: fresh, ca: now.Add(-2 * time.Minute), wantPod: "p0", wantReason: certStaleReasonCA,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pod, reason := staleCertPod(tt.pods, tt.leaf, tt.leaf.NotBefore, tt.ca, now)
			if pod != tt.wantPod || reason != tt.wantReason {
				t.Errorf("staleCertPod() = (%q, %q), want (%q, %q)", pod, reason, tt.wantPod, tt.wantReason)
			}
		})
	}
}

// fakeProber serves a certificate per pod; a pod it does not know cannot be dialed.
type fakeProber struct {
	served map[string]*x509.Certificate
	calls  atomic.Int32
}

func (f *fakeProber) ServedCert(_ context.Context, pod *corev1.Pod) (*x509.Certificate, error) {
	f.calls.Add(1)
	if c, ok := f.served[pod.Name]; ok {
		return c, nil
	}
	return nil, errors.New("connection refused")
}

// certRolloutEnv is a cluster whose indexer certs Secret holds a leaf renewed an hour ago.
type certRolloutEnv struct {
	r       *IndexerReconciler
	c       client.Client
	cluster *wazuhv1.WazuhCluster
	oldLeaf *x509.Certificate
	leaf    *x509.Certificate
	prober  *fakeProber
}

func newCertRolloutEnv(t *testing.T, cluster *wazuhv1.WazuhCluster, leafAge time.Duration) *certRolloutEnv {
	t.Helper()
	if err := dns.InitializeWithDomain("cluster.local"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, caPEM := testCert(t, now.Add(-365*24*time.Hour))
	oldLeaf, _ := testCert(t, now.Add(-60*24*time.Hour))
	leaf, leafPEM := testCert(t, now.Add(-leafAge))
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: constants.IndexerCertsName(cluster.Name), Namespace: cluster.Namespace},
		Data:       map[string][]byte{constants.SecretKeyTLSCert: leafPEM, constants.SecretKeyCACert: caPEM},
	}
	scheme := runtime.NewScheme()
	_ = wazuhv1.AddToScheme(scheme)
	_ = appsv1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster, secret).
		WithStatusSubresource(&appsv1.StatefulSet{}).Build()
	r := NewIndexerReconciler(c, scheme)
	prober := &fakeProber{served: map[string]*x509.Certificate{}}
	r.certProber = prober
	return &certRolloutEnv{r: r, c: c, cluster: cluster, oldLeaf: oldLeaf, leaf: leaf, prober: prober}
}

// addPods creates ready pods for sts, started two hours ago, serving served (nil: not dialable).
func (e *certRolloutEnv) addPods(t *testing.T, stsName string, served *x509.Certificate) {
	t.Helper()
	sts := e.sts(t, stsName)
	started := metav1.NewTime(time.Now().Add(-2 * time.Hour))
	for i := range *sts.Spec.Replicas {
		name := fmt.Sprintf("%s-%d", stsName, i)
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: name, Namespace: sts.Namespace, Labels: sts.Spec.Selector.MatchLabels,
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "StatefulSet", Name: stsName, UID: "uid"}},
			},
			Status: corev1.PodStatus{
				PodIP:      "10.0.0.1",
				StartTime:  &started,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: constants.ContainerNameOpenSearch, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: started}},
				}},
			},
		}
		if err := e.c.Create(context.Background(), pod); err != nil {
			t.Fatal(err)
		}
		if served != nil {
			e.prober.served[name] = served
		}
	}
}

func (e *certRolloutEnv) sts(t *testing.T, name string) *appsv1.StatefulSet {
	t.Helper()
	sts := &appsv1.StatefulSet{}
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: name, Namespace: e.cluster.Namespace}, sts); err != nil {
		t.Fatal(err)
	}
	return sts
}

func (e *certRolloutEnv) certHash(t *testing.T, stsName string) string {
	t.Helper()
	return e.sts(t, stsName).Spec.Template.Annotations[constants.AnnotationCertHash]
}

func (e *certRolloutEnv) setCertHash(t *testing.T, stsName, hash string) {
	t.Helper()
	sts := e.sts(t, stsName)
	sts.Spec.Template.Annotations[constants.AnnotationCertHash] = hash
	if err := e.c.Update(context.Background(), sts); err != nil {
		t.Fatal(err)
	}
}

func simpleCertCluster() *wazuhv1.WazuhCluster {
	return &wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns"},
		Spec: wazuhv1.WazuhClusterSpec{
			Version: "4.14.0",
			Indexer: &wazuhv1.WazuhIndexerClusterSpec{Replicas: 3},
		},
	}
}

// simpleReconcile reconciles the simple-mode StatefulSet and returns the pending rollout reason.
func (e *certRolloutEnv) simpleReconcile(t *testing.T, certs IndexerCertRollout) string {
	t.Helper()
	pending, err := e.r.reconcileStatefulSetNonBlocking(context.Background(), e.cluster, certs)
	if err != nil {
		t.Fatal(err)
	}
	if pending == nil {
		return ""
	}
	return pending.Reason
}

func TestSimpleModeCertRollout(t *testing.T) {
	stsName := constants.IndexerName("c")
	tests := []struct {
		name      string
		leafAge   time.Duration
		current   string // cert-hash annotation already on the StatefulSet
		served    func(e *certRolloutEnv) *x509.Certificate
		force     bool
		wantHash  string
		wantRoll  bool
		wantProbe bool
	}{
		{
			name: "pods serve the previous certificate after the grace period", leafAge: time.Hour,
			served:   func(e *certRolloutEnv) *x509.Certificate { return e.oldLeaf },
			wantHash: "new", wantRoll: true, wantProbe: true,
		},
		{
			name: "operator upgrade, pods serve the current certificate", leafAge: time.Hour,
			served:    func(e *certRolloutEnv) *x509.Certificate { return e.leaf },
			wantHash:  "",
			wantProbe: true,
		},
		{
			name: "annotation kept when pods serve the current certificate", leafAge: time.Hour, current: "old",
			served:    func(e *certRolloutEnv) *x509.Certificate { return e.leaf },
			wantHash:  "old",
			wantProbe: true,
		},
		{
			name: "renewal within the grace period", leafAge: time.Minute,
			served:   func(e *certRolloutEnv) *x509.Certificate { return e.oldLeaf },
			wantHash: "",
		},
		{
			name: "pods not dialable, started before the certificate", leafAge: time.Hour,
			served:   func(*certRolloutEnv) *x509.Certificate { return nil },
			wantHash: "new", wantRoll: true, wantProbe: true,
		},
		{
			name: "CA renewed", leafAge: time.Minute, force: true,
			served:   func(e *certRolloutEnv) *x509.Certificate { return e.leaf },
			wantHash: "new", wantRoll: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newCertRolloutEnv(t, simpleCertCluster(), tt.leafAge)
			if reason := e.simpleReconcile(t, IndexerCertRollout{}); reason != "initial-creation" {
				t.Fatalf("first reconcile: reason %q", reason)
			}
			if tt.current != "" {
				e.setCertHash(t, stsName, tt.current)
			}
			e.addPods(t, stsName, tt.served(e))

			reason := e.simpleReconcile(t, IndexerCertRollout{Hash: "new", Force: tt.force})
			if got := e.certHash(t, stsName); got != tt.wantHash {
				t.Errorf("cert hash = %q, want %q", got, tt.wantHash)
			}
			if rolled := strings.Contains(reason, "certificate-renewal"); rolled != tt.wantRoll {
				t.Errorf("rollout reason %q, want a certificate rollout: %v", reason, tt.wantRoll)
			}
			if probed := e.prober.calls.Load() > 0; probed != tt.wantProbe {
				t.Errorf("pods probed: %v, want %v", probed, tt.wantProbe)
			}
		})
	}
}

// TestSimpleModeCertVerifiedIsCached asserts pods seen serving the current certificate are not
// probed again, and the StatefulSet is left alone, until the Secret changes.
func TestSimpleModeCertVerifiedIsCached(t *testing.T) {
	stsName := constants.IndexerName("c")
	e := newCertRolloutEnv(t, simpleCertCluster(), time.Hour)
	e.simpleReconcile(t, IndexerCertRollout{})
	e.addPods(t, stsName, e.leaf)

	for range 3 {
		if reason := e.simpleReconcile(t, IndexerCertRollout{Hash: "new"}); reason != "" {
			t.Fatalf("unexpected update %q", reason)
		}
	}
	if calls := e.prober.calls.Load(); calls != 3 {
		t.Errorf("probes = %d, want 3 (one per pod, then cached)", calls)
	}
	if got := e.certHash(t, stsName); got != "" {
		t.Errorf("cert hash = %q, want none", got)
	}
}

func nodePoolsCertCluster() *wazuhv1.WazuhCluster {
	roles := []wazuhv1.IndexerNodeRole{wazuhv1.IndexerNodeRoleClusterManager, wazuhv1.IndexerNodeRoleData}
	return &wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns"},
		Spec: wazuhv1.WazuhClusterSpec{
			Version: "4.14.0",
			Indexer: &wazuhv1.WazuhIndexerClusterSpec{NodePools: []wazuhv1.IndexerNodePoolSpec{
				{Name: "hot", Replicas: 3, Roles: roles},
				{Name: "warm", Replicas: 2, Roles: []wazuhv1.IndexerNodeRole{wazuhv1.IndexerNodeRoleData}},
			}},
		},
	}
}

// TestNodePoolCertRollout asserts every nodePool StatefulSet whose pods serve an outdated
// certificate gets the Secret's hash, one pool at a time.
func TestNodePoolCertRollout(t *testing.T) {
	ctx := context.Background()
	e := newCertRolloutEnv(t, nodePoolsCertCluster(), time.Hour)
	hot, warm := constants.IndexerNodePoolName("c", "hot"), constants.IndexerNodePoolName("c", "warm")
	if err := e.r.reconcileAdvancedMode(ctx, e.cluster, IndexerCertRollout{}); err != nil {
		t.Fatal(err)
	}
	e.addPods(t, hot, e.oldLeaf)
	e.addPods(t, warm, e.oldLeaf)

	certs := IndexerCertRollout{Hash: "new"}
	if err := e.r.reconcileAdvancedMode(ctx, e.cluster, certs); err != nil {
		t.Fatal(err)
	}
	if got := e.certHash(t, hot); got != "new" {
		t.Fatalf("hot cert hash = %q, want new", got)
	}
	if got := e.certHash(t, warm); got != "" {
		t.Fatalf("warm rolled with hot: cert hash %q", got)
	}

	// hot is still rolling out: warm waits.
	sts := e.sts(t, hot)
	sts.Status.CurrentRevision, sts.Status.UpdateRevision = "a", "b"
	if err := e.c.Status().Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
	if err := e.r.reconcileAdvancedMode(ctx, e.cluster, certs); err != nil {
		t.Fatal(err)
	}
	if got := e.certHash(t, warm); got != "" {
		t.Fatalf("warm rolled while hot rolls out: cert hash %q", got)
	}

	// hot done: warm rolls, hot keeps its hash.
	sts = e.sts(t, hot)
	sts.Status.CurrentRevision = "b"
	if err := e.c.Status().Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
	if err := e.r.reconcileAdvancedMode(ctx, e.cluster, certs); err != nil {
		t.Fatal(err)
	}
	if got := e.certHash(t, warm); got != "new" {
		t.Errorf("warm cert hash = %q, want new", got)
	}
	if got := e.certHash(t, hot); got != "new" {
		t.Errorf("hot cert hash = %q, want new", got)
	}
}

// TestNodePoolCertHashPreserved asserts healthy pools are neither rolled nor stripped of the
// cert-hash annotation an earlier rollout left.
func TestNodePoolCertHashPreserved(t *testing.T) {
	ctx := context.Background()
	e := newCertRolloutEnv(t, nodePoolsCertCluster(), time.Hour)
	hot, warm := constants.IndexerNodePoolName("c", "hot"), constants.IndexerNodePoolName("c", "warm")
	if err := e.r.reconcileAdvancedMode(ctx, e.cluster, IndexerCertRollout{}); err != nil {
		t.Fatal(err)
	}
	e.setCertHash(t, hot, "old")
	e.addPods(t, hot, e.leaf)
	e.addPods(t, warm, e.leaf)
	hotVersion, warmVersion := e.sts(t, hot).ResourceVersion, e.sts(t, warm).ResourceVersion

	for _, certs := range []IndexerCertRollout{{Hash: "new"}, {}} {
		if err := e.r.reconcileAdvancedMode(ctx, e.cluster, certs); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.certHash(t, hot); got != "old" {
		t.Errorf("hot cert hash = %q, want old", got)
	}
	if got := e.certHash(t, warm); got != "" {
		t.Errorf("warm cert hash = %q, want none", got)
	}
	if e.sts(t, hot).ResourceVersion != hotVersion || e.sts(t, warm).ResourceVersion != warmVersion {
		t.Error("healthy nodePool StatefulSets were updated")
	}
}

func TestTLSServedCertProber(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	portNum, _ := strconv.Atoi(port)
	prober := tlsServedCertProber{port: int32(portNum)}

	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p0"}, Status: corev1.PodStatus{PodIP: host}}
	served, err := prober.ServedCert(context.Background(), pod)
	if err != nil {
		t.Fatal(err)
	}
	if !served.Equal(srv.Certificate()) {
		t.Error("served certificate differs from the server's")
	}

	if _, err := prober.ServedCert(context.Background(), &corev1.Pod{}); err == nil {
		t.Error("a pod without IP was probed")
	}
}

func TestStatefulSetRollingOut(t *testing.T) {
	tests := []struct {
		name   string
		status appsv1.StatefulSetStatus
		gen    int64
		want   bool
	}{
		{name: "settled", status: appsv1.StatefulSetStatus{ObservedGeneration: 2, CurrentRevision: "a", UpdateRevision: "a", Replicas: 3, UpdatedReplicas: 3}, gen: 2},
		{name: "generation not observed", status: appsv1.StatefulSetStatus{ObservedGeneration: 1}, gen: 2, want: true},
		{name: "revisions differ", status: appsv1.StatefulSetStatus{CurrentRevision: "a", UpdateRevision: "b"}, want: true},
		{name: "pods not updated", status: appsv1.StatefulSetStatus{Replicas: 3, UpdatedReplicas: 2}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Generation: tt.gen}, Status: tt.status}
			if got := statefulSetRollingOut(sts); got != tt.want {
				t.Errorf("statefulSetRollingOut() = %v, want %v", got, tt.want)
			}
		})
	}
}

// A user certificate issued long before its upload gets the grace period from the upload,
// and a user CA uploaded under root-ca.pem rolls the pods started before it.
func TestIndexerSecretCertsUserUpload(t *testing.T) {
	now := time.Now()
	uploaded := now.Add(-time.Minute).UTC().Truncate(time.Second)
	leaf, leafPEM := testCert(t, now.Add(-30*24*time.Hour))
	_, caPEM := testCert(t, now.Add(-365*24*time.Hour))
	oldLeaf, _ := testCert(t, now.Add(-60*24*time.Hour))

	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: constants.IndexerCertsName("c"), Namespace: "ns",
			Annotations: map[string]string{
				constants.AnnotationCertsUpdatedAt: uploaded.Format(time.RFC3339),
				constants.AnnotationCAUpdatedAt:    uploaded.Format(time.RFC3339),
			},
		},
		Data: map[string][]byte{constants.SecretKeyTLSCert: leafPEM, constants.SecretKeyRootCA: caPEM},
	}
	r := &IndexerReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret).Build()}

	got, leafSince, caSince, err := r.indexerSecretCerts(context.Background(), "ns", "c")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(leaf) || !leafSince.Equal(uploaded) || !caSince.Equal(uploaded) {
		t.Fatalf("leafSince = %v, caSince = %v, want both %v", leafSince, caSince, uploaded)
	}

	// The pod still serves the previous certificate, but the upload is a minute old:
	// hot reload still has time.
	serving := []podCertState{{Name: "p-0", Served: oldLeaf, StartedAt: uploaded.Add(time.Second)}}
	if pod, _ := staleCertPod(serving, leaf, leafSince, time.Time{}, now); pod != "" {
		t.Fatalf("rolled %s within the grace period after the upload", pod)
	}
	// A pod started before the new user CA must restart to trust it.
	started := []podCertState{{Name: "p-0", StartedAt: uploaded.Add(-time.Hour)}}
	if pod, reason := staleCertPod(started, leaf, leafSince, caSince, now); pod != "p-0" || reason != certStaleReasonCA {
		t.Fatalf("staleCertPod() = (%q, %q), want (p-0, %q)", pod, reason, certStaleReasonCA)
	}
}
