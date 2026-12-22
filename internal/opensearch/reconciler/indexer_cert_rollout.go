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
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/metrics"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

const (
	// CertRolloutGracePeriod is how long a renewed node certificate is left to hot reload
	// before the pods still serving the previous one are rolled.
	CertRolloutGracePeriod = 5 * time.Minute

	servedCertProbeTimeout = 3 * time.Second

	certStaleReasonCA      = "ca-renewed"
	certStaleReasonServed  = "outdated-certificate-served"
	certStaleReasonStarted = "started-before-certificate"
)

// IndexerCertRollout is the indexer certificate the pods must run.
type IndexerCertRollout struct {
	// Hash of the indexer certs Secret, stamped on the pod template of a StatefulSet to roll.
	Hash string
	// Force rolls every indexer StatefulSet at once (the CA was just renewed).
	Force bool
}

// ServedCertProber returns the leaf certificate an indexer pod serves on its REST port.
type ServedCertProber interface {
	ServedCert(ctx context.Context, pod *corev1.Pod) (*x509.Certificate, error)
}

// tlsServedCertProber reads the certificate from a TLS handshake with the pod IP.
type tlsServedCertProber struct {
	port int32
}

func (p tlsServedCertProber) ServedCert(ctx context.Context, pod *corev1.Pod) (*x509.Certificate, error) {
	if pod.Status.PodIP == "" {
		return nil, fmt.Errorf("pod %s has no IP", pod.Name)
	}
	ctx, cancel := context.WithTimeout(ctx, servedCertProbeTimeout)
	defer cancel()

	// Captured during the handshake: a server requiring a client certificate fails it afterwards.
	var served *x509.Certificate
	dialer := tls.Dialer{Config: &tls.Config{
		InsecureSkipVerify: true, // only reads the served certificate, sends nothing
		MinVersion:         tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				served = cs.PeerCertificates[0]
			}
			return nil
		},
	}}
	addr := net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(int(p.port)))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if conn != nil {
		_ = conn.Close()
	}
	if served != nil {
		return served, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("pod %s served no certificate", pod.Name)
}

// podCertState is what is known of the certificate an indexer pod runs.
type podCertState struct {
	Name string
	// Served is the leaf the pod serves, nil when it could not be probed.
	Served *x509.Certificate
	// StartedAt is when the indexer container started, zero when unknown.
	StartedAt time.Time
}

// conclusive reports whether the pod's certificate could be judged at all.
func (p podCertState) conclusive() bool {
	return p.Served != nil || !p.StartedAt.IsZero()
}

// staleCertPod returns the first pod running an outdated certificate and why, or "" when none.
// A pod started before the CA is stale at once (the trust store is not hot reloaded); a node
// certificate gets CertRolloutGracePeriod to hot reload before the served leaf (or, for a pod
// that could not be probed, its start time) is held against it.
//
// leafSince and caSince are when the pods could first have picked up the leaf and the CA:
// their NotBefore, or later when the operator copied a user certificate into the Secret.
func staleCertPod(pods []podCertState, leaf *x509.Certificate, leafSince, caSince, now time.Time) (pod, reason string) {
	for _, p := range pods {
		if !caSince.IsZero() && !p.StartedAt.IsZero() && p.StartedAt.Before(caSince) {
			return p.Name, certStaleReasonCA
		}
	}
	if now.Sub(leafSince) < CertRolloutGracePeriod {
		return "", ""
	}
	for _, p := range pods {
		if p.Served != nil {
			if !p.Served.Equal(leaf) {
				return p.Name, certStaleReasonServed
			}
			continue
		}
		if !p.StartedAt.IsZero() && p.StartedAt.Before(leafSince) {
			return p.Name, certStaleReasonStarted
		}
	}
	return "", ""
}

// certRollState tracks the certificate rollout across the StatefulSets of one reconcile.
type certRollState struct {
	certs IndexerCertRollout
	// allowed is cleared once a StatefulSet is rolled or another one is still rolling out.
	allowed bool
}

// certHashForStatefulSet returns the cert-hash annotation the pod template of found must carry.
// The current value is kept (no rollout) unless the pods run an outdated certificate; a new
// StatefulSet gets none (its pods start on the current certificate).
func (r *IndexerReconciler) certHashForStatefulSet(ctx context.Context, cluster *wazuhv1.WazuhCluster, found *appsv1.StatefulSet, state *certRollState) string {
	if found == nil {
		return ""
	}
	current := found.Spec.Template.Annotations[constants.AnnotationCertHash]
	if state.certs.Hash == "" || state.certs.Hash == current || !state.allowed {
		return current
	}

	pod, reason := "", certStaleReasonCA
	if !state.certs.Force {
		pod, reason = r.staleCertPodOf(ctx, cluster.Name, found, state.certs.Hash)
		if pod == "" {
			return current
		}
	}

	logf.FromContext(ctx).Info("Indexer pods serve an outdated certificate, rolling "+found.Name,
		"statefulSet", found.Name, "pod", pod, "reason", reason)
	if r.Recorder != nil {
		r.Recorder.Eventf(cluster, corev1.EventTypeWarning, constants.EventReasonIndexerCertificateRollout,
			"Indexer pods serve an outdated certificate (%s, %s), rolling %s", reason, pod, found.Name)
	}
	certType := constants.CertTypeNode
	if reason == certStaleReasonCA {
		certType = constants.CertTypeCA
	}
	metrics.RecordRollingRestart(cluster.Name, cluster.Namespace, "indexer", certType, 0)
	state.allowed = false
	return state.certs.Hash
}

// staleCertPodOf returns the first pod of sts running an outdated certificate. Once every pod
// is seen running the current one, the verdict is cached until the Secret changes.
func (r *IndexerReconciler) staleCertPodOf(ctx context.Context, clusterName string, sts *appsv1.StatefulSet, secretHash string) (pod, reason string) {
	log := logf.FromContext(ctx)
	key := sts.Namespace + "/" + sts.Name
	if v, ok := r.certVerified.Load(key); ok && v == secretHash {
		return "", ""
	}

	leaf, leafSince, caSince, err := r.indexerSecretCerts(ctx, sts.Namespace, clusterName)
	if err != nil {
		log.V(1).Info("Cannot read the indexer certificates, skipping the certificate check", "error", err)
		return "", ""
	}
	pods, err := r.statefulSetPods(ctx, sts)
	if err != nil {
		log.V(1).Info("Cannot list indexer pods, skipping the certificate check", "statefulSet", sts.Name, "error", err)
		return "", ""
	}

	now := time.Now()
	probe := now.Sub(leafSince) >= CertRolloutGracePeriod
	states := r.podCertStates(ctx, pods, probe)
	pod, reason = staleCertPod(states, leaf, leafSince, caSince, now)
	if pod == "" && probe && allConclusive(states) {
		r.certVerified.Store(key, secretHash)
	}
	return pod, reason
}

// indexerSecretCerts returns the node leaf of the indexer certs Secret, and when the pods
// could first have picked up that leaf and the CA bundle: the latest NotBefore, or the time
// the operator copied a user certificate into the Secret when that is later.
func (r *IndexerReconciler) indexerSecretCerts(ctx context.Context, namespace, clusterName string) (leaf *x509.Certificate, leafSince, caSince time.Time, err error) {
	secret := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{Name: constants.IndexerCertsName(clusterName), Namespace: namespace}, secret); err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	leaves := parsePEMCertificates(secret.Data[constants.SecretKeyTLSCert])
	if len(leaves) == 0 {
		return nil, time.Time{}, time.Time{}, errors.New("no certificate under " + constants.SecretKeyTLSCert)
	}
	leaf = leaves[0]
	leafSince = laterOf(leaf.NotBefore, annotationTime(secret, constants.AnnotationCertsUpdatedAt))
	// Operator certificates keep the CA under ca.crt, user certificates under root-ca.pem.
	cas := parsePEMCertificates(secret.Data[constants.SecretKeyCACert])
	cas = append(cas, parsePEMCertificates(secret.Data[constants.SecretKeyRootCA])...)
	for _, ca := range cas {
		caSince = laterOf(caSince, ca.NotBefore)
	}
	caSince = laterOf(caSince, annotationTime(secret, constants.AnnotationCAUpdatedAt))
	return leaf, leafSince, caSince, nil
}

// annotationTime parses an RFC 3339 annotation of obj, zero when absent or invalid.
func annotationTime(obj client.Object, key string) time.Time {
	t, err := time.Parse(time.RFC3339, obj.GetAnnotations()[key])
	if err != nil {
		return time.Time{}
	}
	return t
}

// laterOf returns the later of a and b.
func laterOf(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// statefulSetPods lists the pods owned by sts.
func (r *IndexerReconciler) statefulSetPods(ctx context.Context, sts *appsv1.StatefulSet) ([]corev1.Pod, error) {
	if sts.Spec.Selector == nil {
		return nil, nil
	}
	list := &corev1.PodList{}
	if err := r.List(ctx, list, client.InNamespace(sts.Namespace), client.MatchingLabels(sts.Spec.Selector.MatchLabels)); err != nil {
		return nil, err
	}
	var owned []corev1.Pod
	for _, pod := range list.Items {
		for _, ref := range pod.OwnerReferences {
			if ref.Kind == "StatefulSet" && ref.Name == sts.Name {
				owned = append(owned, pod)
				break
			}
		}
	}
	return owned, nil
}

// podCertStates probes the ready pods (concurrently) when probe is set and records start times.
func (r *IndexerReconciler) podCertStates(ctx context.Context, pods []corev1.Pod, probe bool) []podCertState {
	prober := r.certProber
	if prober == nil {
		prober = tlsServedCertProber{port: constants.PortIndexerREST}
	}
	states := make([]podCertState, len(pods))
	var wg sync.WaitGroup
	for i := range pods {
		states[i] = podCertState{Name: pods[i].Name, StartedAt: containerStartTime(&pods[i])}
		if !probe || !podReady(&pods[i]) {
			continue
		}
		wg.Go(func() {
			served, err := prober.ServedCert(ctx, &pods[i])
			if err != nil {
				logf.FromContext(ctx).V(1).Info("Cannot read the certificate served by the indexer pod, using its start time",
					"pod", pods[i].Name, "error", err)
				return
			}
			states[i].Served = served
		})
	}
	wg.Wait()
	return states
}

// statefulSetRollingOut reports whether sts has a rollout in progress.
func statefulSetRollingOut(sts *appsv1.StatefulSet) bool {
	if sts.Status.ObservedGeneration < sts.Generation {
		return true
	}
	if sts.Status.UpdateRevision != "" && sts.Status.UpdateRevision != sts.Status.CurrentRevision {
		return true
	}
	return sts.Status.UpdatedReplicas < sts.Status.Replicas
}

// anyNodePoolRollingOut reports whether a nodePool StatefulSet of the cluster is rolling out:
// a certificate rollout then waits, so the pools roll one at a time.
func (r *IndexerReconciler) anyNodePoolRollingOut(ctx context.Context, cluster *wazuhv1.WazuhCluster) bool {
	for _, pool := range cluster.Spec.Indexer.NodePools {
		sts := &appsv1.StatefulSet{}
		key := types.NamespacedName{Name: constants.IndexerNodePoolName(cluster.Name, pool.Name), Namespace: cluster.Namespace}
		if err := r.Get(ctx, key, sts); err == nil && statefulSetRollingOut(sts) {
			return true
		}
	}
	return false
}

func allConclusive(states []podCertState) bool {
	for _, s := range states {
		if !s.conclusive() {
			return false
		}
	}
	return true
}

// containerStartTime returns when the indexer container (re)started, else when the pod started.
func containerStartTime(pod *corev1.Pod) time.Time {
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.Name == constants.ContainerNameOpenSearch && cs.State.Running != nil {
			return cs.State.Running.StartedAt.Time
		}
	}
	if pod.Status.StartTime != nil {
		return pod.Status.StartTime.Time
	}
	return time.Time{}
}

func podReady(pod *corev1.Pod) bool {
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func parsePEMCertificates(data []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return certs
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			certs = append(certs, cert)
		}
	}
}
