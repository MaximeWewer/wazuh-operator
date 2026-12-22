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
	"encoding/pem"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/certificates"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// A CA rotation runs in two steps, so that no pod ever meets a certificate it does not trust:
//
//  1. The new CA replaces the old one in the CA Secret, which keeps the old certificate under
//     ca-previous.crt. Every leaf Secret gets both CAs in ca.crt, and the pods restart with
//     that bundle while they still serve leaves signed by the old CA.
//  2. Once every pod runs with the bundle, the leaves the old CA signed are re-issued with
//     the new one.
//
// The old CA leaves the bundle once it has expired, in a maintenance window when some are set.
const (
	// caRotationMaxWait bounds the wait for the pods to restart with the CA bundle: a pod that
	// never restarts must not keep the leaves on a CA that is about to expire.
	caRotationMaxWait = 24 * time.Hour
	// caRotationExpiryMargin re-signs the leaves regardless of the pods once the previous CA
	// is this close to its expiry.
	caRotationExpiryMargin = 7 * 24 * time.Hour
	// leafExtendMargin: a renewal that cannot push NotAfter later than this before the CA
	// expiry would issue the same capped certificate again on every reconcile.
	leafExtendMargin = time.Hour
)

// caBundle is the CA the leaves are issued with, and the trust bundle written next to them.
type caBundle struct {
	*certificates.CAResult
	// trustPEM goes to ca.crt of every leaf Secret: the current CA, then the previous one
	// while it is kept.
	trustPEM []byte
	// resignLeaves allows re-issuing the leaves another CA signed: the pods trust the current CA.
	resignLeaves bool
}

// needsRenewal reports whether a leaf must be issued again: it was signed by another CA and
// the pods are ready for the current one, or it is due and a new one would last longer.
func (b *caBundle) needsRenewal(due bool, leaf *x509.Certificate) bool {
	if b.resignLeaves && leaf.CheckSignatureFrom(b.Certificate) != nil {
		return true
	}
	return due && leaf.NotAfter.Before(b.Certificate.NotAfter.Add(-leafExtendMargin))
}

// refreshTrust writes the current trust bundle into a leaf Secret that is otherwise up to date.
func (r *CertificateReconciler) refreshTrust(ctx context.Context, secret *corev1.Secret, b *caBundle) error {
	if bytes.Equal(secret.Data[constants.SecretKeyCACert], b.trustPEM) {
		return nil
	}
	logf.FromContext(ctx).Info("Updating the CA bundle of a certificate Secret", "secret", secret.Name)
	secret.Data[constants.SecretKeyCACert] = b.trustPEM
	return r.Update(ctx, secret)
}

// loadCABundle reads the CA Secret written by reconcileCA and works out the trust bundle and
// whether the leaves may move to the current CA.
func (r *CertificateReconciler) loadCABundle(ctx context.Context, cluster *wazuhv1.WazuhCluster, ca *certificates.CAResult) (*caBundle, error) {
	b := &caBundle{CAResult: ca, trustPEM: ca.CertificatePEM, resignLeaves: true}
	secret := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{Name: cluster.Name + "-ca", Namespace: cluster.Namespace}, secret); err != nil {
		return nil, fmt.Errorf("failed to read CA secret: %w", err)
	}
	// A CA renewed in this pass is not in the cached Secret yet: what the cache holds is the
	// CA the pods trust, so it becomes the previous one and the leaves wait for the restart.
	if cached := secret.Data[constants.SecretKeyCACert]; len(cached) > 0 {
		if old := firstCertificate(cached); old != nil && !old.Equal(ca.Certificate) {
			b.trustPEM = joinPEM(ca.CertificatePEM, cached)
			b.resignLeaves = false
			logf.FromContext(ctx).Info("CA renewed in this pass: the certificates are re-signed once the pods trust it")
			return b, nil
		}
	}
	prevPEM := secret.Data[constants.SecretKeyCAPrevious]
	if len(prevPEM) == 0 {
		return b, nil
	}
	prev := firstCertificate(prevPEM)
	now := time.Now()
	if prev == nil || (now.After(prev.NotAfter) && r.caMaintenanceAllowed(cluster)) {
		logf.FromContext(ctx).Info("Removing the previous CA from the trust bundle", "secret", secret.Name)
		delete(secret.Data, constants.SecretKeyCAPrevious)
		delete(secret.Annotations, constants.AnnotationCARotatedAt)
		if err := r.Update(ctx, secret); err != nil {
			return nil, fmt.Errorf("failed to drop the previous CA: %w", err)
		}
		return b, nil
	}
	b.trustPEM = joinPEM(ca.CertificatePEM, prevPEM)

	// Without a rotation date there is nothing to wait for.
	rotatedAt := rotationTime(secret)
	if rotatedAt.IsZero() || now.Sub(rotatedAt) >= caRotationMaxWait || prev.NotAfter.Sub(now) <= caRotationExpiryMargin {
		return b, nil
	}
	ready, err := r.podsTrustSince(ctx, cluster, rotatedAt)
	if err != nil {
		return nil, err
	}
	b.resignLeaves = ready
	if !ready {
		logf.FromContext(ctx).Info("Waiting for the pods to restart with the CA bundle before re-signing the certificates",
			"rotatedAt", rotatedAt)
	}
	return b, nil
}

// rotationTime returns when the CA of secret was last rotated, zero when unknown.
func rotationTime(secret *corev1.Secret) time.Time {
	t, err := time.Parse(time.RFC3339, secret.Annotations[constants.AnnotationCARotatedAt])
	if err != nil {
		return time.Time{}
	}
	return t
}

// caMaintenanceAllowed reports whether a change that restarts the pods may happen now: no
// maintenance window is set, or one is open.
func (r *CertificateReconciler) caMaintenanceAllowed(cluster *wazuhv1.WazuhCluster) bool {
	// A far expiry keeps checkCAMaintenanceWindow from forcing anything.
	return r.checkCAMaintenanceWindow(cluster, time.Now().AddDate(100, 0, 0)).AllowRenewal
}

// certSecretNames are the leaf Secrets the pods of a cluster mount.
func certSecretNames(clusterName string) map[string]bool {
	return map[string]bool{
		constants.IndexerCertsName(clusterName):       true,
		constants.ManagerMasterCertsName(clusterName): true,
		constants.ManagerWorkerCertsName(clusterName): true,
		constants.DashboardCertsName(clusterName):     true,
		constants.FilebeatCertsName(clusterName):      true,
		constants.AdminCertsName(clusterName):         true,
	}
}

// podsTrustSince reports whether every running pod of the cluster that mounts a certificate
// Secret started after since, so it loaded the CA bundle written then.
func (r *CertificateReconciler) podsTrustSince(ctx context.Context, cluster *wazuhv1.WazuhCluster, since time.Time) (bool, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(cluster.Namespace),
		client.MatchingLabels{constants.LabelWazuhCluster: cluster.Name}); err != nil {
		return false, fmt.Errorf("failed to list pods: %w", err)
	}
	names := certSecretNames(cluster.Name)
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil || !mountsSecret(pod, names) {
			continue
		}
		if pod.Status.StartTime == nil || pod.Status.StartTime.Time.Before(since) {
			return false, nil
		}
	}
	return true, nil
}

// mountsSecret reports whether pod mounts one of the named Secrets.
func mountsSecret(pod *corev1.Pod, names map[string]bool) bool {
	for _, v := range pod.Spec.Volumes {
		if v.Secret != nil && names[v.Secret.SecretName] {
			return true
		}
		if v.Projected == nil {
			continue
		}
		for _, src := range v.Projected.Sources {
			if src.Secret != nil && names[src.Secret.Name] {
				return true
			}
		}
	}
	return false
}

// firstCertificate parses the first certificate of a PEM bundle, nil when there is none.
func firstCertificate(data []byte) *x509.Certificate {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			return cert
		}
	}
}

// joinPEM concatenates PEM documents, each ending with a newline.
func joinPEM(docs ...[]byte) []byte {
	var out []byte
	for _, d := range docs {
		out = append(out, d...)
		if len(d) > 0 && d[len(d)-1] != '\n' {
			out = append(out, '\n')
		}
	}
	return out
}
