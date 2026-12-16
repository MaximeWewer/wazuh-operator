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

package controllers

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/patch"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
	"github.com/MaximeWewer/wazuh-operator/pkg/versions"
)

// Phases and condition of a WazuhClusterV5.
const (
	PhaseV5Pending     = "Pending"
	PhaseV5Progressing = "Progressing"
	PhaseV5Ready       = "Ready"
	PhaseV5Failed      = "Failed"

	ConditionV5Ready = "Ready"

	ReasonV5NameConflict       = "NameConflict"
	ReasonV5CredentialsInvalid = "CredentialsInvalid"
	ReasonV5ReconcileError     = "ReconcileError"
	ReasonV5Progressing        = "Progressing"
	ReasonV5Ready              = "Ready"

	v5RequeueWhileProgressing = 20 * time.Second
)

// WazuhClusterV5Reconciler deploys Wazuh 5 clusters. It shares no builder with the
// WazuhCluster (Wazuh 4) controller.
type WazuhClusterV5Reconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder
}

// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhclusterv5s,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhclusterv5s/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhclusterv5s/finalizers,verbs=update

// Reconcile brings the indexer and dashboard of a WazuhClusterV5 to the spec.
func (r *WazuhClusterV5Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	cluster := &wazuhv1alpha1.WazuhClusterV5{}
	if err := r.Get(ctx, req.NamespacedName, cluster); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !cluster.DeletionTimestamp.IsZero() {
		// Every object but the passwords and the PVCs is owned and garbage collected.
		return ctrl.Result{}, nil
	}

	if _, err := versions.GetWazuh5VersionInfo(cluster.Spec.Version); err != nil {
		return r.fail(ctx, cluster, ReasonUnsupportedVersion, err.Error())
	}
	if conflict, err := r.nameConflict(ctx, cluster); err != nil {
		return ctrl.Result{}, err
	} else if conflict != "" {
		return r.fail(ctx, cluster, ReasonV5NameConflict, conflict)
	}

	passwords, err := r.passwords(ctx, cluster)
	if err != nil {
		if apierrors.IsNotFound(err) || isCredentialsError(err) {
			return r.fail(ctx, cluster, ReasonV5CredentialsInvalid, err.Error())
		}
		return ctrl.Result{}, err
	}

	if err := r.reconcileObjects(ctx, cluster, passwords); err != nil {
		if apierrors.IsConflict(err) {
			// An object changed since it was read: read it again.
			return ctrl.Result{Requeue: true}, nil
		}
		logger.Error(err, "reconcile Wazuh 5 objects")
		r.setStatus(ctx, cluster, PhaseV5Failed, metav1.ConditionFalse, ReasonV5ReconcileError, err.Error())
		return ctrl.Result{}, err
	}

	ready, err := r.updateReadiness(ctx, cluster)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !ready {
		return ctrl.Result{RequeueAfter: v5RequeueWhileProgressing}, nil
	}
	return ctrl.Result{}, nil
}

// nameConflict reports a WazuhCluster of the same name in the namespace: both kinds
// derive their object names from the cluster name.
func (r *WazuhClusterV5Reconciler) nameConflict(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) (string, error) {
	v4 := &wazuhv1.WazuhCluster{}
	err := r.Get(ctx, client.ObjectKeyFromObject(c), v4)
	if apierrors.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("a WazuhCluster named %q already exists in namespace %q: rename one of them", c.Name, c.Namespace), nil
}

type credentialsError struct{ msg string }

func (e *credentialsError) Error() string { return e.msg }

func isCredentialsError(err error) bool {
	var ce *credentialsError
	return errors.As(err, &ce)
}

// passwords returns the deployment passwords: from the user's Secret, or from the
// generated one. The generated Secret is not owned by the cluster: the indexer volumes
// keep the password hashes after the cluster is deleted, and a cluster recreated with
// the same name must find the same passwords.
func (r *WazuhClusterV5Reconciler) passwords(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) (map[string][]byte, error) {
	if name := c.Spec.CredentialsSecretName; name != "" {
		s := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: name}, s); err != nil {
			return nil, fmt.Errorf("credentials secret %q: %w", name, err)
		}
		for _, k := range wazuh5.AllPasswordKeys {
			if err := wazuh5.ValidatePassword(string(s.Data[k])); err != nil {
				return nil, &credentialsError{fmt.Sprintf("credentials secret %q: %s %v", name, k, err)}
			}
		}
		return s.Data, nil
	}

	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: wazuh5.NamesFor(c.Name).Credentials(), Namespace: c.Namespace}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, s, func() error {
		data, _, err := wazuh5.FillPasswords(s.Data)
		if err != nil {
			return err
		}
		s.Data = data
		if s.Labels == nil {
			s.Labels = map[string]string{}
		}
		maps.Copy(s.Labels, wazuh5.Labels(c.Name, "credentials", c.Spec.Version))
		return nil
	}); err != nil {
		return nil, fmt.Errorf("credentials secret: %w", err)
	}
	return s.Data, nil
}

func (r *WazuhClusterV5Reconciler) reconcileObjects(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, passwords map[string][]byte) error {
	n := wazuh5.NamesFor(c.Name)

	// Credentials files, one per component, with only its own passwords.
	for name, keys := range map[string][]string{
		n.IndexerCredentials():   wazuh5.IndexerPasswordKeys,
		n.DashboardCredentials(): wazuh5.DashboardPasswordKeys,
	} {
		file, err := wazuh5.CredentialsFile(passwords, keys)
		if err != nil {
			return err
		}
		if err := r.applySecret(ctx, c, name, "credentials", func(map[string][]byte) (map[string][]byte, error) {
			return map[string][]byte{wazuh5.CredentialsFileKey: file}, nil
		}); err != nil {
			return err
		}
	}

	// Certificates.
	caSecret := &corev1.Secret{}
	caData := map[string][]byte{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: n.CA()}, caSecret); err == nil {
		caData = caSecret.Data
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	ca, caData, _, err := wazuh5.EnsureCA(c.Name, caData)
	if err != nil {
		return err
	}
	if err := r.applySecret(ctx, c, n.CA(), "ca", func(map[string][]byte) (map[string][]byte, error) { return caData, nil }); err != nil {
		return err
	}
	var indexerCerts, dashboardCerts map[string][]byte
	if err := r.applySecret(ctx, c, n.IndexerCerts(), wazuh5.ComponentIndexer, func(cur map[string][]byte) (map[string][]byte, error) {
		d, _, err := wazuh5.IndexerCertData(ca, n, c.Namespace, cur)
		indexerCerts = d
		return d, err
	}); err != nil {
		return err
	}
	if err := r.applySecret(ctx, c, n.DashboardCerts(), wazuh5.ComponentDashboard, func(cur map[string][]byte) (map[string][]byte, error) {
		d, _, err := wazuh5.DashboardCertData(ca, n, c.Namespace, cur)
		dashboardCerts = d
		return d, err
	}); err != nil {
		return err
	}

	// Indexer.
	for _, svc := range []*corev1.Service{wazuh5.BuildIndexerHeadlessService(c), wazuh5.BuildIndexerService(c)} {
		if err := r.applyService(ctx, c, svc); err != nil {
			return err
		}
	}
	exporterURL := ""
	if c.Spec.Monitoring != nil && c.Spec.Monitoring.IndexerExporter {
		info, err := versions.GetWazuh5VersionInfo(c.Spec.Version)
		if err != nil {
			return err
		}
		exporterURL = fmt.Sprintf("https://github.com/opensearch-project/opensearch-prometheus-exporter/releases/download/%[1]s/prometheus-exporter-%[1]s.zip",
			info.PrometheusExporterPluginVersion)
	}
	sts := wazuh5.BuildIndexerStatefulSet(wazuh5.IndexerParams{
		Cluster: c, CertHash: patch.ComputeSecretHash(indexerCerts), ExporterURL: exporterURL,
	})
	if err := r.applyStatefulSet(ctx, c, sts); err != nil {
		return err
	}

	// Dashboard.
	if err := r.applyService(ctx, c, wazuh5.BuildDashboardService(c)); err != nil {
		return err
	}
	return r.applyDeployment(ctx, c, wazuh5.BuildDashboardDeployment(c, patch.ComputeSecretHash(dashboardCerts)))
}

// applySecret creates or updates an owned Secret whose data is computed from its
// current data.
func (r *WazuhClusterV5Reconciler) applySecret(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, name, component string,
	data func(map[string][]byte) (map[string][]byte, error)) error {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, s, func() error {
		d, err := data(s.Data)
		if err != nil {
			return err
		}
		s.Data = d
		s.Type = corev1.SecretTypeOpaque
		s.Labels = wazuh5.Labels(c.Name, component, c.Spec.Version)
		return controllerutil.SetControllerReference(c, s, r.Scheme)
	})
	if err != nil {
		return fmt.Errorf("secret %s: %w", name, err)
	}
	return nil
}

func (r *WazuhClusterV5Reconciler) applyService(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, desired *corev1.Service) error {
	s := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: desired.Name, Namespace: desired.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, s, func() error {
		s.Labels = desired.Labels
		if desired.Annotations != nil {
			s.Annotations = desired.Annotations
		}
		// Keep the fields the API server allocates (clusterIP, node ports).
		s.Spec.Type = desired.Spec.Type
		s.Spec.Selector = desired.Spec.Selector
		s.Spec.PublishNotReadyAddresses = desired.Spec.PublishNotReadyAddresses
		s.Spec.LoadBalancerIP = desired.Spec.LoadBalancerIP
		if s.CreationTimestamp.IsZero() {
			s.Spec.ClusterIP = desired.Spec.ClusterIP
		}
		s.Spec.Ports = mergeServicePorts(s.Spec.Ports, desired.Spec.Ports)
		return controllerutil.SetControllerReference(c, s, r.Scheme)
	})
	if err != nil {
		return fmt.Errorf("service %s: %w", desired.Name, err)
	}
	return nil
}

// mergeServicePorts takes the desired ports and keeps the node ports already allocated.
func mergeServicePorts(current, desired []corev1.ServicePort) []corev1.ServicePort {
	out := make([]corev1.ServicePort, len(desired))
	copy(out, desired)
	for i := range out {
		for _, p := range current {
			if p.Name == out[i].Name && out[i].NodePort == 0 {
				out[i].NodePort = p.NodePort
			}
		}
	}
	return out
}

func (r *WazuhClusterV5Reconciler) applyStatefulSet(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, desired *appsv1.StatefulSet) error {
	if err := controllerutil.SetControllerReference(c, desired, r.Scheme); err != nil {
		return err
	}
	current := &appsv1.StatefulSet{}
	err := r.Get(ctx, client.ObjectKeyFromObject(desired), current)
	if apierrors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}
	patch.MergeStatefulSetUpdate(current, desired)
	return r.Update(ctx, current)
}

func (r *WazuhClusterV5Reconciler) applyDeployment(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, desired *appsv1.Deployment) error {
	if err := controllerutil.SetControllerReference(c, desired, r.Scheme); err != nil {
		return err
	}
	current := &appsv1.Deployment{}
	err := r.Get(ctx, client.ObjectKeyFromObject(desired), current)
	if apierrors.IsNotFound(err) {
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}
	patch.MergeDeploymentUpdate(current, desired)
	return r.Update(ctx, current)
}

// updateReadiness records the replicas and the Ready condition.
func (r *WazuhClusterV5Reconciler) updateReadiness(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) (bool, error) {
	n := wazuh5.NamesFor(c.Name)
	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: n.Indexer()}, sts); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	dep := &appsv1.Deployment{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: n.Dashboard()}, dep); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	c.Status.Indexer = wazuhv1alpha1.ComponentV5Status{Replicas: *sts.Spec.Replicas, ReadyReplicas: sts.Status.ReadyReplicas}
	c.Status.Dashboard = wazuhv1alpha1.ComponentV5Status{Replicas: *dep.Spec.Replicas, ReadyReplicas: dep.Status.ReadyReplicas}

	ready := sts.Status.ObservedGeneration == sts.Generation &&
		sts.Status.ReadyReplicas == *sts.Spec.Replicas && sts.Status.UpdatedReplicas == *sts.Spec.Replicas &&
		dep.Status.ObservedGeneration == dep.Generation &&
		dep.Status.ReadyReplicas == *dep.Spec.Replicas && dep.Status.UpdatedReplicas == *dep.Spec.Replicas
	if ready {
		c.Status.Version = c.Spec.Version
		r.setStatus(ctx, c, PhaseV5Ready, metav1.ConditionTrue, ReasonV5Ready, "indexer and dashboard are ready")
	} else {
		r.setStatus(ctx, c, PhaseV5Progressing, metav1.ConditionFalse, ReasonV5Progressing,
			fmt.Sprintf("indexer %d/%d ready, dashboard %d/%d ready",
				sts.Status.ReadyReplicas, *sts.Spec.Replicas, dep.Status.ReadyReplicas, *dep.Spec.Replicas))
	}
	return ready, nil
}

func (r *WazuhClusterV5Reconciler) fail(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, reason, msg string) (ctrl.Result, error) {
	if r.Recorder != nil {
		r.Recorder.Event(c, corev1.EventTypeWarning, reason, msg)
	}
	r.setStatus(ctx, c, PhaseV5Failed, metav1.ConditionFalse, reason, msg)
	// Nothing to retry until the spec, the Secret or the other cluster changes.
	return ctrl.Result{RequeueAfter: 5 * time.Minute}, nil
}

func (r *WazuhClusterV5Reconciler) setStatus(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, phase string, status metav1.ConditionStatus, reason, msg string) {
	c.Status.ObservedGeneration = c.Generation
	c.Status.Phase = phase
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{
		Type: ConditionV5Ready, Status: status, Reason: reason, Message: msg, ObservedGeneration: c.Generation,
	})
	if err := r.Status().Update(ctx, c); err != nil && !apierrors.IsConflict(err) {
		log.FromContext(ctx).Error(err, "update WazuhClusterV5 status")
	}
}

// SetupWithManager registers the controller.
func (r *WazuhClusterV5Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&wazuhv1alpha1.WazuhClusterV5{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&appsv1.StatefulSet{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.Secret{}).
		Named("wazuhclusterv5").
		Complete(r)
}
