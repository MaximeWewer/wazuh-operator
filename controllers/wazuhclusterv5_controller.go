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
	"strings"
	"time"

	"github.com/MaximeWewer/wazuh-operator/pkg/constants"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/adapters"
	"github.com/MaximeWewer/wazuh-operator/internal/metrics"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/security"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/clustertarget"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/patch"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/podexec"
	wazuhreconciler "github.com/MaximeWewer/wazuh-operator/internal/wazuh/reconciler"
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
	// WorkerQueues returns the events a manager node holds but has not indexed yet;
	// tests replace it.
	WorkerQueues func(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, node string) (int64, error)
	// AgentsSummary returns the agent counts of the cluster; tests replace it.
	AgentsSummary func(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) (*adapters.AgentsSummary, error)
	// Now returns the current time; tests replace it.
	Now func() time.Time
	// IndexerClient returns an OpenSearch client of the cluster; tests replace it.
	IndexerClient func(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) (wazuh5.IndexerHTTP, error)
	// Exec runs the commands that rotate passwords inside the pods.
	Exec podexec.Executor
}

// workerQueues reads the queued events of a manager node through the Server API.
func (r *WazuhClusterV5Reconciler) workerQueues(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, node string) (int64, error) {
	if r.WorkerQueues != nil {
		return r.WorkerQueues(ctx, c, node)
	}
	api, err := wazuhreconciler.NewWazuhAPIClient(ctx, r.Client, clustertarget.FromWazuhClusterV5(c))
	if err != nil {
		return 0, err
	}
	return api.GetNodeQueuedEvents(ctx, node)
}

func (r *WazuhClusterV5Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// indexerClient returns the OpenSearch client the scale-down uses.
func (r *WazuhClusterV5Reconciler) indexerClient(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) (wazuh5.IndexerHTTP, error) {
	if r.IndexerClient != nil {
		return r.IndexerClient(ctx, c)
	}
	return security.NewOpenSearchClientFactory(r.Client).GetClientForClusterRef(ctx, wazuhv1.ClusterTargetRef{
		WazuhClusterRef: wazuhv1.WazuhClusterRef{Name: c.Name, Namespace: c.Namespace},
		Kind:            wazuhv1.ClusterKindWazuhClusterV5,
	})
}

// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhclustersv5,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhclustersv5/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhclustersv5/finalizers,verbs=update
// +kubebuilder:rbac:groups=batch,resources=cronjobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=autoscaling,resources=horizontalpodautoscalers,verbs=get;list;watch;create;update;patch;delete

// Reconcile brings the indexer and dashboard of a WazuhClusterV5 to the spec.
func (r *WazuhClusterV5Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	cluster := &wazuhv1alpha1.WazuhClusterV5{}
	if err := r.Get(ctx, req.NamespacedName, cluster); err != nil {
		if apierrors.IsNotFound(err) {
			metrics.DeleteClusterMetrics(req.Name, req.Namespace)
			metrics.DeleteWazuhClusterMetrics(req.Name, req.Namespace)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !cluster.DeletionTimestamp.IsZero() {
		// Every object but the passwords and the PVCs is owned and garbage collected.
		return ctrl.Result{}, nil
	}

	if _, err := versions.GetWazuh5VersionInfo(cluster.Spec.Version); err != nil {
		return r.fail(ctx, cluster, ReasonUnsupportedVersion, err.Error())
	}
	if conflict, err := nameConflict(ctx, r.Client, cluster); err != nil {
		return ctrl.Result{}, err
	} else if conflict != "" {
		return r.fail(ctx, cluster, ReasonNameConflict, conflict)
	}

	passwords, err := r.passwords(ctx, cluster)
	if err != nil {
		if apierrors.IsNotFound(err) || isCredentialsError(err) {
			return r.fail(ctx, cluster, ReasonV5CredentialsInvalid, err.Error())
		}
		return ctrl.Result{}, err
	}

	applied, err := r.appliedCredentials(ctx, cluster, passwords)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("applied credentials: %w", err)
	}

	if err := r.reconcileObjects(ctx, cluster, applied); err != nil {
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
	r.recordMetrics(ctx, cluster, ready)
	if !ready {
		return ctrl.Result{RequeueAfter: v5RequeueWhileProgressing}, nil
	}
	// Passwords are rotated on a ready cluster; the next pass restarts the
	// components that read a rotated one.
	if rotated, err := r.rotateCredentials(ctx, cluster, passwords, applied); err != nil {
		logger.Error(err, "rotate the Wazuh 5 passwords")
		r.event(cluster, corev1.EventTypeWarning, "CredentialsRotationFailed", err.Error())
		return ctrl.Result{RequeueAfter: v5RequeueWhileProgressing}, nil
	} else if rotated {
		return ctrl.Result{Requeue: true}, nil
	}
	// Refreshes the agent metrics.
	return ctrl.Result{RequeueAfter: v5RequeueWhenReady}, nil
}

// v5RequeueWhenReady paces the agent metrics of a ready cluster.
const v5RequeueWhenReady = 5 * time.Minute

// recordMetrics exports the component replicas and, from the Server API, the agents.
func (r *WazuhClusterV5Reconciler) recordMetrics(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, ready bool) {
	metrics.SetWazuhClusterStatus(c.Name, c.Namespace, ready)
	health := metrics.ClusterHealthYellow
	if ready {
		health = metrics.ClusterHealthGreen
	}
	metrics.SetClusterHealth(c.Name, c.Namespace, health)
	for component, st := range map[string]wazuhv1alpha1.ComponentV5Status{
		"indexer": c.Status.Indexer, "manager": c.Status.Manager.Master,
		"worker": c.Status.Manager.Workers, "dashboard": c.Status.Dashboard,
	} {
		metrics.SetClusterReplicas(c.Name, c.Namespace, component, st.ReadyReplicas, st.Replicas)
	}
	if c.Status.Manager.Master.ReadyReplicas == 0 {
		return
	}
	summary, err := r.agentsSummary(ctx, c)
	metrics.SetWazuhAPIReachable(c.Name, c.Namespace, err == nil)
	if err != nil {
		log.FromContext(ctx).V(1).Info("agent summary unavailable", "error", err.Error())
		return
	}
	metrics.SetWazuhAgentsConnected(c.Name, c.Namespace, summary.Active)
	metrics.SetWazuhAgentsDisconnected(c.Name, c.Namespace, summary.Disconnected)
	metrics.SetWazuhAgentsNeverConnected(c.Name, c.Namespace, summary.NeverConn)
	metrics.SetWazuhAgentsPending(c.Name, c.Namespace, summary.Pending)
	metrics.SetWazuhAgentsTotal(c.Name, c.Namespace, summary.Total)
}

func (r *WazuhClusterV5Reconciler) agentsSummary(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) (*adapters.AgentsSummary, error) {
	if r.AgentsSummary != nil {
		return r.AgentsSummary(ctx, c)
	}
	api, err := wazuhreconciler.NewWazuhAPIClient(ctx, r.Client, clustertarget.FromWazuhClusterV5(c))
	if err != nil {
		return nil, err
	}
	return api.GetAgentsSummary(ctx)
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

func (r *WazuhClusterV5Reconciler) reconcileObjects(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, applied *corev1.Secret) error {
	passwords := applied.Data
	n := wazuh5.NamesFor(c.Name)

	// Credentials files, one per component, with only its own passwords.
	for name, keys := range map[string][]string{
		n.IndexerCredentials():   wazuh5.IndexerPasswordKeys,
		n.ManagerCredentials():   wazuh5.ManagerPasswordKeys,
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
	// After a CA rotation the pods first restart trusting both CAs; the leaves move to the
	// new CA once they all have.
	certSecrets := map[string]bool{n.IndexerCerts(): true, n.ManagerCerts(): true, n.DashboardCerts(): true}
	ca5, err := wazuh5.NewTrust(ca, caData, func(since time.Time) (bool, error) {
		return r.podsStartedSince(ctx, c, certSecrets, since)
	})
	if err != nil {
		return err
	}
	var indexerCerts, managerCerts, dashboardCerts map[string][]byte
	if err := r.applySecret(ctx, c, n.IndexerCerts(), wazuh5.ComponentIndexer, func(cur map[string][]byte) (map[string][]byte, error) {
		d, _, err := wazuh5.IndexerCertData(ca5, n, c.Namespace, cur)
		indexerCerts = d
		return d, err
	}); err != nil {
		return err
	}
	if err := r.applySecret(ctx, c, n.ManagerCerts(), wazuh5.ComponentManager, func(cur map[string][]byte) (map[string][]byte, error) {
		d, _, err := wazuh5.ManagerCertData(ca5, n, c.Namespace, c.Spec.Manager.AgentAddresses, cur)
		managerCerts = d
		return d, err
	}); err != nil {
		return err
	}
	if err := r.applySecret(ctx, c, n.DashboardCerts(), wazuh5.ComponentDashboard, func(cur map[string][]byte) (map[string][]byte, error) {
		d, _, err := wazuh5.DashboardCertData(ca5, n, c.Namespace, cur)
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
	setup, err := r.applyIndexerSetup(ctx, c)
	if err != nil {
		return err
	}
	sts := wazuh5.BuildIndexerStatefulSet(wazuh5.IndexerParams{
		Cluster: c, CertHash: patch.ComputeSecretHash(indexerCerts), ExporterURL: exporterURL, Setup: setup,
	})
	if err := r.scaleIndexerSafely(ctx, c, sts); err != nil {
		return err
	}
	if err := r.applyStatefulSet(ctx, c, sts); err != nil {
		return err
	}

	// Manager.
	if err := r.reconcileManager(ctx, c, patch.ComputeSecretHash(managerCerts), credentialsStamp(applied, wazuh5.ComponentManager)); err != nil {
		return err
	}

	// Dashboard.
	if err := r.applyService(ctx, c, wazuh5.BuildDashboardService(c)); err != nil {
		return err
	}
	dash := wazuh5.BuildDashboardDeployment(c, patch.ComputeSecretHash(dashboardCerts))
	wazuh5.StampCredentials(&dash.Spec.Template, credentialsStamp(applied, wazuh5.ComponentDashboard))
	return r.applyDeployment(ctx, c, dash)
}

// scaleIndexerSafely lowers the indexer replicas one node at a time, each node excluded
// from allocation and voting and emptied first: removing cluster manager nodes at once
// loses the quorum. desired is changed in place to the replicas to apply now.
func (r *WazuhClusterV5Reconciler) scaleIndexerSafely(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, desired *appsv1.StatefulSet) error {
	st := &c.Status.Indexer
	st.Message = ""
	current := &appsv1.StatefulSet{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(desired), current); err != nil {
		return client.IgnoreNotFound(err)
	}
	cur, want := *current.Spec.Replicas, *desired.Spec.Replicas

	if want > cur {
		// A node coming back under a name excluded earlier must vote and hold shards.
		osc, err := r.indexerClient(ctx, c)
		if err != nil {
			return err
		}
		if err := wazuh5.ClearNodeExclusions(ctx, osc); err != nil {
			return err
		}
		st.RemovingNode = ""
		return nil
	}
	if want == cur {
		if st.RemovingNode == "" {
			return nil
		}
		// The node left with the last scale-down step: lift its exclusions once its pod is gone.
		pod := &corev1.Pod{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: st.RemovingNode}, pod); err == nil {
			st.Message = "waiting for " + st.RemovingNode + " to stop"
			return nil
		} else if !apierrors.IsNotFound(err) {
			return err
		}
		osc, err := r.indexerClient(ctx, c)
		if err != nil {
			return err
		}
		if err := wazuh5.ClearNodeExclusions(ctx, osc); err != nil {
			return err
		}
		st.RemovingNode = ""
		return nil
	}

	node := fmt.Sprintf("%s-%d", desired.Name, cur-1)
	desired.Spec.Replicas = new(cur)
	if st.RemovingNode != "" && st.RemovingNode != node {
		// One node at a time: the previous one must be gone before the filter moves on.
		pod := &corev1.Pod{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: st.RemovingNode}, pod); err == nil {
			st.Message = "waiting for " + st.RemovingNode + " to stop"
			return nil
		} else if !apierrors.IsNotFound(err) {
			return err
		}
	}
	osc, err := r.indexerClient(ctx, c)
	if err != nil {
		return err
	}
	step, err := wazuh5.PrepareNodeRemoval(ctx, osc, node)
	if err != nil {
		return err
	}
	st.RemovingNode = node
	if step.Remove {
		desired.Spec.Replicas = new(cur - 1)
		st.Message = "removing " + node
		r.event(c, corev1.EventTypeNormal, "IndexerNodeRemoved", node+" is empty: removing it")
	} else {
		st.Message = step.Message
	}
	return nil
}

// drainWorkerBeforeRemoval removes workers one at a time, from the highest ordinal, once
// the node leaving holds no queued event or its drain timeout passed. Its agents
// reconnect to the other nodes through the agents Service. desired is changed in place
// to the replicas to apply now.
func (r *WazuhClusterV5Reconciler) drainWorkerBeforeRemoval(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, desired *appsv1.StatefulSet) error {
	st := &c.Status.Manager.Workers
	st.Message = ""
	current := &appsv1.StatefulSet{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(desired), current); err != nil {
		if apierrors.IsNotFound(err) {
			st.RemovingNode, st.RemovingSince = "", nil
		}
		return client.IgnoreNotFound(err)
	}
	cur, want := *current.Spec.Replicas, *desired.Spec.Replicas
	if want >= cur {
		st.RemovingNode, st.RemovingSince = "", nil
		return nil
	}

	node := fmt.Sprintf("%s-%d", desired.Name, cur-1)
	desired.Spec.Replicas = new(cur)
	now := r.now()
	if st.RemovingNode != node || st.RemovingSince == nil {
		st.RemovingNode, st.RemovingSince = node, &metav1.Time{Time: now}
	}
	timeout := 10 * time.Minute
	if d := c.Spec.Manager.Workers.DrainTimeout; d != nil {
		timeout = d.Duration
	}

	queued, err := r.workerQueues(ctx, c, node)
	switch {
	case errors.Is(err, adapters.ErrNodeNotInCluster), err == nil && queued == 0:
	case now.Sub(st.RemovingSince.Time) >= timeout:
		reason := fmt.Sprintf("%d queued event(s) left", queued)
		if err != nil {
			reason = err.Error()
		}
		r.event(c, corev1.EventTypeWarning, "WorkerDrainTimeout", node+" removed after the drain timeout: "+reason)
	default:
		// Wait: an unreachable API leaves the worker in place until the timeout.
		st.Message = drainWaitMessage(node, queued, err)
		return nil
	}
	desired.Spec.Replicas = new(cur - 1)
	st.Message = "removing " + node
	r.event(c, corev1.EventTypeNormal, "WorkerRemoved", node+" is drained: removing it")
	return nil
}

func drainWaitMessage(node string, queued int64, err error) string {
	if err != nil {
		return "waiting for the Server API to drain " + node + ": " + err.Error()
	}
	return fmt.Sprintf("draining %d queued event(s) on %s", queued, node)
}

func (r *WazuhClusterV5Reconciler) event(c *wazuhv1alpha1.WazuhClusterV5, kind, reason, msg string) {
	if r.Recorder != nil {
		r.Recorder.Event(c, kind, reason, msg)
	}
}

// reconcileManager applies the manager configuration, Services and nodes.
func (r *WazuhClusterV5Reconciler) reconcileManager(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, certHash, credentialsStamp string) error {
	n := wazuh5.NamesFor(c.Name)

	// The nodes of a cluster share one key. It is generated once and kept.
	if err := r.applySecret(ctx, c, n.ManagerClusterKey(), wazuh5.ComponentManager, func(cur map[string][]byte) (map[string][]byte, error) {
		if k := cur[wazuh5.KeyClusterKey]; len(k) == 32 {
			return cur, nil
		}
		k, err := wazuh5.GenerateClusterKey()
		return map[string][]byte{wazuh5.KeyClusterKey: []byte(k)}, err
	}); err != nil {
		return err
	}

	// The enrollment password agents are given. Generated once; a password set by
	// the user in the Secret is kept.
	var enrollment []byte
	if err := r.applySecret(ctx, c, n.ManagerEnrollmentPassword(), wazuh5.ComponentManager, func(cur map[string][]byte) (map[string][]byte, error) {
		if p := cur[wazuh5.KeyEnrollmentPassword]; len(p) > 0 {
			enrollment = p
			return cur, nil
		}
		p, err := wazuh5.GeneratePassword()
		enrollment = []byte(p)
		return map[string][]byte{wazuh5.KeyEnrollmentPassword: enrollment}, err
	}); err != nil {
		return err
	}

	cm := wazuh5.BuildManagerConfigMap(c)
	current := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: cm.Name, Namespace: cm.Namespace}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, current, func() error {
		current.Labels, current.Data = cm.Labels, cm.Data
		return controllerutil.SetControllerReference(c, current, r.Scheme)
	}); err != nil {
		return fmt.Errorf("configmap %s: %w", cm.Name, err)
	}
	// authd reads its password at start: a new one restarts the nodes, as a new configuration does.
	configHash := patch.ComputeSecretHash(map[string][]byte{
		"config": []byte(patch.ComputeConfigHash(cm.Data)), "enrollment": enrollment,
	})

	for _, svc := range []*corev1.Service{
		wazuh5.BuildManagerClusterService(c), wazuh5.BuildManagerAgentsService(c),
		wazuh5.BuildManagerEnrollmentService(c), wazuh5.BuildManagerAPIService(c),
	} {
		if err := r.applyService(ctx, c, svc); err != nil {
			return err
		}
	}
	for _, nodeType := range []string{wazuh5.NodeTypeMaster, wazuh5.NodeTypeWorker} {
		sts := wazuh5.BuildManagerStatefulSet(wazuh5.ManagerParams{
			Cluster: c, NodeType: nodeType, CertHash: certHash, ConfigHash: configHash,
		})
		wazuh5.StampCredentials(&sts.Spec.Template, credentialsStamp)
		if nodeType == wazuh5.NodeTypeMaster {
			restore, err := activeRestore(ctx, r.Client, c)
			if err != nil {
				return err
			}
			if restore != "" {
				// The restore job writes the master volume.
				sts.Spec.Replicas = new(int32(0))
			}
		}
		if nodeType == wazuh5.NodeTypeWorker {
			if err := r.drainWorkerBeforeRemoval(ctx, c, sts); err != nil {
				return err
			}
		}
		if err := r.applyStatefulSet(ctx, c, sts); err != nil {
			return err
		}
	}
	if err := r.reconcileWorkerAutoscaler(ctx, c); err != nil {
		return err
	}
	return r.reconcileAgentPurge(ctx, c)
}

// reconcileWorkerAutoscaler applies the HorizontalPodAutoscaler of the workers, or
// deletes it when autoscaling is off.
func (r *WazuhClusterV5Reconciler) reconcileWorkerAutoscaler(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) error {
	desired := wazuh5.BuildWorkerAutoscaler(c)
	if desired == nil {
		h := &autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: metav1.ObjectMeta{Name: wazuh5.NamesFor(c.Name).ManagerWorker(), Namespace: c.Namespace}}
		return client.IgnoreNotFound(r.Delete(ctx, h))
	}
	h := &autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: metav1.ObjectMeta{Name: desired.Name, Namespace: desired.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, h, func() error {
		h.Labels, h.Spec = desired.Labels, desired.Spec
		return controllerutil.SetControllerReference(c, h, r.Scheme)
	})
	return err
}

// reconcileAgentPurge applies the stale-agent purge CronJob, or deletes it when the
// purge is disabled.
func (r *WazuhClusterV5Reconciler) reconcileAgentPurge(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) error {
	desired := wazuh5.BuildAgentPurgeCronJob(c)
	if desired == nil {
		cj := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: wazuh5.NamesFor(c.Name).AgentPurge(), Namespace: c.Namespace}}
		return client.IgnoreNotFound(r.Delete(ctx, cj))
	}
	cj := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: desired.Name, Namespace: desired.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, cj, func() error {
		cj.Labels, cj.Spec = desired.Labels, desired.Spec
		return controllerutil.SetControllerReference(c, cj, r.Scheme)
	})
	return err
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

// deploymentRolledOut reports whether every pod runs the current template and
// is ready. Replicas counts the old pods too: during a rolling update the old
// pod is ready and the new one updated, which alone would look finished.
func deploymentRolledOut(d *appsv1.Deployment) bool {
	want := *d.Spec.Replicas
	return d.Status.ObservedGeneration == d.Generation && d.Status.Replicas == want &&
		d.Status.ReadyReplicas == want && d.Status.UpdatedReplicas == want
}

// updateReadiness records the replicas and the Ready condition.
func (r *WazuhClusterV5Reconciler) updateReadiness(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) (bool, error) {
	n := wazuh5.NamesFor(c.Name)
	sets := map[string]*appsv1.StatefulSet{}
	for _, name := range []string{n.Indexer(), n.ManagerMaster(), n.ManagerWorker()} {
		sts := &appsv1.StatefulSet{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: name}, sts); err != nil {
			return false, client.IgnoreNotFound(err)
		}
		sets[name] = sts
	}
	dep := &appsv1.Deployment{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: n.Dashboard()}, dep); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	status := func(sts *appsv1.StatefulSet) wazuhv1alpha1.ComponentV5Status {
		return wazuhv1alpha1.ComponentV5Status{Replicas: *sts.Spec.Replicas, ReadyReplicas: sts.Status.ReadyReplicas}
	}
	// keep carries the scale-down progress the reconcile recorded.
	keep := func(prev wazuhv1alpha1.ComponentV5Status, sts *appsv1.StatefulSet) wazuhv1alpha1.ComponentV5Status {
		s := status(sts)
		s.RemovingNode, s.RemovingSince, s.Message = prev.RemovingNode, prev.RemovingSince, prev.Message
		return s
	}
	c.Status.Indexer = keep(c.Status.Indexer, sets[n.Indexer()])
	c.Status.Manager.Master = status(sets[n.ManagerMaster()])
	c.Status.Manager.Workers = keep(c.Status.Manager.Workers, sets[n.ManagerWorker()])
	// The scale subresource reads the worker pods through it.
	c.Status.Manager.Workers.Selector = labels.SelectorFromSet(wazuh5.ManagerSelectorLabels(c.Name, wazuh5.NodeTypeWorker)).String()
	removing := c.Status.Indexer.RemovingNode + c.Status.Manager.Workers.RemovingNode
	c.Status.Dashboard = wazuhv1alpha1.ComponentV5Status{Replicas: *dep.Spec.Replicas, ReadyReplicas: dep.Status.ReadyReplicas}

	ready := deploymentRolledOut(dep)
	restore, err := activeRestore(ctx, r.Client, c)
	if err != nil {
		return false, err
	}
	if restore != "" {
		c.Status.Manager.Master.Message = "stopped by the restore " + restore
	}
	ready = ready && restore == "" && removing == "" && *sets[n.Indexer()].Spec.Replicas == max(c.Spec.Indexer.Replicas, 1) &&
		*sets[n.ManagerWorker()].Spec.Replicas == c.Spec.Manager.Workers.Replicas
	for _, sts := range sets {
		ready = ready && sts.Status.ObservedGeneration == sts.Generation &&
			sts.Status.ReadyReplicas == *sts.Spec.Replicas && sts.Status.UpdatedReplicas == *sts.Spec.Replicas
	}
	if ready {
		c.Status.Version = c.Spec.Version
		r.setStatus(ctx, c, PhaseV5Ready, metav1.ConditionTrue, ReasonV5Ready, "indexer, manager and dashboard are ready")
	} else {
		var msg strings.Builder
		for _, m := range []string{c.Status.Indexer.Message, c.Status.Manager.Master.Message, c.Status.Manager.Workers.Message} {
			if m != "" {
				msg.WriteString(m + "; ")
			}
		}
		r.setStatus(ctx, c, PhaseV5Progressing, metav1.ConditionFalse, ReasonV5Progressing,
			msg.String()+fmt.Sprintf("indexer %d/%d, master %d/%d, workers %d/%d, dashboard %d/%d ready",
				c.Status.Indexer.ReadyReplicas, c.Status.Indexer.Replicas,
				c.Status.Manager.Master.ReadyReplicas, c.Status.Manager.Master.Replicas,
				c.Status.Manager.Workers.ReadyReplicas, c.Status.Manager.Workers.Replicas,
				c.Status.Dashboard.ReadyReplicas, c.Status.Dashboard.Replicas))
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
		Owns(&corev1.ConfigMap{}).
		Owns(&batchv1.CronJob{}).
		Owns(&autoscalingv2.HorizontalPodAutoscaler{}).
		// A restore stops the master and starts it again.
		Watches(&wazuhv1alpha1.WazuhRestoreV5{}, handler.EnqueueRequestsFromMapFunc(
			func(_ context.Context, o client.Object) []reconcile.Request {
				rs, ok := o.(*wazuhv1alpha1.WazuhRestoreV5)
				if !ok {
					return nil
				}
				return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: rs.Namespace, Name: rs.Spec.ClusterRef.Name}}}
			})).
		// The desired passwords: a change rotates them.
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.clustersForCredentials)).
		Named("wazuhclusterv5").
		Complete(r)
}

// applyIndexerSetup writes the setup.yml ConfigMap, or removes it when the
// cluster no longer customizes the Setup module.
func (r *WazuhClusterV5Reconciler) applyIndexerSetup(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) (*corev1.ConfigMap, error) {
	cm, err := wazuh5.BuildIndexerSetupConfigMap(c)
	if err != nil {
		return nil, err
	}
	if cm == nil {
		stale := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: wazuh5.IndexerSetupConfigMapName(c.Name), Namespace: c.Namespace}}
		return nil, client.IgnoreNotFound(r.Delete(ctx, stale))
	}
	current := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: cm.Name, Namespace: cm.Namespace}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, current, func() error {
		current.Labels, current.Data = cm.Labels, cm.Data
		return controllerutil.SetControllerReference(c, current, r.Scheme)
	}); err != nil {
		return nil, fmt.Errorf("configmap %s: %w", cm.Name, err)
	}
	return cm, nil
}

// podsStartedSince reports whether every running pod of c that mounts one of the
// certificate Secrets started after since.
func (r *WazuhClusterV5Reconciler) podsStartedSince(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5, secrets map[string]bool, since time.Time) (bool, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(c.Namespace), client.MatchingLabels{constants.LabelInstance: c.Name}); err != nil {
		return false, err
	}
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil || !mountsAnySecret(pod, secrets) {
			continue
		}
		if pod.Status.StartTime == nil || pod.Status.StartTime.Before(&metav1.Time{Time: since}) {
			return false, nil
		}
	}
	return true, nil
}

// mountsAnySecret reports whether pod mounts one of the named Secrets.
func mountsAnySecret(pod *corev1.Pod, names map[string]bool) bool {
	for _, v := range pod.Spec.Volumes {
		if v.Secret != nil && names[v.Secret.SecretName] {
			return true
		}
		if v.Projected != nil {
			for _, src := range v.Projected.Sources {
				if src.Secret != nil && names[src.Secret.Name] {
					return true
				}
			}
		}
	}
	return false
}
