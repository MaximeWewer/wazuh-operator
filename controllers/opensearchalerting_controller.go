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
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/api"
	opensearchreconciler "github.com/MaximeWewer/wazuh-operator/internal/opensearch/reconciler"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/security"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// +kubebuilder:rbac:groups=resources.wazuh.com,resources=opensearchnotificationchannels;opensearchmonitors,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=opensearchnotificationchannels/status;opensearchmonitors/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=opensearchnotificationchannels/finalizers;opensearchmonitors/finalizers,verbs=update

// alertingObject is a channel or a monitor.
type alertingObject interface {
	client.Object
	// object is the API object itself, the one the scheme knows.
	object() client.Object
	alertingStatus() *wazuhv1.OpenSearchAlertingStatus
	clusterRefs() []wazuhv1.ClusterTargetRef
}

type channelObject struct {
	*wazuhv1.OpenSearchNotificationChannel
}

func (c channelObject) object() client.Object                             { return c.OpenSearchNotificationChannel }
func (c channelObject) alertingStatus() *wazuhv1.OpenSearchAlertingStatus { return &c.Status }
func (c channelObject) clusterRefs() []wazuhv1.ClusterTargetRef           { return c.Spec.ClusterRefs }

type monitorObject struct {
	*wazuhv1.OpenSearchMonitor
}

func (m monitorObject) object() client.Object                             { return m.OpenSearchMonitor }
func (m monitorObject) alertingStatus() *wazuhv1.OpenSearchAlertingStatus { return &m.Status }
func (m monitorObject) clusterRefs() []wazuhv1.ClusterTargetRef           { return m.Spec.ClusterRefs }

// alertingReconciler holds what both kinds share: the finalizer, the pass over
// the target clusters, the cleanup and the status.
type alertingReconciler struct {
	client.Client
	Recorder      record.EventRecorder
	ClientFactory *security.OpenSearchClientFactory
}

// reconcileAlerting applies the object on each target cluster, or removes it
// from them when it is being deleted.
func (r *alertingReconciler) reconcileAlerting(ctx context.Context, obj alertingObject, finalizer string,
	apply func(context.Context, *api.AlertingAPI) error, remove func(context.Context, *api.AlertingAPI) error) error {
	if !obj.GetDeletionTimestamp().IsZero() {
		if !controllerutil.ContainsFinalizer(obj, finalizer) {
			return nil
		}
		if err := r.cleanup(ctx, obj, remove); err != nil {
			r.Recorder.Event(obj.object(), corev1.EventTypeWarning, "DeleteFailed", err.Error())
			return err
		}
		controllerutil.RemoveFinalizer(obj, finalizer)
		return r.Update(ctx, obj.object())
	}
	if controllerutil.AddFinalizer(obj, finalizer) {
		if err := r.Update(ctx, obj.object()); err != nil {
			return err
		}
	}

	st := obj.alertingStatus()
	res := opensearchreconciler.ReconcileMultiCluster(ctx, obj.clusterRefs(), r.ClientFactory, st.ClusterStatuses,
		func(ctx context.Context, c *api.Client, _ wazuhv1.ClusterTargetRef) (string, error) {
			return "", apply(ctx, api.NewAlertingAPI(c))
		})
	phase, msg := res.AggregatePhase(), res.AggregateMessage()
	wasReady := st.Phase == wazuhv1.OpenSearchResourcePhaseReady && st.ObservedGeneration == obj.GetGeneration()
	if res.FirstError != nil {
		r.Recorder.Event(obj.object(), corev1.EventTypeWarning, "SyncFailed", res.FirstError.Error())
	} else if phase == wazuhv1.OpenSearchResourcePhaseReady && !wasReady {
		r.Recorder.Event(obj.object(), corev1.EventTypeNormal, "Synced", "Applied on all target clusters")
	}
	if err := r.updateStatus(ctx, obj, wazuhv1.OpenSearchAlertingStatus{
		Phase: phase, Message: msg, ObservedGeneration: obj.GetGeneration(), ClusterStatuses: res.Statuses,
	}); err != nil {
		return err
	}
	return res.FirstError
}

// cleanup removes the object from each target cluster; a cluster that is gone
// took it along.
func (r *alertingReconciler) cleanup(ctx context.Context, obj alertingObject, remove func(context.Context, *api.AlertingAPI) error) error {
	if r.ClientFactory == nil {
		return nil
	}
	var errs []string
	for _, ref := range obj.clusterRefs() {
		c, err := r.ClientFactory.GetClientForClusterRef(ctx, ref)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err == nil {
			err = remove(ctx, api.NewAlertingAPI(c))
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s/%s: %v", ref.Namespace, ref.Name, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("cleanup incomplete, will retry: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (r *alertingReconciler) updateStatus(ctx context.Context, obj alertingObject, desired wazuhv1.OpenSearchAlertingStatus) error {
	if equalAlertingStatus(*obj.alertingStatus(), desired) {
		return nil
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := r.Get(ctx, client.ObjectKeyFromObject(obj), obj.object()); err != nil {
			return client.IgnoreNotFound(err)
		}
		*obj.alertingStatus() = desired
		return r.Status().Update(ctx, obj.object())
	})
}

func equalAlertingStatus(a, b wazuhv1.OpenSearchAlertingStatus) bool {
	if a.Phase != b.Phase || a.Message != b.Message || a.ObservedGeneration != b.ObservedGeneration ||
		len(a.ClusterStatuses) != len(b.ClusterStatuses) {
		return false
	}
	for i := range a.ClusterStatuses {
		x, y := a.ClusterStatuses[i], b.ClusterStatuses[i]
		if x.Name != y.Name || x.Namespace != y.Namespace || x.Phase != y.Phase || x.Message != y.Message {
			return false
		}
	}
	return true
}

// rawObject decodes a free-form field; an empty one is an empty object.
func rawObject(raw *runtime.RawExtension, field string) (map[string]any, error) {
	out := map[string]any{}
	if raw == nil || len(raw.Raw) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw.Raw, &out); err != nil {
		return nil, fmt.Errorf("%s is not a JSON object: %w", field, err)
	}
	return out, nil
}

// OpenSearchNotificationChannelReconciler keeps Notifications channels on the clusters.
type OpenSearchNotificationChannelReconciler struct {
	alertingReconciler
}

// NewOpenSearchNotificationChannelReconciler returns the channel reconciler.
func NewOpenSearchNotificationChannelReconciler(c client.Client, recorder record.EventRecorder,
	factory *security.OpenSearchClientFactory) *OpenSearchNotificationChannelReconciler {
	return &OpenSearchNotificationChannelReconciler{alertingReconciler{Client: c, Recorder: recorder, ClientFactory: factory}}
}

// Reconcile applies one channel.
func (r *OpenSearchNotificationChannelReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ch := &wazuhv1.OpenSearchNotificationChannel{}
	if err := r.Get(ctx, req.NamespacedName, ch); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	id := ch.ChannelID()
	err := r.reconcileAlerting(ctx, channelObject{ch}, constants.NotificationChannelFinalizer,
		func(ctx context.Context, a *api.AlertingAPI) error {
			config, err := r.channelConfig(ctx, ch)
			if err != nil {
				return err
			}
			return a.ApplyChannel(ctx, id, config)
		},
		func(ctx context.Context, a *api.AlertingAPI) error { return a.DeleteChannel(ctx, id) })
	return ctrl.Result{}, err
}

// channelConfig returns the "config" object of the Notifications API.
func (r *OpenSearchNotificationChannelReconciler) channelConfig(ctx context.Context, ch *wazuhv1.OpenSearchNotificationChannel) (map[string]any, error) {
	data, err := rawObject(ch.Spec.Config, "spec.config")
	if err != nil {
		return nil, err
	}
	if ref := ch.Spec.URLSecretRef; ref != nil {
		secret := &corev1.Secret{}
		if err := r.Get(ctx, types.NamespacedName{Namespace: ch.Namespace, Name: ref.Name}, secret); err != nil {
			return nil, fmt.Errorf("urlSecretRef: %w", err)
		}
		u, ok := secret.Data[ref.Key]
		if !ok {
			return nil, fmt.Errorf("urlSecretRef: secret %s has no key %s", ref.Name, ref.Key)
		}
		data["url"] = strings.TrimSpace(string(u))
	}
	name := ch.Spec.DisplayName
	if name == "" {
		name = ch.Name
	}
	return map[string]any{
		"name": name, "description": ch.Spec.Description, "config_type": ch.Spec.Type,
		"is_enabled": ptr.Deref(ch.Spec.Enabled, true), ch.Spec.Type: data,
	}, nil
}

// channelsForSecret requeues the channels whose URL comes from the Secret.
func (r *OpenSearchNotificationChannelReconciler) channelsForSecret(ctx context.Context, obj client.Object) []ctrl.Request {
	list := &wazuhv1.OpenSearchNotificationChannelList{}
	if err := r.List(ctx, list, client.InNamespace(obj.GetNamespace())); err != nil {
		logf.FromContext(ctx).Error(err, "listing notification channels")
		return nil
	}
	var reqs []ctrl.Request
	for _, ch := range list.Items {
		if ch.Spec.URLSecretRef != nil && ch.Spec.URLSecretRef.Name == obj.GetName() {
			reqs = append(reqs, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(&ch)})
		}
	}
	return reqs
}

// SetupWithManager registers the channel controller.
func (r *OpenSearchNotificationChannelReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&wazuhv1.OpenSearchNotificationChannel{}, builder.WithPredicates(specChangedPredicate())).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.channelsForSecret)).
		Named("opensearchnotificationchannel").
		Complete(r)
}

// OpenSearchMonitorReconciler keeps Alerting monitors on the clusters.
type OpenSearchMonitorReconciler struct {
	alertingReconciler
}

// NewOpenSearchMonitorReconciler returns the monitor reconciler.
func NewOpenSearchMonitorReconciler(c client.Client, recorder record.EventRecorder,
	factory *security.OpenSearchClientFactory) *OpenSearchMonitorReconciler {
	return &OpenSearchMonitorReconciler{alertingReconciler{Client: c, Recorder: recorder, ClientFactory: factory}}
}

// errMonitorName is returned when the monitor body names another monitor.
var errMonitorName = errors.New("spec.monitor.name differs from the monitor name; leave it out or set spec.monitorName")

// Reconcile applies one monitor.
func (r *OpenSearchMonitorReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	m := &wazuhv1.OpenSearchMonitor{}
	if err := r.Get(ctx, req.NamespacedName, m); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	name := m.MonitorName()
	err := r.reconcileAlerting(ctx, monitorObject{m}, constants.MonitorFinalizer,
		func(ctx context.Context, a *api.AlertingAPI) error {
			body, err := MonitorBody(m)
			if err != nil {
				return err
			}
			_, err = a.ApplyMonitor(ctx, name, body)
			return err
		},
		func(ctx context.Context, a *api.AlertingAPI) error { return a.DeleteMonitorsNamed(ctx, name) })
	return ctrl.Result{}, err
}

// MonitorBody returns the monitor as the Alerting API takes it.
func MonitorBody(m *wazuhv1.OpenSearchMonitor) (map[string]any, error) {
	body, err := rawObject(&m.Spec.Monitor, "spec.monitor")
	if err != nil {
		return nil, err
	}
	if n, ok := body["name"]; ok && n != m.MonitorName() {
		return nil, errMonitorName
	}
	body["name"] = m.MonitorName()
	if _, ok := body["type"]; !ok {
		body["type"] = "monitor"
	}
	return body, nil
}

// SetupWithManager registers the monitor controller.
func (r *OpenSearchMonitorReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&wazuhv1.OpenSearchMonitor{}, builder.WithPredicates(specChangedPredicate())).
		Named("opensearchmonitor").
		Complete(r)
}
