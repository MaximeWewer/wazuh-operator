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
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
)

// WazuhRestoreV5Reconciler restores the manager of a Wazuh 5 cluster: it has the
// cluster stop its master, runs the restore Job on the master volume, then lets the
// master start again.
type WazuhRestoreV5Reconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder
}

// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhrestorev5s,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhrestorev5s/status,verbs=get;update;patch

// Reconcile moves the restore through Stopping, Restoring and Completed or Failed.
func (r *WazuhRestoreV5Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	rs := &wazuhv1alpha1.WazuhRestoreV5{}
	if err := r.Get(ctx, req.NamespacedName, rs); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	switch rs.Status.Phase {
	case wazuhv1alpha1.RestoreV5Completed, wazuhv1alpha1.RestoreV5Failed:
		return ctrl.Result{}, nil
	}

	c, msg, err := clusterForJobs(ctx, r.Client, rs.Namespace, rs.Spec.ClusterRef)
	if err != nil {
		return ctrl.Result{}, err
	}
	if c == nil {
		if rs.Active() {
			// The cluster went away mid-restore: nothing to restore into any more.
			return r.setStatus(ctx, rs, wazuhv1alpha1.RestoreV5Failed, "ClusterNotFound", msg, 0)
		}
		return r.setStatus(ctx, rs, wazuhv1alpha1.RestoreV5Pending, "ClusterNotFound", msg, time.Minute)
	}
	storage, prefix, backupName, msg, err := r.source(ctx, rs, c)
	if err != nil {
		return ctrl.Result{}, err
	}
	if msg != "" {
		return r.setStatus(ctx, rs, wazuhv1alpha1.RestoreV5Pending, "SourceNotFound", msg, time.Minute)
	}

	switch rs.Status.Phase {
	case "", wazuhv1alpha1.RestoreV5Pending:
		if other, err := activeRestore(ctx, r.Client, c); err != nil {
			return ctrl.Result{}, err
		} else if other != "" && other != rs.Name {
			return r.setStatus(ctx, rs, wazuhv1alpha1.RestoreV5Pending, "RestoreRunning", "waiting for the restore "+other, 30*time.Second)
		}
		rs.Status.StartedAt = &metav1.Time{Time: time.Now()}
		r.event(rs, corev1.EventTypeNormal, "Stopping", "stopping the master of "+c.Name)
		return r.setStatus(ctx, rs, wazuhv1alpha1.RestoreV5Stopping, "Stopping", "stopping the master of "+c.Name, 5*time.Second)

	case wazuhv1alpha1.RestoreV5Stopping:
		pod := &corev1.Pod{}
		err := r.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: wazuh5.NamesFor(c.Name).ManagerMaster() + "-0"}, pod)
		if err == nil {
			return r.setStatus(ctx, rs, wazuhv1alpha1.RestoreV5Stopping, "Stopping", "waiting for the master to stop", 5*time.Second)
		}
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		job := wazuh5.BuildRestoreJob(c, rs, storage, prefix, backupName)
		if err := controllerutil.SetControllerReference(rs, job, r.Scheme); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Create(ctx, job); err != nil && !apierrors.IsAlreadyExists(err) {
			return ctrl.Result{}, err
		}
		return r.setStatus(ctx, rs, wazuhv1alpha1.RestoreV5Restoring, "Restoring", "job "+job.Name+" restores the master volume", 15*time.Second)

	default: // Restoring
		job := &batchv1.Job{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: rs.Namespace, Name: rs.Name + "-restore"}, job); err != nil {
			if apierrors.IsNotFound(err) {
				return r.setStatus(ctx, rs, wazuhv1alpha1.RestoreV5Failed, "JobMissing", "the restore job is gone", 0)
			}
			return ctrl.Result{}, err
		}
		out, err := podTerminationMessage(ctx, r.Client, job)
		if err != nil {
			return ctrl.Result{}, err
		}
		now := &metav1.Time{Time: time.Now()}
		switch {
		case jobFinished(job, batchv1.JobComplete):
			rs.Status.Archive, rs.Status.CompletedAt = out, now
			r.event(rs, corev1.EventTypeNormal, "Restored", "restored "+out+"; the master starts again")
			return r.setStatus(ctx, rs, wazuhv1alpha1.RestoreV5Completed, "Restored", "restored "+out, 0)
		case jobFinished(job, batchv1.JobFailed):
			rs.Status.CompletedAt = now
			r.event(rs, corev1.EventTypeWarning, "RestoreFailed", lastLine(out))
			return r.setStatus(ctx, rs, wazuhv1alpha1.RestoreV5Failed, "JobFailed",
				"the restore failed, the master starts on its previous data: "+lastLine(out), 0)
		}
		return r.setStatus(ctx, rs, wazuhv1alpha1.RestoreV5Restoring, "Restoring", "job "+job.Name+" restores the master volume", 15*time.Second)
	}
}

// source returns the storage of the archive, its resolved prefix and the backup whose
// newest archive is used, or a message when the WazuhBackupV5 is missing.
func (r *WazuhRestoreV5Reconciler) source(ctx context.Context, rs *wazuhv1alpha1.WazuhRestoreV5, c *wazuhv1alpha1.WazuhClusterV5) (
	storage wazuhv1.BackupStorage, prefix, backupName, msg string, err error) {
	if rs.Spec.Source.Storage != nil {
		s := *rs.Spec.Source.Storage
		return s, wazuh5.ResolveBackupPrefix(s, c.Name, c.Namespace), "", "", nil
	}
	b := &wazuhv1alpha1.WazuhBackupV5{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: rs.Namespace, Name: rs.Spec.Source.BackupRef}, b); err != nil {
		if apierrors.IsNotFound(err) {
			return storage, "", "", "WazuhBackupV5 " + rs.Spec.Source.BackupRef + " not found", nil
		}
		return storage, "", "", "", err
	}
	// The archives sit under the prefix of the backed up cluster, maybe not this one.
	return b.Spec.Storage, wazuh5.ResolveBackupPrefix(b.Spec.Storage, b.Spec.ClusterRef.Name, b.Namespace), b.Name, "", nil
}

// activeRestore returns the restore that holds the master of c stopped, if any.
func activeRestore(ctx context.Context, cl client.Client, c *wazuhv1alpha1.WazuhClusterV5) (string, error) {
	list := &wazuhv1alpha1.WazuhRestoreV5List{}
	if err := cl.List(ctx, list, client.InNamespace(c.Namespace)); err != nil {
		return "", err
	}
	for i := range list.Items {
		if rs := &list.Items[i]; rs.Spec.ClusterRef.Name == c.Name && rs.Active() {
			return rs.Name, nil
		}
	}
	return "", nil
}

func (r *WazuhRestoreV5Reconciler) event(rs *wazuhv1alpha1.WazuhRestoreV5, kind, reason, msg string) {
	if r.Recorder != nil {
		r.Recorder.Event(rs, kind, reason, msg)
	}
}

func (r *WazuhRestoreV5Reconciler) setStatus(ctx context.Context, rs *wazuhv1alpha1.WazuhRestoreV5,
	phase, reason, msg string, requeue time.Duration) (ctrl.Result, error) {
	rs.Status.Phase, rs.Status.Message = phase, msg
	status := metav1.ConditionFalse
	if phase == wazuhv1alpha1.RestoreV5Completed {
		status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&rs.Status.Conditions, metav1.Condition{
		Type: "Complete", Status: status, Reason: reason, Message: msg, ObservedGeneration: rs.Generation,
	})
	if err := r.Status().Update(ctx, rs); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{Requeue: true}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// SetupWithManager registers the controller.
func (r *WazuhRestoreV5Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&wazuhv1alpha1.WazuhRestoreV5{}).
		Owns(&batchv1.Job{}).
		Named("wazuhrestorev5").
		Complete(r)
}
