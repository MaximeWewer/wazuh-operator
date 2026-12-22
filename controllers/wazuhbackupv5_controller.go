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
	"sort"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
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
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
)

// Backup phases.
const (
	backupV5Pending   = "Pending"
	backupV5Scheduled = "Scheduled"
	backupV5Running   = "Running"
	backupV5Completed = "Completed"
	backupV5Failed    = "Failed"
)

// WazuhBackupV5Reconciler runs the backups of Wazuh 5 managers as Jobs.
type WazuhBackupV5Reconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder
}

// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhbackupsv5,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhbackupsv5/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=batch,resources=jobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch

// Reconcile keeps the Job or CronJob of a backup and reports its runs.
func (r *WazuhBackupV5Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	b := &wazuhv1alpha1.WazuhBackupV5{}
	if err := r.Get(ctx, req.NamespacedName, b); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	c, msg, err := clusterForJobs(ctx, r.Client, b.Namespace, b.Spec.ClusterRef)
	if err != nil {
		return ctrl.Result{}, err
	}
	if c == nil {
		return r.setStatus(ctx, b, backupV5Pending, "ClusterNotFound", msg, time.Minute)
	}

	cronJob := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: b.Name, Namespace: b.Namespace}}
	if b.Spec.Schedule != "" {
		desired := wazuh5.BuildBackupCronJob(c, b)
		if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cronJob, func() error {
			cronJob.Labels, cronJob.Spec = desired.Labels, desired.Spec
			return controllerutil.SetControllerReference(b, cronJob, r.Scheme)
		}); err != nil {
			return ctrl.Result{}, err
		}
	} else {
		if err := client.IgnoreNotFound(r.Delete(ctx, cronJob)); err != nil {
			return ctrl.Result{}, err
		}
		job := wazuh5.BuildBackupJob(c, b)
		if err := controllerutil.SetControllerReference(b, job, r.Scheme); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Create(ctx, job); err != nil && !apierrors.IsAlreadyExists(err) {
			return ctrl.Result{}, err
		}
	}
	return r.reportRuns(ctx, b)
}

// reportRuns sets the status from the Jobs of the backup.
func (r *WazuhBackupV5Reconciler) reportRuns(ctx context.Context, b *wazuhv1alpha1.WazuhBackupV5) (ctrl.Result, error) {
	list := &batchv1.JobList{}
	if err := r.List(ctx, list, client.InNamespace(b.Namespace),
		client.MatchingLabels{"resources.wazuh.com/" + wazuh5.ComponentBackup: b.Name}); err != nil {
		return ctrl.Result{}, err
	}
	jobs := list.Items
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].CreationTimestamp.Before(&jobs[j].CreationTimestamp) })

	idle := backupV5Completed
	if b.Spec.Schedule != "" {
		idle = backupV5Scheduled
	}
	phase, reason, msg := idle, "Idle", "waiting for the schedule"
	if b.Spec.Schedule == "" {
		phase, reason, msg = backupV5Running, "Running", "the backup job is starting"
	}
	var warnings []string
	for i := range jobs {
		job := &jobs[i]
		switch {
		case jobFinished(job, batchv1.JobComplete):
			out, _ := r.jobMessage(ctx, job)
			var archive string
			archive, warnings = wazuh5.SplitTerminationMessage(out)
			b.Status.LastBackup = &wazuhv1alpha1.BackupV5Archive{Name: archive, Job: job.Name, CompletedAt: job.Status.CompletionTime}
			phase, reason, msg = idle, "Succeeded", "last backup: "+archive
			if len(warnings) > 0 {
				reason = "SucceededWithWarnings"
				msg += " (warning: " + strings.Join(warnings, "; ") + ")"
			}
		case jobFinished(job, batchv1.JobFailed):
			out, _ := r.jobMessage(ctx, job)
			b.Status.LastFailedJob = job.Name
			phase, reason, msg = backupV5Failed, "JobFailed", "job "+job.Name+" failed: "+lastLine(out)
		default:
			phase, reason, msg = backupV5Running, "Running", "job "+job.Name+" is running"
		}
	}
	// A run that fell back to a degraded copy (the periodic global.db
	// snapshot) succeeded, but its archive misses data: report it.
	degraded := metav1.Condition{Type: "Degraded", Status: metav1.ConditionFalse, Reason: "NoWarnings",
		Message: "the last backup ran without warnings", ObservedGeneration: b.Generation}
	if len(warnings) > 0 {
		degraded.Status, degraded.Reason, degraded.Message = metav1.ConditionTrue, "BackupWarnings", strings.Join(warnings, "; ")
	}
	meta.SetStatusCondition(&b.Status.Conditions, degraded)
	if phase == backupV5Failed && b.Spec.Schedule != "" {
		// The next run may succeed: the failure stays visible until then.
		reason = "LastRunFailed"
	}
	requeue := time.Duration(0)
	if phase == backupV5Running {
		requeue = 30 * time.Second
	}
	return r.setStatus(ctx, b, phase, reason, msg, requeue)
}

// jobMessage returns the termination message of the last pod of a Job: the archive name
// on success, the end of the log on failure.
func (r *WazuhBackupV5Reconciler) jobMessage(ctx context.Context, job *batchv1.Job) (string, error) {
	return podTerminationMessage(ctx, r.Client, job)
}

func podTerminationMessage(ctx context.Context, c client.Client, job *batchv1.Job) (string, error) {
	pods := &corev1.PodList{}
	if err := c.List(ctx, pods, client.InNamespace(job.Namespace), client.MatchingLabels{"job-name": job.Name}); err != nil {
		return "", err
	}
	var last *corev1.ContainerStateTerminated
	var lastTime metav1.Time
	for i := range pods.Items {
		for _, cs := range pods.Items[i].Status.ContainerStatuses {
			if t := cs.State.Terminated; t != nil && !t.FinishedAt.Before(&lastTime) {
				last, lastTime = t, t.FinishedAt
			}
		}
	}
	if last == nil {
		return "", nil
	}
	return strings.TrimSpace(last.Message), nil
}

func jobFinished(job *batchv1.Job, t batchv1.JobConditionType) bool {
	for _, c := range job.Status.Conditions {
		if c.Type == t && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if s == "" {
		return "see the job logs"
	}
	return s
}

// clusterForJobs returns the WazuhClusterV5 a backup or restore of namespace ns targets,
// or nil and why when it cannot be used: the jobs mount its volume, so it must be in ns.
func clusterForJobs(ctx context.Context, c client.Client, ns string, ref wazuhv1alpha1.ClusterV5Ref) (*wazuhv1alpha1.WazuhClusterV5, string, error) {
	if ref.Namespace != "" && ref.Namespace != ns {
		return nil, "the cluster must be in the namespace of this resource: its volume is mounted", nil
	}
	cluster := &wazuhv1alpha1.WazuhClusterV5{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: ref.Name}, cluster); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, "WazuhClusterV5 " + ref.Name + " not found", nil
		}
		return nil, "", err
	}
	return cluster, "", nil
}

func (r *WazuhBackupV5Reconciler) setStatus(ctx context.Context, b *wazuhv1alpha1.WazuhBackupV5,
	phase, reason, msg string, requeue time.Duration) (ctrl.Result, error) {
	b.Status.ObservedGeneration = b.Generation
	b.Status.Phase, b.Status.Message = phase, msg
	status := metav1.ConditionTrue
	if phase == backupV5Failed || phase == backupV5Pending {
		status = metav1.ConditionFalse
	}
	meta.SetStatusCondition(&b.Status.Conditions, metav1.Condition{
		Type: "Ready", Status: status, Reason: reason, Message: msg, ObservedGeneration: b.Generation,
	})
	if err := r.Status().Update(ctx, b); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{Requeue: true}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// SetupWithManager registers the controller.
func (r *WazuhBackupV5Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&wazuhv1alpha1.WazuhBackupV5{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&batchv1.CronJob{}).
		// Jobs of a CronJob belong to the CronJob: find their backup by label.
		Watches(&batchv1.Job{}, jobsByLabel("resources.wazuh.com/"+wazuh5.ComponentBackup)).
		Named("wazuhbackupv5").
		Complete(r)
}

// jobsByLabel enqueues the resource a Job names in its label.
func jobsByLabel(label string) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(_ context.Context, o client.Object) []reconcile.Request {
		name := o.GetLabels()[label]
		if name == "" {
			return nil
		}
		return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: o.GetNamespace(), Name: name}}}
	})
}
