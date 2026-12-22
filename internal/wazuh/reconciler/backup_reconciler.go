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
	"fmt"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"go.opentelemetry.io/otel/attribute"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/telemetry"
	"github.com/MaximeWewer/wazuh-operator/internal/utils"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/jobs"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

const (
	// WazuhBackupFinalizer is the finalizer for WazuhBackup resources
	WazuhBackupFinalizer = "wazuhbackup.wazuh.com/finalizer"
)

// BackupReconciler handles reconciliation of WazuhBackup resources
type BackupReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder
}

// NewBackupReconciler creates a new BackupReconciler
func NewBackupReconciler(c client.Client, scheme *runtime.Scheme, recorder record.EventRecorder) *BackupReconciler {
	return &BackupReconciler{
		Client:   c,
		Scheme:   scheme,
		Recorder: recorder,
	}
}

// Reconcile reconciles a WazuhBackup resource
func (r *BackupReconciler) Reconcile(ctx context.Context, backup *wazuhv1.WazuhBackup) (err error) {
	ctx, span := telemetry.Tracer().Start(ctx, "BackupReconciler.Reconcile",
		telemetry.WithAttributes(
			attribute.String("resource.name", backup.Name),
			attribute.String("resource.namespace", backup.Namespace),
		))
	defer span.End()
	defer func() {
		if err != nil {
			telemetry.RecordError(span, err)
		}
	}()

	log := logf.FromContext(ctx)

	// Handle finalizer
	if !controllerutil.ContainsFinalizer(backup, WazuhBackupFinalizer) {
		controllerutil.AddFinalizer(backup, WazuhBackupFinalizer)
		if err := r.Update(ctx, backup); err != nil {
			return fmt.Errorf("failed to add finalizer: %w", err)
		}
	}

	// Check if being deleted
	if !backup.DeletionTimestamp.IsZero() {
		return r.handleDeletion(ctx, backup)
	}

	// Validate the referenced WazuhCluster exists.
	// Cluster namespace comes from spec.clusterRef.namespace (cross-NS supported).
	cluster := &wazuhv1.WazuhCluster{}
	clusterKey := types.NamespacedName{
		Name:      backup.Spec.ClusterRef.Name,
		Namespace: backup.Spec.ClusterRef.Namespace,
	}
	if err := r.Get(ctx, clusterKey, cluster); err != nil {
		if errors.IsNotFound(err) {
			r.recordEvent(backup, corev1.EventTypeWarning, "SyncFailed", fmt.Sprintf("WazuhCluster '%s' not found", backup.Spec.ClusterRef.Name))
			return r.updateStatus(ctx, backup, wazuhv1.BackupPhaseFailed,
				fmt.Sprintf("WazuhCluster '%s' not found", backup.Spec.ClusterRef.Name))
		}
		r.recordEvent(backup, corev1.EventTypeWarning, "SyncFailed", fmt.Sprintf("Failed to get WazuhCluster: %v", err))
		return fmt.Errorf("failed to get WazuhCluster: %w", err)
	}

	// Validate credentials secret exists (if specified)
	if backup.Spec.Storage.CredentialsSecret != nil {
		credsSecret := &corev1.Secret{}
		credsKey := types.NamespacedName{
			Name:      backup.Spec.Storage.CredentialsSecret.Name,
			Namespace: backup.Namespace,
		}
		if err := r.Get(ctx, credsKey, credsSecret); err != nil {
			if errors.IsNotFound(err) {
				r.recordEvent(backup, corev1.EventTypeWarning, "SyncFailed", fmt.Sprintf("Credentials Secret '%s' not found", backup.Spec.Storage.CredentialsSecret.Name))
				return r.updateStatus(ctx, backup, wazuhv1.BackupPhaseFailed,
					fmt.Sprintf("Credentials Secret '%s' not found", backup.Spec.Storage.CredentialsSecret.Name))
			}
			return fmt.Errorf("failed to get credentials Secret: %w", err)
		}
	}

	// Build RBAC resources
	builder := jobs.NewBackupJobBuilder(backup)
	if err := r.reconcileRBAC(ctx, backup, builder); err != nil {
		r.recordEvent(backup, corev1.EventTypeWarning, "SyncFailed", fmt.Sprintf("Failed to reconcile RBAC: %v", err))
		return fmt.Errorf("failed to reconcile RBAC: %w", err)
	}

	// Reconcile Job or CronJob based on schedule
	if backup.IsScheduled() {
		if err := r.reconcileCronJob(ctx, backup, builder); err != nil {
			r.recordEvent(backup, corev1.EventTypeWarning, "SyncFailed", fmt.Sprintf("Failed to reconcile CronJob: %v", err))
			return fmt.Errorf("failed to reconcile CronJob: %w", err)
		}
	} else {
		if err := r.reconcileJob(ctx, backup, builder); err != nil {
			r.recordEvent(backup, corev1.EventTypeWarning, "SyncFailed", fmt.Sprintf("Failed to reconcile Job: %v", err))
			return fmt.Errorf("failed to reconcile Job: %w", err)
		}
	}

	// Update status from the outcome of the backup Jobs
	backupJobs, err := r.backupJobs(ctx, backup, builder)
	if err != nil {
		return fmt.Errorf("failed to list backup Jobs: %w", err)
	}
	phase, message, last := backupStatusFromJobs(backup.IsScheduled(), backupJobs)
	if last != nil {
		backup.Status.LastBackup = last
	}
	if backup.Spec.Suspend {
		phase = wazuhv1.BackupPhaseSuspended
		message = "Backup suspended"
	}

	r.recordEvent(backup, corev1.EventTypeNormal, "Synced", fmt.Sprintf("Backup reconciled successfully (%s)", message))
	log.Info("Successfully reconciled WazuhBackup", "name", backup.Name, "phase", phase)
	return r.updateStatus(ctx, backup, phase, message)
}

// recordEvent emits an event if the recorder is available
func (r *BackupReconciler) recordEvent(backup *wazuhv1.WazuhBackup, eventType, reason, message string) {
	if r.Recorder != nil {
		r.Recorder.Event(backup, eventType, reason, message)
	}
}

// reconcileRBAC ensures ServiceAccount, Role, and RoleBinding exist
func (r *BackupReconciler) reconcileRBAC(ctx context.Context, backup *wazuhv1.WazuhBackup, builder *jobs.BackupJobBuilder) error {
	log := logf.FromContext(ctx)

	if builder.ShouldCreateServiceAccount() {
		// Reconcile ServiceAccount
		sa := builder.BuildServiceAccount()
		if err := controllerutil.SetControllerReference(backup, sa, r.Scheme); err != nil {
			return fmt.Errorf("failed to set controller reference on ServiceAccount: %w", err)
		}
		if err := r.createOrUpdate(ctx, sa); err != nil {
			return fmt.Errorf("failed to reconcile ServiceAccount: %w", err)
		}
		log.V(1).Info("Reconciled ServiceAccount", "name", sa.Name)
	} else {
		log.V(1).Info("Skipping ServiceAccount creation for backup", "name", backup.Name)
	}

	// Reconcile Role
	role := builder.BuildRole()
	if err := controllerutil.SetControllerReference(backup, role, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference on Role: %w", err)
	}
	if err := r.createOrUpdate(ctx, role); err != nil {
		return fmt.Errorf("failed to reconcile Role: %w", err)
	}
	log.V(1).Info("Reconciled Role", "name", role.Name)

	// Reconcile RoleBinding
	rb := builder.BuildRoleBinding()
	if err := controllerutil.SetControllerReference(backup, rb, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference on RoleBinding: %w", err)
	}
	if err := r.createOrUpdate(ctx, rb); err != nil {
		return fmt.Errorf("failed to reconcile RoleBinding: %w", err)
	}
	log.V(1).Info("Reconciled RoleBinding", "name", rb.Name)

	return nil
}

// reconcileCronJob creates or updates the CronJob for scheduled backups
func (r *BackupReconciler) reconcileCronJob(ctx context.Context, backup *wazuhv1.WazuhBackup, builder *jobs.BackupJobBuilder) error {
	log := logf.FromContext(ctx)

	cronJob := builder.BuildCronJob()
	if err := controllerutil.SetControllerReference(backup, cronJob, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference on CronJob: %w", err)
	}

	// Check if exists
	existing := &batchv1.CronJob{}
	err := r.Get(ctx, types.NamespacedName{Name: cronJob.Name, Namespace: cronJob.Namespace}, existing)
	if err != nil {
		if errors.IsNotFound(err) {
			// Create new CronJob
			if err := r.Create(ctx, cronJob); err != nil {
				return fmt.Errorf("failed to create CronJob: %w", err)
			}
			log.Info("Created CronJob", "name", cronJob.Name)
			backup.Status.CronJobName = cronJob.Name
			return nil
		}
		return err
	}

	// Skip update if nothing changed
	if apiequality.Semantic.DeepEqual(existing.Spec, cronJob.Spec) &&
		mapsEqual(existing.Labels, cronJob.Labels) {
		backup.Status.CronJobName = cronJob.Name
		return nil
	}

	// Update existing CronJob
	existing.Spec = cronJob.Spec
	existing.Labels = cronJob.Labels
	if err := r.Update(ctx, existing); err != nil {
		return fmt.Errorf("failed to update CronJob: %w", err)
	}
	log.Info("Updated CronJob", "name", cronJob.Name)
	backup.Status.CronJobName = cronJob.Name

	return nil
}

// reconcileJob creates the one-shot Job for immediate backup
func (r *BackupReconciler) reconcileJob(ctx context.Context, backup *wazuhv1.WazuhBackup, builder *jobs.BackupJobBuilder) error {
	log := logf.FromContext(ctx)

	job := builder.BuildJob()
	if err := controllerutil.SetControllerReference(backup, job, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference on Job: %w", err)
	}

	// Check if exists
	existing := &batchv1.Job{}
	err := r.Get(ctx, types.NamespacedName{Name: job.Name, Namespace: job.Namespace}, existing)
	if err != nil {
		if errors.IsNotFound(err) {
			// Create new Job
			if err := r.Create(ctx, job); err != nil {
				return fmt.Errorf("failed to create Job: %w", err)
			}
			log.Info("Created Job", "name", job.Name)
			backup.Status.JobName = job.Name
			return nil
		}
		return err
	}

	// Job already exists: its outcome is read by syncJobStatus
	backup.Status.JobName = existing.Name

	return nil
}

// backupJobs returns the Jobs running this backup: the one-shot Job, or the
// Jobs spawned by the backup CronJob (found by owner reference).
func (r *BackupReconciler) backupJobs(ctx context.Context, backup *wazuhv1.WazuhBackup, builder *jobs.BackupJobBuilder) ([]batchv1.Job, error) {
	if !backup.IsScheduled() {
		job := &batchv1.Job{}
		err := r.Get(ctx, types.NamespacedName{Name: builder.BuildJob().Name, Namespace: backup.Namespace}, job)
		if errors.IsNotFound(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return []batchv1.Job{*job}, nil
	}

	cronJobName := builder.BuildCronJob().Name
	list := &batchv1.JobList{}
	if err := r.List(ctx, list, client.InNamespace(backup.Namespace)); err != nil {
		return nil, err
	}
	var owned []batchv1.Job
	for _, job := range list.Items {
		for _, ref := range job.OwnerReferences {
			if ref.Kind == "CronJob" && ref.Name == cronJobName {
				owned = append(owned, job)
				break
			}
		}
	}
	return owned, nil
}

// backupStatusFromJobs derives the phase, message and last backup from the
// JobComplete/JobFailed conditions of the backup Jobs. last is nil when no
// Job has finished yet.
func backupStatusFromJobs(scheduled bool, backupJobs []batchv1.Job) (wazuhv1.BackupPhase, string, *wazuhv1.BackupInfo) {
	sortJobsNewestFirst(backupJobs)

	var last *wazuhv1.BackupInfo
	for i := range backupJobs {
		o := outcomeOfJob(&backupJobs[i])
		if !o.finished {
			continue
		}
		last = &wazuhv1.BackupInfo{Time: o.time, Duration: o.duration}
		if o.succeeded {
			last.Status = constants.BackupStatusSuccess
			last.Message = "Backup completed successfully"
		} else {
			last.Status = constants.BackupStatusFailed
			last.Message = fmt.Sprintf("Backup job %s failed: %s", backupJobs[i].Name, o.message)
		}
		break
	}
	running := len(backupJobs) > 0 && !outcomeOfJob(&backupJobs[0]).finished

	if last != nil && last.Status == constants.BackupStatusFailed && !running {
		return wazuhv1.BackupPhaseFailed, last.Message, last
	}
	if scheduled {
		if running {
			return wazuhv1.BackupPhaseActive, "Backup scheduled (run in progress)", last
		}
		return wazuhv1.BackupPhaseActive, "Backup scheduled", last
	}
	switch {
	case running:
		return wazuhv1.BackupPhasePending, "Backup job running", last
	case last != nil:
		return wazuhv1.BackupPhaseActive, last.Message, last
	default:
		return wazuhv1.BackupPhasePending, "One-shot backup job created", nil
	}
}

// createOrUpdate creates or updates a resource
func (r *BackupReconciler) createOrUpdate(ctx context.Context, obj client.Object) error {
	existing, ok := obj.DeepCopyObject().(client.Object)
	if !ok {
		return fmt.Errorf("failed to deep copy object")
	}
	err := r.Get(ctx, types.NamespacedName{Name: obj.GetName(), Namespace: obj.GetNamespace()}, existing)
	if err != nil {
		if errors.IsNotFound(err) {
			return r.Create(ctx, obj)
		}
		return err
	}

	// Update based on type
	switch o := obj.(type) {
	case *corev1.ServiceAccount:
		if e, ok := existing.(*corev1.ServiceAccount); ok {
			e.Labels = o.Labels
			return r.Update(ctx, e)
		}
	case *rbacv1.Role:
		if e, ok := existing.(*rbacv1.Role); ok {
			e.Labels = o.Labels
			e.Rules = o.Rules
			return r.Update(ctx, e)
		}
	case *rbacv1.RoleBinding:
		if e, ok := existing.(*rbacv1.RoleBinding); ok {
			e.Labels = o.Labels
			e.RoleRef = o.RoleRef
			e.Subjects = o.Subjects
			return r.Update(ctx, e)
		}
	}

	return nil
}

// handleDeletion handles cleanup when the WazuhBackup is deleted
func (r *BackupReconciler) handleDeletion(ctx context.Context, backup *wazuhv1.WazuhBackup) error {
	log := logf.FromContext(ctx)

	log.Info("Handling deletion of WazuhBackup", "name", backup.Name)

	// Kubernetes garbage collection will handle owned resources (Job, CronJob, RBAC)
	// Remove the finalizer
	r.recordEvent(backup, corev1.EventTypeNormal, "Deleted", "Backup resources cleaned up")
	if err := utils.RetryOnConflict(ctx, func() error {
		latest := &wazuhv1.WazuhBackup{}
		if err := r.Get(ctx, types.NamespacedName{Name: backup.Name, Namespace: backup.Namespace}, latest); err != nil {
			return err
		}
		controllerutil.RemoveFinalizer(latest, WazuhBackupFinalizer)
		return r.Update(ctx, latest)
	}); err != nil {
		return fmt.Errorf("failed to remove finalizer: %w", err)
	}

	log.Info("Successfully cleaned up WazuhBackup", "name", backup.Name)
	return nil
}

// updateStatus updates the WazuhBackup status with retry on conflict
func (r *BackupReconciler) updateStatus(ctx context.Context, backup *wazuhv1.WazuhBackup, phase wazuhv1.BackupPhase, message string) error {
	backup.Status.Phase = phase
	backup.Status.Message = message
	backup.Status.ObservedGeneration = backup.Generation

	// Set condition
	conditionStatus := metav1.ConditionTrue
	reason := "BackupReady"
	switch phase {
	case wazuhv1.BackupPhaseFailed:
		conditionStatus = metav1.ConditionFalse
		reason = "BackupFailed"
	case wazuhv1.BackupPhaseSuspended:
		conditionStatus = metav1.ConditionFalse
		reason = "BackupSuspended"
	case wazuhv1.BackupPhasePending:
		conditionStatus = metav1.ConditionFalse
		reason = "BackupPending"
	}

	meta.SetStatusCondition(&backup.Status.Conditions, metav1.Condition{
		Type:               constants.ConditionTypeBackupScheduled,
		Status:             conditionStatus,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: backup.Generation,
	})

	desiredStatus := backup.Status
	return utils.RetryOnConflict(ctx, func() error {
		latest := &wazuhv1.WazuhBackup{}
		if err := r.Get(ctx, types.NamespacedName{Name: backup.Name, Namespace: backup.Namespace}, latest); err != nil {
			return err
		}
		if apiequality.Semantic.DeepEqual(latest.Status, desiredStatus) {
			return nil
		}
		latest.Status = desiredStatus
		if err := r.Status().Update(ctx, latest); err != nil {
			return err
		}
		backup.Status = latest.Status
		return nil
	})
}

// Delete handles cleanup when a WazuhBackup CRD is deleted (called by controller)
func (r *BackupReconciler) Delete(ctx context.Context, backup *wazuhv1.WazuhBackup) error {
	return r.handleDeletion(ctx, backup)
}
