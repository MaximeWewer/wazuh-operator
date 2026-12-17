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
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/podexec"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

const (
	migrationFinalizer = "resources.wazuh.com/migration"
	// migrationRestartGrace lets the target master save the group memberships
	// on the way down: with the default grace period they can be lost.
	migrationRestartGrace = int64(120)
	migrationOutputLimit  = 4000
)

// WazuhMigrationReconciler moves the agent identity of a Wazuh 4.14 cluster
// to a Wazuh 5 cluster, as the Kubernetes migration guide does by hand: stop
// the 4.14 managers, export in a pod running the 4.14 image on the master
// volume, import in the Wazuh 5 master, restart it, then check.
type WazuhMigrationReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder
	Exec     podexec.Executor
	// Now returns the current time; tests replace it.
	Now func() time.Time
}

func (r *WazuhMigrationReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhmigrations,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhmigrations/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhmigrations/finalizers,verbs=update
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhclusters,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch;create;delete
// +kubebuilder:rbac:groups="",resources=pods/exec,verbs=create

// Reconcile moves a migration one step forward.
func (r *WazuhMigrationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	m := &wazuhv1alpha1.WazuhMigration{}
	if err := r.Get(ctx, req.NamespacedName, m); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !m.DeletionTimestamp.IsZero() {
		if err := r.releaseSource(ctx, m); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.deleteExportPod(ctx, m); err != nil {
			return ctrl.Result{}, err
		}
		before := m.DeepCopy()
		if controllerutil.RemoveFinalizer(m, migrationFinalizer) {
			return ctrl.Result{}, r.patchFinalizers(ctx, m, before)
		}
		return ctrl.Result{}, nil
	}
	before := m.DeepCopy()
	if controllerutil.AddFinalizer(m, migrationFinalizer) {
		if err := r.patchFinalizers(ctx, m, before); err != nil {
			return ctrl.Result{}, err
		}
	}

	switch m.Status.Phase {
	case "", wazuhv1alpha1.MigrationPhasePending:
		return r.start(ctx, m)
	case wazuhv1alpha1.MigrationPhaseStoppingSource:
		return r.waitSourceStopped(ctx, m)
	case wazuhv1alpha1.MigrationPhaseExporting:
		return r.exportAndImport(ctx, m)
	case wazuhv1alpha1.MigrationPhaseImporting:
		// The operator stopped in the middle of an import: running it again
		// on a half-imported target is not safe without a look first.
		return r.fail(ctx, m, "the import was interrupted: check the target with wazuh-migrate-identity.py check, "+
			"then delete this WazuhMigration and create another one", "")
	case wazuhv1alpha1.MigrationPhaseRestarting:
		return r.restartTarget(ctx, m)
	case wazuhv1alpha1.MigrationPhaseChecking:
		return r.check(ctx, m)
	}
	return ctrl.Result{}, nil
}

// patchFinalizers sends the finalizers alone. An update sends the whole object
// without its false and empty fields: the API server takes a "dryRun: false" that
// disappears for a change of the immutable spec, and refuses it.
func (r *WazuhMigrationReconciler) patchFinalizers(ctx context.Context, m, before *wazuhv1alpha1.WazuhMigration) error {
	return r.Patch(ctx, m, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}

func (r *WazuhMigrationReconciler) setPhase(ctx context.Context, m *wazuhv1alpha1.WazuhMigration, phase, message string) error {
	m.Status.Phase, m.Status.Message = phase, message
	return r.Status().Update(ctx, m)
}

func (r *WazuhMigrationReconciler) fail(ctx context.Context, m *wazuhv1alpha1.WazuhMigration, message, output string) (ctrl.Result, error) {
	if output != "" {
		m.Status.Output = wazuh5.TailOutput(output, migrationOutputLimit)
	}
	m.Status.CompletedAt = &metav1.Time{Time: r.now()}
	r.event(m, corev1.EventTypeWarning, "MigrationFailed", message)
	if err := r.deleteExportPod(ctx, m); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, r.setPhase(ctx, m, wazuhv1alpha1.MigrationPhaseFailed, message)
}

func (r *WazuhMigrationReconciler) event(m *wazuhv1alpha1.WazuhMigration, kind, reason, msg string) {
	if r.Recorder != nil {
		r.Recorder.Event(m, kind, reason, msg)
	}
}

func (r *WazuhMigrationReconciler) target(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) (*wazuhv1alpha1.WazuhClusterV5, error) {
	ns := m.Spec.Target.Namespace
	if ns == "" {
		ns = m.Namespace
	}
	c := &wazuhv1alpha1.WazuhClusterV5{}
	return c, r.Get(ctx, types.NamespacedName{Namespace: ns, Name: m.Spec.Target.Name}, c)
}

// start checks both clusters and stops the 4.14 managers.
func (r *WazuhMigrationReconciler) start(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) (ctrl.Result, error) {
	source := &wazuhv1.WazuhCluster{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: m.Spec.Source.Name}, source); err != nil {
		if apierrors.IsNotFound(err) {
			return r.fail(ctx, m, fmt.Sprintf("source WazuhCluster %s not found in %s", m.Spec.Source.Name, m.Namespace), "")
		}
		return ctrl.Result{}, err
	}
	if !strings.HasPrefix(source.Spec.Version, "4.14.") {
		return r.fail(ctx, m, fmt.Sprintf("the source runs Wazuh %s: the migration starts from 4.14", source.Spec.Version), "")
	}
	target, err := r.target(ctx, m)
	if apierrors.IsNotFound(err) {
		return r.fail(ctx, m, fmt.Sprintf("target WazuhClusterV5 %s not found", m.Spec.Target.Name), "")
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	if target.Status.Phase != PhaseV5Ready {
		if m.Status.Phase == "" || m.Status.Message == "" {
			if err := r.setPhase(ctx, m, wazuhv1alpha1.MigrationPhasePending, "waiting for the target cluster to be ready"); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}
	if by := source.Annotations[wazuhv1.AnnotationManagersStoppedBy]; by != "" && by != m.Name {
		return r.fail(ctx, m, fmt.Sprintf("the managers of %s are already stopped by %s", source.Name, by), "")
	}

	patch := client.MergeFrom(source.DeepCopy())
	if source.Annotations == nil {
		source.Annotations = map[string]string{}
	}
	source.Annotations[wazuhv1.AnnotationManagersStoppedBy] = m.Name
	if err := r.Patch(ctx, source, patch); err != nil {
		return ctrl.Result{}, err
	}
	r.event(m, corev1.EventTypeNormal, "SourceStopping", "stopping the managers of "+source.Name)
	m.Status.StartedAt = &metav1.Time{Time: r.now()}
	return ctrl.Result{RequeueAfter: 5 * time.Second}, r.setPhase(ctx, m, wazuhv1alpha1.MigrationPhaseStoppingSource,
		"stopping the 4.14 managers")
}

// releaseSource lets the 4.14 managers start again.
func (r *WazuhMigrationReconciler) releaseSource(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) error {
	source := &wazuhv1.WazuhCluster{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: m.Spec.Source.Name}, source); err != nil {
		return client.IgnoreNotFound(err)
	}
	if source.Annotations[wazuhv1.AnnotationManagersStoppedBy] != m.Name {
		return nil
	}
	patch := client.MergeFrom(source.DeepCopy())
	delete(source.Annotations, wazuhv1.AnnotationManagersStoppedBy)
	return r.Patch(ctx, source, patch)
}

// waitSourceStopped waits for the 4.14 manager pods to be gone, then starts
// the export pod on the master volume.
func (r *WazuhMigrationReconciler) waitSourceStopped(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) (ctrl.Result, error) {
	src := m.Spec.Source.Name
	for _, sts := range []string{src + "-manager-master", src + "-manager-worker"} {
		s := &appsv1.StatefulSet{}
		err := r.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: sts}, s)
		if apierrors.IsNotFound(err) && sts == src+"-manager-master" {
			return r.fail(ctx, m, "the source has no manager master StatefulSet to read", "")
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		if err == nil && (s.Spec.Replicas == nil || *s.Spec.Replicas != 0 || s.Status.Replicas != 0) {
			return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
		}
	}
	err := r.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: src + "-manager-master-0"}, &corev1.Pod{})
	if err == nil {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	if !apierrors.IsNotFound(err) {
		return ctrl.Result{}, err
	}

	if err := r.ensureExportPod(ctx, m); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: 5 * time.Second}, r.setPhase(ctx, m, wazuhv1alpha1.MigrationPhaseExporting,
		"reading the 4.14 master volume")
}

func (r *WazuhMigrationReconciler) ensureExportPod(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) error {
	err := r.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: wazuh5.ExportPodName(m)}, &corev1.Pod{})
	if err == nil || !apierrors.IsNotFound(err) {
		return err
	}
	master := &appsv1.StatefulSet{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: m.Spec.Source.Name + "-manager-master"}, master); err != nil {
		return fmt.Errorf("source master StatefulSet: %w", err)
	}
	image := ""
	for _, c := range master.Spec.Template.Spec.Containers {
		if c.Name == constants.ContainerNameWazuhManager || image == "" {
			image = c.Image
		}
	}
	target, err := r.target(ctx, m)
	if err != nil {
		return err
	}
	pod := wazuh5.BuildExportPod(m, image, wazuh5.MigrationScriptURL(m, target.Spec.Version))
	pod.Spec.ImagePullSecrets = master.Spec.Template.Spec.ImagePullSecrets
	if err := controllerutil.SetControllerReference(m, pod, r.Scheme); err != nil {
		return err
	}
	return client.IgnoreAlreadyExists(r.Create(ctx, pod))
}

func (r *WazuhMigrationReconciler) deleteExportPod(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) error {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: m.Namespace, Name: wazuh5.ExportPodName(m)}}
	return client.IgnoreNotFound(r.Delete(ctx, pod))
}

// exportReady returns the export pod once it is ready, or a message to wait.
func (r *WazuhMigrationReconciler) exportReady(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) (bool, string, error) {
	pod := &corev1.Pod{}
	err := r.Get(ctx, types.NamespacedName{Namespace: m.Namespace, Name: wazuh5.ExportPodName(m)}, pod)
	if apierrors.IsNotFound(err) {
		return false, "", r.ensureExportPod(ctx, m)
	}
	if err != nil {
		return false, "", err
	}
	if pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded {
		return false, fmt.Sprintf("the export pod %s stopped: see its logs (no access to the script URL?)", pod.Name), nil
	}
	return podReady(pod), "", nil
}

// targetMaster returns the name and namespace of the Wazuh 5 master pod once ready.
func (r *WazuhMigrationReconciler) targetMaster(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) (*corev1.Pod, error) {
	target, err := r.target(ctx, m)
	if err != nil {
		return nil, err
	}
	pod := &corev1.Pod{}
	err = r.Get(ctx, types.NamespacedName{Namespace: target.Namespace, Name: target.Name + "-manager-master-0"}, pod)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	return pod, err
}

func output(res *podexec.Result) string {
	return strings.TrimSpace(string(res.Stdout) + "\n" + string(res.Stderr))
}

// carryBundle exports, then copies the bundle and the script to the target master.
func (r *WazuhMigrationReconciler) carryBundle(ctx context.Context, m *wazuhv1alpha1.WazuhMigration, target *corev1.Pod, export bool) (string, error) {
	exportPod := wazuh5.ExportPodName(m)
	var log string
	if export {
		res, err := r.Exec.Exec(ctx, m.Namespace, exportPod, wazuh5.ExportContainer, wazuh5.ExportCommand(m), nil)
		if err != nil {
			return "", err
		}
		log = output(res)
		if res.ExitCode != 0 {
			return log, fmt.Errorf("export failed (exit %d)", res.ExitCode)
		}
	}
	bundle, err := r.Exec.Exec(ctx, m.Namespace, exportPod, wazuh5.ExportContainer, wazuh5.BundleTarCommand(), nil)
	if err == nil && bundle.ExitCode != 0 {
		err = fmt.Errorf("reading the bundle failed: %s", output(&podexec.Result{Stderr: bundle.Stderr}))
	}
	if err != nil {
		return log, err
	}
	script, err := r.Exec.Exec(ctx, m.Namespace, exportPod, wazuh5.ExportContainer, wazuh5.ReadScriptCommand(), nil)
	if err == nil && script.ExitCode != 0 {
		err = fmt.Errorf("reading the script failed: %s", output(&podexec.Result{Stderr: script.Stderr}))
	}
	if err != nil {
		return log, err
	}
	for _, step := range []struct {
		cmd   []string
		stdin []byte
	}{{wazuh5.StageScriptCommand(), script.Stdout}, {wazuh5.UnpackBundleCommand(), bundle.Stdout}} {
		res, err := r.Exec.Exec(ctx, target.Namespace, target.Name, wazuh5.MasterContainer, step.cmd, bytes.NewReader(step.stdin))
		if err == nil && res.ExitCode != 0 {
			err = fmt.Errorf("copy to %s failed: %s", target.Name, output(res))
		}
		if err != nil {
			return log, err
		}
	}
	return log, nil
}

func (r *WazuhMigrationReconciler) cleanupTarget(ctx context.Context, target *corev1.Pod) {
	_, _ = r.Exec.Exec(ctx, target.Namespace, target.Name, wazuh5.MasterContainer, wazuh5.CleanupCommand(), nil)
}

// exportAndImport runs the export and the import in one pass: the bundle
// only exists in memory and in the two pods.
func (r *WazuhMigrationReconciler) exportAndImport(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) (ctrl.Result, error) {
	ready, stopped, err := r.exportReady(ctx, m)
	if err != nil {
		return ctrl.Result{}, err
	}
	if stopped != "" {
		return r.fail(ctx, m, stopped, "")
	}
	if !ready {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	target, err := r.targetMaster(ctx, m)
	if err != nil {
		return ctrl.Result{}, err
	}
	if target == nil || !podReady(target) {
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}

	exportLog, err := r.carryBundle(ctx, m, target, true)
	if err != nil {
		r.cleanupTarget(ctx, target)
		return r.fail(ctx, m, err.Error(), exportLog)
	}
	if err := r.setPhase(ctx, m, wazuhv1alpha1.MigrationPhaseImporting, "importing into "+target.Name); err != nil {
		r.cleanupTarget(ctx, target)
		return ctrl.Result{}, err
	}
	res, err := r.Exec.Exec(ctx, target.Namespace, target.Name, wazuh5.MasterContainer, wazuh5.ImportCommand(m), nil)
	r.cleanupTarget(ctx, target)
	if err != nil {
		return r.fail(ctx, m, "import: "+err.Error(), exportLog)
	}
	log := output(res)
	m.Status.Output = wazuh5.TailOutput(exportLog+"\n\n"+log, migrationOutputLimit)
	if res.ExitCode > 1 {
		return r.fail(ctx, m, fmt.Sprintf("the import refused to run (exit %d)", res.ExitCode), "")
	}

	summary := wazuh5.ImportSummary(log)
	if res.ExitCode == 1 {
		summary = strings.TrimSpace(summary + "; the manager refused some items, see the output")
	}
	if m.Spec.DryRun {
		if err := r.releaseSource(ctx, m); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.deleteExportPod(ctx, m); err != nil {
			return ctrl.Result{}, err
		}
		m.Status.CompletedAt = &metav1.Time{Time: r.now()}
		r.event(m, corev1.EventTypeNormal, "MigrationDryRun", "dry run complete, the 4.14 managers start again")
		return ctrl.Result{}, r.setPhase(ctx, m, wazuhv1alpha1.MigrationPhaseCompleted,
			"dry run complete, nothing changed; the 4.14 managers start again")
	}
	r.event(m, corev1.EventTypeNormal, "MigrationImported", summary)
	return ctrl.Result{Requeue: true}, r.setPhase(ctx, m, wazuhv1alpha1.MigrationPhaseRestarting,
		strings.TrimSpace(summary+"; restarting "+target.Name+" to save the group memberships"))
}

// restartTarget restarts the Wazuh 5 master with a long grace period, then
// sets the API passwords back after an import with RBAC.
func (r *WazuhMigrationReconciler) restartTarget(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) (ctrl.Result, error) {
	target, err := r.targetMaster(ctx, m)
	if err != nil {
		return ctrl.Result{}, err
	}
	if m.Status.RestartedAt == nil {
		if target != nil {
			if err := client.IgnoreNotFound(r.Delete(ctx, target, client.GracePeriodSeconds(migrationRestartGrace))); err != nil {
				return ctrl.Result{}, err
			}
		}
		m.Status.RestartedAt = &metav1.Time{Time: r.now()}
		return ctrl.Result{RequeueAfter: 10 * time.Second}, r.Status().Update(ctx, m)
	}
	if target == nil || !target.DeletionTimestamp.IsZero() || !podReady(target) ||
		target.CreationTimestamp.Before(m.Status.RestartedAt) {
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	if m.Spec.WithRBAC {
		res, err := r.Exec.Exec(ctx, target.Namespace, target.Name, wazuh5.MasterContainer, wazuh5.ResetAPIPasswordsCommand(), nil)
		if err != nil {
			return ctrl.Result{}, err
		}
		if res.ExitCode != 0 {
			return r.fail(ctx, m, "setting the wazuh and wazuh-internal-client passwords back failed", output(res))
		}
	}
	return ctrl.Result{Requeue: true}, r.setPhase(ctx, m, wazuhv1alpha1.MigrationPhaseChecking, "comparing the target with the bundle")
}

// check compares the target with the bundle, still in the export pod.
func (r *WazuhMigrationReconciler) check(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) (ctrl.Result, error) {
	ready, stopped, err := r.exportReady(ctx, m)
	if err != nil {
		return ctrl.Result{}, err
	}
	if stopped != "" {
		return r.fail(ctx, m, stopped, "")
	}
	target, err := r.targetMaster(ctx, m)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !ready || target == nil || !podReady(target) {
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	// A recreated export pod has no bundle yet: export again, the source is still stopped.
	if _, err := r.carryBundle(ctx, m, target, !r.bundleExists(ctx, m)); err != nil {
		r.cleanupTarget(ctx, target)
		return r.fail(ctx, m, err.Error(), "")
	}
	res, err := r.Exec.Exec(ctx, target.Namespace, target.Name, wazuh5.MasterContainer, wazuh5.CheckCommand(), nil)
	r.cleanupTarget(ctx, target)
	if err != nil {
		return ctrl.Result{}, err
	}
	log := output(res)
	if res.ExitCode != 0 {
		return r.fail(ctx, m, fmt.Sprintf("the target does not match the bundle (exit %d)", res.ExitCode), log)
	}
	m.Status.Output = wazuh5.TailOutput(m.Status.Output+"\n\n"+log, migrationOutputLimit)
	m.Status.CompletedAt = &metav1.Time{Time: r.now()}
	if err := r.deleteExportPod(ctx, m); err != nil {
		return ctrl.Result{}, err
	}
	msg := fmt.Sprintf("the target matches the bundle. Point the agents to %s; the 4.14 managers stay stopped "+
		"until this WazuhMigration is deleted", m.Spec.Target.Name)
	r.event(m, corev1.EventTypeNormal, "MigrationCompleted", msg)
	return ctrl.Result{}, r.setPhase(ctx, m, wazuhv1alpha1.MigrationPhaseCompleted, msg)
}

func (r *WazuhMigrationReconciler) bundleExists(ctx context.Context, m *wazuhv1alpha1.WazuhMigration) bool {
	res, err := r.Exec.Exec(ctx, m.Namespace, wazuh5.ExportPodName(m), wazuh5.ExportContainer,
		[]string{"test", "-f", wazuh5.MigrationBundleDir + "/manifest.json"}, nil)
	return err == nil && res.ExitCode == 0
}

// SetupWithManager registers the controller.
func (r *WazuhMigrationReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&wazuhv1alpha1.WazuhMigration{}).
		Owns(&corev1.Pod{}).
		Complete(r)
}

func podReady(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}
