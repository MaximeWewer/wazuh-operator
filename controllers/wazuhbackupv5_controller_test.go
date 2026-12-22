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
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
)

var _ = Describe("WazuhBackupV5 and WazuhRestoreV5 controllers", func() {
	var (
		ctx       context.Context
		namespace string
		cluster   *WazuhClusterV5Reconciler
		backup    *WazuhBackupV5Reconciler
		restore   *WazuhRestoreV5Reconciler
	)
	run := func(rec interface {
		Reconcile(context.Context, ctrl.Request) (ctrl.Result, error)
	}, name string) {
		_, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}})
		Expect(err).NotTo(HaveOccurred())
	}
	get := func(name string, obj client.Object) {
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, obj)).To(Succeed())
	}
	// finishJob marks a Job done and gives it a pod with the termination message the
	// script writes.
	finishJob := func(job *batchv1.Job, ok bool, message string) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: job.Name + "-pod", Namespace: namespace, Labels: map[string]string{"job-name": job.Name}},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "run", Image: "x"}}},
		}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "run", State: corev1.ContainerState{
			Terminated: &corev1.ContainerStateTerminated{Message: message, FinishedAt: metav1.Now()},
		}}}
		Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
		now := metav1.Now()
		job.Status.StartTime = &now
		if ok {
			job.Status.CompletionTime = &now
			job.Status.Succeeded = 1
			job.Status.Conditions = []batchv1.JobCondition{
				{Type: batchv1.JobSuccessCriteriaMet, Status: corev1.ConditionTrue, LastTransitionTime: now},
				{Type: batchv1.JobComplete, Status: corev1.ConditionTrue, LastTransitionTime: now},
			}
		} else {
			job.Status.Failed = 1
			job.Status.Conditions = []batchv1.JobCondition{
				{Type: batchv1.JobFailureTarget, Status: corev1.ConditionTrue, LastTransitionTime: now},
				{Type: batchv1.JobFailed, Status: corev1.ConditionTrue, LastTransitionTime: now},
			}
		}
		Expect(k8sClient.Status().Update(ctx, job)).To(Succeed())
	}
	storage := wazuhv1.BackupStorage{Type: "s3", Bucket: "bk", Endpoint: "http://minio:9000"}

	BeforeEach(func() {
		ctx = context.Background()
		namespace = fmt.Sprintf("bk5-%d-%s", GinkgoRandomSeed(), randStringRunes(6))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
		rec := record.NewFakeRecorder(100)
		cluster = &WazuhClusterV5Reconciler{Client: k8sClient, Scheme: scheme.Scheme, Recorder: rec}
		backup = &WazuhBackupV5Reconciler{Client: k8sClient, Scheme: scheme.Scheme, Recorder: rec}
		restore = &WazuhRestoreV5Reconciler{Client: k8sClient, Scheme: scheme.Scheme, Recorder: rec}
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: "lab", Namespace: namespace},
			Spec:       wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0"},
		})).To(Succeed())
		run(cluster, "lab")
	})

	It("runs a one-off backup and reports its archive", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhBackupV5{
			ObjectMeta: metav1.ObjectMeta{Name: "once", Namespace: namespace},
			Spec:       wazuhv1alpha1.WazuhBackupV5Spec{ClusterRef: wazuhv1alpha1.ClusterV5Ref{Name: "lab"}, Storage: storage},
		})).To(Succeed())
		run(backup, "once")
		job := &batchv1.Job{}
		get("once-g1", job)
		Expect(job.OwnerReferences).To(HaveLen(1))
		b := &wazuhv1alpha1.WazuhBackupV5{}
		get("once", b)
		Expect(b.Status.Phase).To(Equal(backupV5Running))

		finishJob(job, true, "once-20261216-020000.tar.gz")
		run(backup, "once")
		get("once", b)
		Expect(b.Status.Phase).To(Equal(backupV5Completed))
		Expect(b.Status.LastBackup.Name).To(Equal("once-20261216-020000.tar.gz"))
	})

	It("reports a backup that fell back to the periodic snapshot as degraded", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhBackupV5{
			ObjectMeta: metav1.ObjectMeta{Name: "warned", Namespace: namespace},
			Spec:       wazuhv1alpha1.WazuhBackupV5Spec{ClusterRef: wazuhv1alpha1.ClusterV5Ref{Name: "lab"}, Storage: storage},
		})).To(Succeed())
		run(backup, "warned")
		job := &batchv1.Job{}
		get("warned-g1", job)
		finishJob(job, true, "warned-20261216-020000.tar.gz\nWARNING: global.db taken from the periodic snapshot s.gz")
		run(backup, "warned")
		b := &wazuhv1alpha1.WazuhBackupV5{}
		get("warned", b)
		Expect(b.Status.Phase).To(Equal(backupV5Completed))
		Expect(b.Status.LastBackup.Name).To(Equal("warned-20261216-020000.tar.gz"))
		Expect(b.Status.Message).To(ContainSubstring("periodic snapshot"))
		degraded := meta.FindStatusCondition(b.Status.Conditions, "Degraded")
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Status).To(Equal(metav1.ConditionTrue))
		Expect(meta.FindStatusCondition(b.Status.Conditions, "Ready").Reason).To(Equal("SucceededWithWarnings"))
	})

	It("schedules a backup and reports a failed run", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhBackupV5{
			ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhBackupV5Spec{ClusterRef: wazuhv1alpha1.ClusterV5Ref{Name: "lab"}, Storage: storage,
				Schedule: "0 2 * * *"},
		})).To(Succeed())
		run(backup, "nightly")
		cj := &batchv1.CronJob{}
		get("nightly", cj)
		b := &wazuhv1alpha1.WazuhBackupV5{}
		get("nightly", b)
		Expect(b.Status.Phase).To(Equal(backupV5Scheduled))

		// A run of the CronJob: its Job carries the backup label.
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Name: "nightly-29000000", Namespace: namespace, Labels: cj.Spec.JobTemplate.Labels},
			Spec:       cj.Spec.JobTemplate.Spec,
		}
		Expect(k8sClient.Create(ctx, job)).To(Succeed())
		finishJob(job, false, "rclone: access denied")
		run(backup, "nightly")
		get("nightly", b)
		Expect(b.Status.Phase).To(Equal(backupV5Failed))
		Expect(b.Status.Message).To(ContainSubstring("access denied"))
		Expect(b.Status.LastFailedJob).To(Equal("nightly-29000000"))
	})

	It("stops the master, restores, then starts the master again", func() {
		master := func() int32 {
			sts := &appsv1.StatefulSet{}
			get(wazuh5.NamesFor("lab").ManagerMaster(), sts)
			return *sts.Spec.Replicas
		}
		Expect(master()).To(Equal(int32(1)))
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhBackupV5{
			ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhBackupV5Spec{ClusterRef: wazuhv1alpha1.ClusterV5Ref{Name: "lab"}, Storage: storage,
				Schedule: "0 2 * * *"},
		})).To(Succeed())
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhRestoreV5{
			ObjectMeta: metav1.ObjectMeta{Name: "back", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhRestoreV5Spec{ClusterRef: wazuhv1alpha1.ClusterV5Ref{Name: "lab"},
				Source: wazuhv1alpha1.RestoreV5Source{BackupRef: "nightly"}},
		})).To(Succeed())

		rs := &wazuhv1alpha1.WazuhRestoreV5{}
		run(restore, "back")
		get("back", rs)
		Expect(rs.Status.Phase).To(Equal(wazuhv1alpha1.RestoreV5Stopping))
		run(cluster, "lab")
		Expect(master()).To(BeZero(), "the master stops for the restore")

		// No master pod in envtest: the restore job starts at once.
		run(restore, "back")
		get("back", rs)
		Expect(rs.Status.Phase).To(Equal(wazuhv1alpha1.RestoreV5Restoring))
		job := &batchv1.Job{}
		get("back-restore", job)
		Expect(job.Spec.Template.Spec.Containers[0].Command[2]).To(ContainSubstring("'" + wazuh5.ArchiveGlob("nightly") + "'"))
		Expect(job.Spec.Template.Spec.Containers[0].Command[2]).To(ContainSubstring("S3_PREFIX='lab/" + namespace + "'"))

		finishJob(job, true, "nightly-20261216-020000.tar.gz")
		run(restore, "back")
		get("back", rs)
		Expect(rs.Status.Phase).To(Equal(wazuhv1alpha1.RestoreV5Completed))
		Expect(rs.Status.Archive).To(Equal("nightly-20261216-020000.tar.gz"))
		run(cluster, "lab")
		Expect(master()).To(Equal(int32(1)), "the master starts again")
	})

	It("refuses a cluster of another namespace", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhBackupV5{
			ObjectMeta: metav1.ObjectMeta{Name: "far", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhBackupV5Spec{ClusterRef: wazuhv1alpha1.ClusterV5Ref{Name: "lab", Namespace: "elsewhere"},
				Storage: storage},
		})).To(Succeed())
		run(backup, "far")
		b := &wazuhv1alpha1.WazuhBackupV5{}
		get("far", b)
		Expect(b.Status.Phase).To(Equal(backupV5Pending))
		Expect(b.Status.Message).To(ContainSubstring("namespace"))
	})
})
