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
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/jobs"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

var jobBase = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// testJob builds a Job created at jobBase+minute with the given terminal
// condition ("" = running) and pod failure count.
func testJob(name string, minute int, cond batchv1.JobConditionType, failedPods int32) batchv1.Job {
	created := metav1.NewTime(jobBase.Add(time.Duration(minute) * time.Minute))
	job := batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "wazuh", CreationTimestamp: created},
		Status:     batchv1.JobStatus{StartTime: &created, Failed: failedPods},
	}
	if cond != "" {
		end := metav1.NewTime(created.Add(2 * time.Minute))
		job.Status.Conditions = []batchv1.JobCondition{{
			Type: cond, Status: corev1.ConditionTrue, LastTransitionTime: end,
			Reason: "BackoffLimitExceeded", Message: "Job has reached the specified backoff limit",
		}}
		if cond == batchv1.JobComplete {
			job.Status.CompletionTime = &end
		}
	}
	return job
}

func TestBackupStatusFromJobs(t *testing.T) {
	tests := []struct {
		name       string
		scheduled  bool
		jobs       []batchv1.Job
		wantPhase  wazuhv1.BackupPhase
		wantStatus string // "" = no LastBackup
		wantMinute int    // creation minute of the job LastBackup comes from
	}{
		{"one-shot not created", false, nil, wazuhv1.BackupPhasePending, "", 0},
		{"one-shot running with failed pod retrying", false, []batchv1.Job{testJob("j", 0, "", 1)}, wazuhv1.BackupPhasePending, "", 0},
		{"one-shot complete", false, []batchv1.Job{testJob("j", 0, batchv1.JobComplete, 1)}, wazuhv1.BackupPhaseActive, constants.BackupStatusSuccess, 0},
		{"one-shot failed", false, []batchv1.Job{testJob("j", 0, batchv1.JobFailed, 3)}, wazuhv1.BackupPhaseFailed, constants.BackupStatusFailed, 0},
		{"scheduled no run yet", true, nil, wazuhv1.BackupPhaseActive, "", 0},
		{"scheduled newest succeeded", true, []batchv1.Job{testJob("a", 0, batchv1.JobFailed, 3), testJob("b", 60, batchv1.JobComplete, 0)}, wazuhv1.BackupPhaseActive, constants.BackupStatusSuccess, 60},
		{"scheduled newest failed", true, []batchv1.Job{testJob("b", 60, batchv1.JobFailed, 3), testJob("a", 0, batchv1.JobComplete, 0)}, wazuhv1.BackupPhaseFailed, constants.BackupStatusFailed, 60},
		{"scheduled running after success", true, []batchv1.Job{testJob("a", 0, batchv1.JobComplete, 0), testJob("b", 60, "", 0)}, wazuhv1.BackupPhaseActive, constants.BackupStatusSuccess, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			phase, _, last := backupStatusFromJobs(tt.scheduled, tt.jobs)
			if phase != tt.wantPhase {
				t.Errorf("phase = %s, want %s", phase, tt.wantPhase)
			}
			if tt.wantStatus == "" {
				if last != nil {
					t.Errorf("LastBackup = %+v, want nil", last)
				}
				return
			}
			if last == nil || last.Status != tt.wantStatus {
				t.Fatalf("LastBackup = %+v, want status %s", last, tt.wantStatus)
			}
			wantTime := jobBase.Add(time.Duration(tt.wantMinute+2) * time.Minute)
			if !last.Time.Time.Equal(wantTime) {
				t.Errorf("LastBackup.Time = %v, want job end %v", last.Time, wantTime)
			}
		})
	}
}

func TestBackupReconciler_BackupJobsFindsCronJobRuns(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = batchv1.AddToScheme(scheme)
	_ = wazuhv1.AddToScheme(scheme)

	backup := &wazuhv1.WazuhBackup{
		ObjectMeta: metav1.ObjectMeta{Name: "daily", Namespace: "wazuh"},
		Spec: wazuhv1.WazuhBackupSpec{
			ClusterRef: wazuhv1.WazuhClusterRef{Name: "wazuh"},
			Schedule:   "0 2 * * *",
			Storage:    wazuhv1.BackupStorage{Type: constants.RepositoryTypeS3, Bucket: "b"},
		},
	}
	builder := jobs.NewBackupJobBuilder(backup)
	cronName := builder.BuildCronJob().Name

	run := testJob(cronName+"-29000000", 0, batchv1.JobComplete, 0)
	run.OwnerReferences = []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "CronJob", Name: cronName, UID: "u"}}
	other := testJob("other-29000000", 0, batchv1.JobFailed, 3)
	other.OwnerReferences = []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "CronJob", Name: "other", UID: "v"}}

	r := &BackupReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(&run, &other).Build(), Scheme: scheme}
	got, err := r.backupJobs(context.Background(), backup, builder)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != run.Name {
		t.Fatalf("backupJobs() = %v, want only %s", got, run.Name)
	}
}
