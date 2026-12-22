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

	batchv1 "k8s.io/api/batch/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/jobs"
)

func TestRestoreReconciler_JobOutcomeFromConditions(t *testing.T) {
	tests := []struct {
		name       string
		cond       batchv1.JobConditionType
		failedPods int32
		want       wazuhv1.WazuhRestorePhase
	}{
		{"running", "", 0, wazuhv1.WazuhRestorePhaseRestoring},
		{"first pod failed, retry pending", "", 1, wazuhv1.WazuhRestorePhaseRestoring},
		{"complete after a retry", batchv1.JobComplete, 1, wazuhv1.WazuhRestorePhaseCompleted},
		{"failed", batchv1.JobFailed, 2, wazuhv1.WazuhRestorePhaseFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			_ = batchv1.AddToScheme(scheme)
			_ = wazuhv1.AddToScheme(scheme)

			restore := &wazuhv1.WazuhRestore{
				ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "wazuh"},
				Spec:       wazuhv1.WazuhRestoreSpec{ClusterRef: wazuhv1.WazuhClusterRef{Name: "wazuh"}},
			}
			builder := jobs.NewRestoreJobBuilder(restore)
			job := testJob(builder.BuildJob().Name, 0, tt.cond, tt.failedPods)

			c := fake.NewClientBuilder().WithScheme(scheme).
				WithObjects(restore, &job).WithStatusSubresource(restore).Build()
			r := &WazuhRestoreReconciler{Client: c, Scheme: scheme}
			if err := r.reconcileJob(context.Background(), restore, builder); err != nil {
				t.Fatal(err)
			}
			if restore.Status.Phase != tt.want {
				t.Errorf("phase = %s, want %s (%s)", restore.Status.Phase, tt.want, restore.Status.Message)
			}
			if tt.cond != "" && (restore.Status.EndTime == nil || !restore.Status.EndTime.Equal(&job.Status.Conditions[0].LastTransitionTime)) {
				t.Errorf("EndTime = %v, want job end time", restore.Status.EndTime)
			}
		})
	}
}
