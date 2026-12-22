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
	"fmt"
	"sort"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// jobOutcome is the terminal state of a Job, read from its JobComplete /
// JobFailed conditions (pod failure counters are not terminal: backoffLimit
// may still run a retry pod).
type jobOutcome struct {
	finished  bool
	succeeded bool
	time      metav1.Time
	duration  string
	message   string
}

func outcomeOfJob(job *batchv1.Job) jobOutcome {
	for _, c := range job.Status.Conditions {
		if c.Status != corev1.ConditionTrue {
			continue
		}
		switch c.Type {
		case batchv1.JobComplete:
			o := jobOutcome{finished: true, succeeded: true, time: c.LastTransitionTime}
			if job.Status.CompletionTime != nil {
				o.time = *job.Status.CompletionTime
			}
			o.duration = jobDuration(job, o.time)
			return o
		case batchv1.JobFailed:
			msg := c.Reason
			if c.Message != "" {
				msg = fmt.Sprintf("%s: %s", c.Reason, c.Message)
			}
			return jobOutcome{finished: true, time: c.LastTransitionTime, duration: jobDuration(job, c.LastTransitionTime), message: msg}
		}
	}
	return jobOutcome{}
}

func jobDuration(job *batchv1.Job, end metav1.Time) string {
	if job.Status.StartTime == nil || end.IsZero() {
		return ""
	}
	return end.Sub(job.Status.StartTime.Time).Round(time.Second).String()
}

// sortJobsNewestFirst orders jobs by creation time, newest first.
func sortJobsNewestFirst(jobs []batchv1.Job) {
	sort.SliceStable(jobs, func(i, j int) bool {
		ti, tj := jobs[i].CreationTimestamp, jobs[j].CreationTimestamp
		if ti.Equal(&tj) {
			return jobs[i].Name > jobs[j].Name
		}
		return tj.Before(&ti)
	})
}
