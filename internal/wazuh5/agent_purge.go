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

package wazuh5

import (
	"fmt"
	"strings"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
)

// ComponentAgentPurge labels the stale-agent purge CronJob.
const ComponentAgentPurge = "agent-purge"

// AgentPurge returns the name of the purge CronJob.
func (n Names) AgentPurge() string { return n.Cluster + "-agent-purge" }

// agentPurgeScript deletes, or lists in dry-run, the agents of the given statuses
// that last reached the manager more than days ago. The API is verified against the
// cluster CA.
func agentPurgeScript(apiURL string, statuses []string, days int32, dryRun bool) string {
	query := fmt.Sprintf("status=%s&older_than=%dd", strings.Join(statuses, ","), days)
	// agents_list=all exists on DELETE only: GET rejects it.
	action := `curl -sSf --cacert "$CA" -X DELETE -H "Authorization: Bearer $TOKEN" "$API/agents?agents_list=all&` + query + `"`
	if dryRun {
		action = `curl -sSf --cacert "$CA" -H "Authorization: Bearer $TOKEN" "$API/agents?` + query +
			`&select=id,name,status,lastKeepAlive&limit=500"`
	}
	return fmt.Sprintf(`set -eu
API=%q
CA=/certs/%s
TOKEN=$(curl -sSf --cacert "$CA" -u "%s:$API_PASSWORD" -X POST "$API/security/user/authenticate?raw=true")
%s
echo
`, apiURL, KeyCACert, ManagerAPIUser, action)
}

// BuildAgentPurgeCronJob returns the CronJob that purges stale agents, or nil when the
// purge is disabled.
func BuildAgentPurgeCronJob(c *wazuhv1alpha1.WazuhClusterV5) *batchv1.CronJob {
	p := c.Spec.Manager.AgentPurge
	if p == nil || !p.Enabled {
		return nil
	}
	n := NamesFor(c.Name)
	schedule, days, statuses := p.Schedule, int32(30), p.Statuses
	if schedule == "" {
		schedule = "0 3 * * *"
	}
	if p.DisconnectedDays != nil {
		days = *p.DisconnectedDays
	}
	if len(statuses) == 0 {
		statuses = []string{"disconnected"}
	}
	credentials := n.AppliedCredentials()
	labels := Labels(c.Name, ComponentAgentPurge, c.Spec.Version)
	img := c.Spec.Manager.Master.Image
	return &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Name: n.AgentPurge(), Namespace: c.Namespace, Labels: labels},
		Spec: batchv1.CronJobSpec{
			Schedule:                   schedule,
			ConcurrencyPolicy:          batchv1.ForbidConcurrent,
			SuccessfulJobsHistoryLimit: new(int32(3)),
			FailedJobsHistoryLimit:     new(int32(1)),
			JobTemplate: batchv1.JobTemplateSpec{
				Spec: batchv1.JobSpec{
					BackoffLimit:            new(int32(3)),
					TTLSecondsAfterFinished: new(int32(86400)),
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{Labels: labels},
						Spec: corev1.PodSpec{
							RestartPolicy:                corev1.RestartPolicyOnFailure,
							AutomountServiceAccountToken: new(false),
							SecurityContext: &corev1.PodSecurityContext{
								RunAsNonRoot: new(true), RunAsUser: new(int64(65534)),
								SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
							},
							Containers: []corev1.Container{{
								Name:            "purge",
								Image:           ManagerImage(c, NodeTypeMaster),
								ImagePullPolicy: imagePullPolicy(img),
								Command:         []string{"/bin/sh", "-c", agentPurgeScript(ManagerAPIURL(n, c.Namespace), statuses, days, p.DryRun)},
								Env: []corev1.EnvVar{{Name: "API_PASSWORD", ValueFrom: &corev1.EnvVarSource{
									SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: credentials}, Key: KeyManagerAPI},
								}}},
								VolumeMounts: []corev1.VolumeMount{{Name: "ca", MountPath: "/certs", ReadOnly: true}},
								Resources:    smallResources(),
								SecurityContext: &corev1.SecurityContext{
									AllowPrivilegeEscalation: new(false), ReadOnlyRootFilesystem: new(true),
									Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
								},
							}},
							// The trust bundle of the manager certificates: during a CA rotation the
							// API may still serve a certificate the previous CA signed.
							Volumes: []corev1.Volume{{Name: "ca", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
								SecretName: n.ManagerCerts(), DefaultMode: new(int32(0o444)),
								Items: []corev1.KeyToPath{{Key: KeyRootCA, Path: KeyCACert}},
							}}}},
						},
					},
				},
			},
		},
	}
}
