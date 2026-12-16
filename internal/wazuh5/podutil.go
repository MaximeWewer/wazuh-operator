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
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

// credentialsVolume holds the credentials file. A Secret volume is made of symbolic
// links, which the 5.0 images refuse: an init container copies the file here.
func credentialsVolume() corev1.Volume {
	return corev1.Volume{Name: volCredentials, VolumeSource: corev1.VolumeSource{
		EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory, SizeLimit: new(resource.MustParse("1Mi"))},
	}}
}

func secretVolume(name, secret string) corev1.Volume {
	return corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{
		Secret: &corev1.SecretVolumeSource{SecretName: secret, DefaultMode: new(int32(0o400))},
	}}
}

func installCredentialsContainer(image string, pull corev1.PullPolicy) corev1.Container {
	return corev1.Container{
		Name:            "install-credentials",
		Image:           image,
		ImagePullPolicy: pull,
		Command: []string{"/bin/sh", "-c", fmt.Sprintf(
			"umask 077 && cp /credentials-secret/%s %s && chmod 0400 %s", CredentialsFileKey, CredentialsFilePath, CredentialsFilePath)},
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: new(false),
			ReadOnlyRootFilesystem:   new(true),
			Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		},
		Resources: smallResources(),
		VolumeMounts: []corev1.VolumeMount{
			{Name: volCredentialsSecret, MountPath: "/credentials-secret", ReadOnly: true},
			{Name: volCredentials, MountPath: "/run/secrets"},
		},
	}
}

// installFilesScript copies files from /certs-raw to dir as regular files owned by
// root and the service group, which the 5.0 images require of trust material.
// files maps a file name to its mode; an entry may be "source:target".
func installFilesScript(dir string, files map[string]string) string {
	names := make([]string, 0, len(files))
	for f := range files {
		names = append(names, f)
	}
	sort.Strings(names)
	lines := []string{"set -e"}
	for _, f := range names {
		src, dst := f, f
		if i := strings.IndexByte(f, ':'); i > 0 {
			src, dst = f[:i], f[i+1:]
		}
		group := serviceGID
		if files[f] == "0600" {
			group = 0
		}
		lines = append(lines, fmt.Sprintf("install -o 0 -g %d -m %s /certs-raw/%s %s/%s", group, files[f], src, dir, dst))
	}
	return strings.Join(lines, "\n")
}

func smallResources() corev1.ResourceRequirements {
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("50m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
		Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")},
	}
}

func resourcesOr(r *corev1.ResourceRequirements, cpu, memRequest, memLimit string) corev1.ResourceRequirements {
	if r != nil {
		return *r.DeepCopy()
	}
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu), corev1.ResourceMemory: resource.MustParse(memRequest)},
		Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse(memLimit)},
	}
}

func execProbe(cmd []string, period, failures int32) *corev1.Probe {
	return &corev1.Probe{
		ProbeHandler:     corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: cmd}},
		PeriodSeconds:    period,
		TimeoutSeconds:   10,
		FailureThreshold: failures,
	}
}

func imagePullPolicy(img *wazuhv1.ImageSpec) corev1.PullPolicy {
	if img != nil && img.PullPolicy != "" {
		return img.PullPolicy
	}
	return corev1.PullIfNotPresent
}

func applyServiceSpec(svc *corev1.Service, s *wazuhv1.ServiceSpec) {
	if s == nil {
		return
	}
	if s.Type != "" {
		svc.Spec.Type = s.Type
	}
	if len(s.Annotations) > 0 {
		svc.Annotations = s.Annotations
	}
	if s.LoadBalancerIP != "" {
		svc.Spec.LoadBalancerIP = s.LoadBalancerIP
	}
}
