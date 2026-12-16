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

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
)

const (
	dashboardImage     = "wazuh/wazuh-dashboard"
	dashboardConfig    = "/usr/share/wazuh-dashboard/config"
	dashboardCertsPath = dashboardConfig + "/certs"
	volConfig          = "config"

	// The dashboard listens on an unprivileged port: it runs as its service user,
	// and the Service maps 443 to it.
	portDashboard        = 5601
	portDashboardService = 443
	portManagerAPI       = 55000
)

// DashboardImage returns the dashboard image of the cluster.
func DashboardImage(c *wazuhv1alpha1.WazuhClusterV5) string {
	return c.Spec.Dashboard.Image.ResolveImage(dashboardImage, c.Spec.Version)
}

// BuildDashboardService returns the dashboard Service.
func BuildDashboardService(c *wazuhv1alpha1.WazuhClusterV5) *corev1.Service {
	n := NamesFor(c.Name)
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: n.Dashboard(), Namespace: c.Namespace, Labels: Labels(c.Name, ComponentDashboard, c.Spec.Version)},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: SelectorLabels(c.Name, ComponentDashboard),
			Ports:    []corev1.ServicePort{{Name: "https", Port: portDashboardService, TargetPort: intstr.FromInt32(portDashboard)}},
		},
	}
	applyServiceSpec(svc, c.Spec.Dashboard.Service)
	return svc
}

// BuildDashboardDeployment returns the dashboard. Its configuration directory is an
// emptyDir seeded from the image on every start: the image writes the settings from
// the environment and builds its keystore from the credentials file each time, so
// nothing needs to persist.
func BuildDashboardDeployment(c *wazuhv1alpha1.WazuhClusterV5, certHash string) *appsv1.Deployment {
	n := NamesFor(c.Name)
	spec := c.Spec.Dashboard
	image := DashboardImage(c)
	pull := imagePullPolicy(spec.Image)

	replicas := spec.Replicas
	if !spec.DashboardEnabled() {
		replicas = 0
	}

	certFiles := []string{KeyDashCert, KeyDashKey, "indexer-ca.pem", "manager-ca.pem"}
	mounts := []corev1.VolumeMount{
		{Name: volCredentials, MountPath: "/run/secrets", ReadOnly: true},
		{Name: volConfig, MountPath: dashboardConfig},
	}
	for _, f := range certFiles {
		mounts = append(mounts, corev1.VolumeMount{Name: volCerts, MountPath: dashboardCertsPath + "/" + f, SubPath: f, ReadOnly: true})
	}

	login := &corev1.Probe{
		ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{
			Path: "/app/login", Port: intstr.FromInt32(portDashboard), Scheme: corev1.URISchemeHTTPS,
		}},
		PeriodSeconds:  15,
		TimeoutSeconds: 10,
	}
	startup := login.DeepCopy()
	startup.PeriodSeconds, startup.FailureThreshold = 10, 30
	liveness := login.DeepCopy()
	liveness.PeriodSeconds, liveness.FailureThreshold = 30, 5

	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: n.Dashboard(), Namespace: c.Namespace, Labels: Labels(c.Name, ComponentDashboard, c.Spec.Version)},
		Spec: appsv1.DeploymentSpec{
			Replicas: new(replicas),
			Selector: &metav1.LabelSelector{MatchLabels: SelectorLabels(c.Name, ComponentDashboard)},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      Labels(c.Name, ComponentDashboard, c.Spec.Version),
					Annotations: map[string]string{AnnotationCertHash: certHash},
				},
				Spec: corev1.PodSpec{
					AutomountServiceAccountToken: new(false),
					ImagePullSecrets:             c.Spec.ImagePullSecrets,
					NodeSelector:                 spec.NodeSelector,
					Tolerations:                  spec.Tolerations,
					Affinity:                     spec.Affinity,
					Volumes: []corev1.Volume{
						credentialsVolume(),
						secretVolume(volCredentialsSecret, n.DashboardCredentials()),
						secretVolume(volCertsRaw, n.DashboardCerts()),
						{Name: volCerts, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
						{Name: volConfig, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
					},
					InitContainers: []corev1.Container{
						installCredentialsContainer(image, pull),
						{
							Name:            "init-config",
							Image:           image,
							ImagePullPolicy: pull,
							Command:         []string{"/bin/sh", "-c", "cp -a " + dashboardConfig + "/. /config/"},
							Resources:       smallResources(),
							VolumeMounts:    []corev1.VolumeMount{{Name: volConfig, MountPath: "/config"}},
						},
						{
							// One CA signs every certificate of the cluster: it is trusted
							// for the indexer and for the Server API.
							Name:            "install-certs",
							Image:           image,
							ImagePullPolicy: pull,
							Command: []string{"/bin/sh", "-c", installFilesScript("/certs", map[string]string{
								KeyDashCert: "0640", KeyDashKey: "0640",
								KeyRootCA + ":indexer-ca.pem": "0640", KeyRootCA + ":manager-ca.pem": "0640",
							})},
							Resources:    smallResources(),
							VolumeMounts: []corev1.VolumeMount{{Name: volCertsRaw, MountPath: "/certs-raw", ReadOnly: true}, {Name: volCerts, MountPath: "/certs"}},
						},
					},
					Containers: []corev1.Container{{
						Name:            "wazuh-dashboard",
						Image:           image,
						ImagePullPolicy: pull,
						Env: []corev1.EnvVar{
							{Name: "SERVER_PORT", Value: fmt.Sprint(portDashboard)},
							{Name: "SERVER_SSL_ENABLED", Value: "true"},
							{Name: "OPENSEARCH_HOSTS", Value: fmt.Sprintf("https://%s:%d", n.Indexer(), portIndexerHTTP)},
							{Name: "OPENSEARCH_SSL_CERTIFICATE_AUTHORITIES", Value: dashboardCertsPath + "/indexer-ca.pem"},
							{Name: "WAZUH_API_URL", Value: "https://" + n.ManagerAPI()},
							{Name: "API_PORT", Value: fmt.Sprint(portManagerAPI)},
							{Name: "WAZUH_API_CA", Value: dashboardCertsPath + "/manager-ca.pem"},
						},
						Ports:          []corev1.ContainerPort{{Name: "https", ContainerPort: portDashboard}},
						Resources:      resourcesOr(spec.Resources, "250m", "1Gi", "1Gi"),
						VolumeMounts:   mounts,
						StartupProbe:   startup,
						ReadinessProbe: login,
						LivenessProbe:  liveness,
					}},
				},
			},
		},
	}
}
