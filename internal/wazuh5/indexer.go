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

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

const (
	// ComponentIndexer and ComponentDashboard are the app.kubernetes.io/component values.
	ComponentIndexer   = "indexer"
	ComponentDashboard = "dashboard"

	// AnnotationCertHash records the certificates a pod was started with: a change rolls the pods.
	AnnotationCertHash = constants.AnnotationCertHash

	indexerImage     = "wazuh/wazuh-indexer"
	indexerHome      = "/usr/share/wazuh-indexer"
	indexerDataPath  = "/var/lib/wazuh-indexer"
	indexerCertsPath = indexerHome + "/config/certs"
	indexerPlugins   = indexerHome + "/plugins"
	// serviceGID is the group of the 5.0 service users (wazuh-indexer, wazuh-dashboard,
	// wazuh-manager). Certificates are root:serviceGID 0640, as the images require.
	serviceGID = 101

	volCredentials       = "wazuh-credentials"
	volCredentialsSecret = "wazuh-credentials-secret"
	volCertsRaw          = "certs-raw"
	volCerts             = "certs"
	volData              = "data"
	volPlugins           = "plugins"

	portIndexerHTTP      = 9200
	portIndexerTransport = 9300
)

// IndexerParams are the inputs of the indexer objects.
type IndexerParams struct {
	Cluster  *wazuhv1alpha1.WazuhClusterV5
	Version  string
	CertHash string
	// ExporterURL is the prometheus-exporter plugin download URL; empty disables it.
	ExporterURL string
	// Setup is the setup.yml ConfigMap from BuildIndexerSetupConfigMap; nil keeps the shipped file.
	Setup *corev1.ConfigMap
}

// IndexerImage returns the indexer image of the cluster.
func IndexerImage(c *wazuhv1alpha1.WazuhClusterV5) string {
	return c.Spec.Indexer.Image.ResolveImage(indexerImage, c.Spec.Version)
}

// BuildIndexerHeadlessService returns the Service the nodes discover each other through.
// It publishes nodes that are not ready yet, which a forming cluster needs.
func BuildIndexerHeadlessService(c *wazuhv1alpha1.WazuhClusterV5) *corev1.Service {
	n := NamesFor(c.Name)
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: n.IndexerHeadless(), Namespace: c.Namespace, Labels: Labels(c.Name, ComponentIndexer, c.Spec.Version)},
		Spec: corev1.ServiceSpec{
			ClusterIP:                corev1.ClusterIPNone,
			PublishNotReadyAddresses: true,
			Selector:                 SelectorLabels(c.Name, ComponentIndexer),
			Ports: []corev1.ServicePort{
				{Name: "http", Port: portIndexerHTTP, TargetPort: intstr.FromInt32(portIndexerHTTP)},
				{Name: "transport", Port: portIndexerTransport, TargetPort: intstr.FromInt32(portIndexerTransport)},
			},
		},
	}
}

// BuildIndexerService returns the client Service of the indexer REST API.
func BuildIndexerService(c *wazuhv1alpha1.WazuhClusterV5) *corev1.Service {
	n := NamesFor(c.Name)
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: n.Indexer(), Namespace: c.Namespace, Labels: Labels(c.Name, ComponentIndexer, c.Spec.Version)},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: SelectorLabels(c.Name, ComponentIndexer),
			Ports:    []corev1.ServicePort{{Name: "http", Port: portIndexerHTTP, TargetPort: intstr.FromInt32(portIndexerHTTP)}},
		},
	}
	applyServiceSpec(svc, c.Spec.Indexer.Service)
	return svc
}

// BuildIndexerStatefulSet returns the indexer nodes. All of them are cluster manager
// eligible; the first one bootstraps the cluster.
func BuildIndexerStatefulSet(p IndexerParams) *appsv1.StatefulSet {
	c := p.Cluster
	n := NamesFor(c.Name)
	spec := c.Spec.Indexer
	image := IndexerImage(c)
	pullPolicy := imagePullPolicy(spec.Image)

	replicas := max(spec.Replicas, 1)
	storage := spec.StorageSize
	if storage == "" {
		storage = "10Gi"
	}
	storageClass := spec.StorageClassName
	if storageClass == nil {
		storageClass = c.Spec.StorageClassName
	}
	javaOpts := spec.JavaOpts
	if javaOpts == "" {
		javaOpts = "-Xms1g -Xmx1g"
	}

	volumes := []corev1.Volume{
		credentialsVolume(),
		secretVolume(volCredentialsSecret, n.IndexerCredentials()),
		secretVolume(volCertsRaw, n.IndexerCerts()),
		{Name: volCerts, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
	}
	initContainers := []corev1.Container{
		installCredentialsContainer(image, pullPolicy),
		{
			Name:            "install-certs",
			Image:           image,
			ImagePullPolicy: pullPolicy,
			Command: []string{"/bin/sh", "-c", installFilesScript("/certs", map[string]string{
				KeyIndexerCert: "0640", KeyIndexerKey: "0640", KeyRootCA: "0640",
				KeyAdminCert: "0600", KeyAdminKey: "0600",
			})},
			Resources:    smallResources(),
			VolumeMounts: []corev1.VolumeMount{{Name: volCertsRaw, MountPath: "/certs-raw", ReadOnly: true}, {Name: volCerts, MountPath: "/certs"}},
		},
		{
			// The data volume belongs to the service user; only its top directory is
			// checked, so a large volume is not walked on every start.
			Name:            "prepare-data",
			Image:           image,
			ImagePullPolicy: pullPolicy,
			Command: []string{"/bin/sh", "-c", fmt.Sprintf(
				`[ "$(stat -c %%u:%%g %[1]s)" = "%[2]d:%[2]d" ] || chown -R %[2]d:%[2]d %[1]s`, indexerDataPath, serviceGID)},
			Resources:    smallResources(),
			VolumeMounts: []corev1.VolumeMount{{Name: volData, MountPath: indexerDataPath}},
		},
		{
			Name:            "sysctl",
			Image:           image,
			ImagePullPolicy: pullPolicy,
			Command: []string{"/bin/sh", "-c",
				"sysctl -w vm.max_map_count=262144 || echo 'sysctl failed: vm.max_map_count may need to be set on the node'"},
			SecurityContext: &corev1.SecurityContext{Privileged: new(true)},
			Resources:       smallResources(),
		},
	}

	mounts := []corev1.VolumeMount{
		{Name: volCredentials, MountPath: "/run/secrets", ReadOnly: true},
		{Name: volData, MountPath: indexerDataPath},
	}
	for _, f := range []string{KeyIndexerCert, KeyIndexerKey, KeyRootCA, KeyAdminCert, KeyAdminKey} {
		mounts = append(mounts, corev1.VolumeMount{Name: volCerts, MountPath: indexerCertsPath + "/" + f, SubPath: f, ReadOnly: true})
	}

	annotations := map[string]string{AnnotationCertHash: p.CertHash}
	if p.Setup != nil {
		volume, setupMounts, hash := indexerSetupMounts(p.Setup)
		volumes = append(volumes, volume)
		mounts = append(mounts, setupMounts...)
		annotations[AnnotationSetupHash] = hash
	}

	if p.ExporterURL != "" {
		volumes = append(volumes, corev1.Volume{Name: volPlugins, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		initContainers = append(initContainers, corev1.Container{
			Name:            "install-exporter",
			Image:           image,
			ImagePullPolicy: pullPolicy,
			Command:         []string{"/bin/bash", "-c", exporterScript(p.ExporterURL)},
			VolumeMounts:    []corev1.VolumeMount{{Name: volPlugins, MountPath: "/plugins"}},
		})
		mounts = append(mounts, corev1.VolumeMount{Name: volPlugins, MountPath: indexerPlugins})
	}

	healthCmd := []string{"/bin/sh", "-c", fmt.Sprintf(
		`curl -fks https://localhost:%d/_plugins/_security/health | grep -q '"status":"UP"'`, portIndexerHTTP)}
	// Ready means part of a cluster with an elected cluster manager: a node that lost the
	// quorum still serves the security health endpoint, but no request.
	// It authenticates with the admin certificate, not a password: a rotated
	// password would otherwise make the node unready until it restarts.
	readyCmd := []string{"/bin/sh", "-c", fmt.Sprintf(
		`curl -fks -o /dev/null --cert %[1]s/%[2]s --key %[1]s/%[3]s 'https://localhost:%[4]d/_cluster/health?local=true'`,
		indexerCertsPath, KeyAdminCert, KeyAdminKey, portIndexerHTTP)}
	env := []corev1.EnvVar{
		{Name: "POD_NAME", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"}}},
		{Name: "POD_NAMESPACE", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"}}},
		// After POD_NAME and POD_NAMESPACE: $(VAR) only expands variables defined earlier.
		{Name: "network.publish_host", Value: "$(POD_NAME)." + n.IndexerHeadless() + ".$(POD_NAMESPACE).svc.cluster.local"},
		{Name: "node.name", Value: "$(POD_NAME)"},
		{Name: "network.host", Value: "0.0.0.0"},
		{Name: "cluster.name", Value: c.Name},
		{Name: "cluster.initial_cluster_manager_nodes", Value: n.Indexer() + "-0"},
		{Name: "discovery.seed_hosts", Value: n.IndexerHeadless()},
		{Name: "bootstrap.memory_lock", Value: "false"},
		{Name: "plugins.security.allow_default_init_securityindex", Value: "true"},
		{Name: "OPENSEARCH_JAVA_OPTS", Value: javaOpts},
	}

	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: n.Indexer(), Namespace: c.Namespace, Labels: Labels(c.Name, ComponentIndexer, c.Spec.Version)},
		Spec: appsv1.StatefulSetSpec{
			Replicas:            new(replicas),
			ServiceName:         n.IndexerHeadless(),
			PodManagementPolicy: appsv1.ParallelPodManagement,
			Selector:            &metav1.LabelSelector{MatchLabels: SelectorLabels(c.Name, ComponentIndexer)},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      Labels(c.Name, ComponentIndexer, c.Spec.Version),
					Annotations: annotations,
				},
				Spec: corev1.PodSpec{
					// No workload in the pod talks to the Kubernetes API. The containers
					// start as root on purpose: the 5.0 entrypoint resolves the credentials
					// and then drops to the service user (V2).
					AutomountServiceAccountToken: new(false),
					ImagePullSecrets:             c.Spec.ImagePullSecrets,
					NodeSelector:                 spec.NodeSelector,
					Tolerations:                  spec.Tolerations,
					Affinity:                     spec.Affinity,
					Volumes:                      volumes,
					InitContainers:               initContainers,
					Containers: []corev1.Container{{
						Name:            "wazuh-indexer",
						Image:           image,
						ImagePullPolicy: pullPolicy,
						Env:             env,
						Ports: []corev1.ContainerPort{
							{Name: "http", ContainerPort: portIndexerHTTP},
							{Name: "transport", ContainerPort: portIndexerTransport},
						},
						Resources:      resourcesOr(spec.Resources, "500m", "2Gi", "2Gi"),
						VolumeMounts:   mounts,
						StartupProbe:   execProbe(healthCmd, 10, 30),
						ReadinessProbe: execProbe(readyCmd, 15, 4),
						LivenessProbe:  execProbe(healthCmd, 30, 5),
					}},
				},
			},
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{{
				ObjectMeta: metav1.ObjectMeta{Name: volData},
				Spec: corev1.PersistentVolumeClaimSpec{
					AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					StorageClassName: storageClass,
					Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse(storage)}},
				},
			}},
		},
	}
	return sts
}

// exporterScript installs the prometheus-exporter plugin next to the bundled plugins.
// The plugin tool reads opensearch.yml, and the 5.0 one ships an empty admin_dn that
// the tool refuses (V10): it gets a configuration directory of its own.
func exporterScript(url string) string {
	return strings.Join([]string{
		"set -e",
		"cp -a " + indexerPlugins + "/. /plugins/",
		"conf=$(mktemp -d)",
		"cp -r " + indexerHome + "/config/jvm.options " + indexerHome + "/config/jvm.options.d " + indexerHome + "/config/log4j2.properties \"$conf\"/",
		": > \"$conf\"/opensearch.yml",
		"cd " + indexerHome,
		"OPENSEARCH_JAVA_HOME=" + indexerHome + "/jdk OPENSEARCH_PATH_CONF=\"$conf\" bin/opensearch-plugin install --batch '" + url + "'",
		"cp -a " + indexerPlugins + "/prometheus-exporter /plugins/",
	}, "\n")
}
