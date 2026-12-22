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

// Package deployments provides Kubernetes StatefulSet builders for OpenSearch components
package deployments

import (
	"fmt"
	"maps"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/monitoring"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/plugins"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/rolling"
	"github.com/MaximeWewer/wazuh-operator/pkg/config"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// IndexerStatefulSetBuilder builds a StatefulSet for OpenSearch Indexer
type IndexerStatefulSetBuilder struct {
	name                      string
	namespace                 string
	clusterName               string
	version                   string
	replicas                  int32
	storageSize               string
	storageClassName          *string
	resources                 *corev1.ResourceRequirements
	image                     string
	nodeSelector              map[string]string
	tolerations               []corev1.Toleration
	affinity                  *corev1.Affinity
	imagePullSecrets          []corev1.LocalObjectReference
	topologySpreadConstraints []corev1.TopologySpreadConstraint
	labels                    map[string]string
	annotations               map[string]string
	podAnnotations            map[string]string
	env                       []corev1.EnvVar
	envFrom                   []corev1.EnvFromSource
	volumes                   []corev1.Volume
	volumeMounts              []corev1.VolumeMount
	javaOpts                  string
	// Monitoring configuration
	cluster *wazuhv1.WazuhCluster
	// Extra init containers
	extraInitContainers []corev1.Container
	// Extra sidecar containers
	extraContainers []corev1.Container
	// Termination grace period
	terminationGracePeriodSeconds *int64
	// ServiceAccount name
	serviceAccountName string
	// Image pull policy
	imagePullPolicy corev1.PullPolicy
	// Pod-level security context override
	securityContext *corev1.PodSecurityContext
	// Container-level security context override
	containerSecurityContext *corev1.SecurityContext
	// Update strategy for the StatefulSet
	updateStrategy appsv1.StatefulSetUpdateStrategyType
}

// NewIndexerStatefulSetBuilder creates a new IndexerStatefulSetBuilder
func NewIndexerStatefulSetBuilder(clusterName, namespace string) *IndexerStatefulSetBuilder {
	name := constants.IndexerName(clusterName)
	return &IndexerStatefulSetBuilder{
		name:        name,
		namespace:   namespace,
		clusterName: clusterName,
		version:     constants.DefaultWazuhVersion, // Use Wazuh version for wazuh-indexer image
		replicas:    constants.DefaultIndexerReplicas,
		storageSize: constants.DefaultIndexerStorageSize,
		javaOpts:    constants.DefaultIndexerJavaOpts,
		labels:      make(map[string]string),
		annotations: make(map[string]string),
	}
}

// WithVersion sets the OpenSearch version
func (b *IndexerStatefulSetBuilder) WithVersion(version string) *IndexerStatefulSetBuilder {
	b.version = version
	return b
}

// WithReplicas sets the number of replicas
func (b *IndexerStatefulSetBuilder) WithReplicas(replicas int32) *IndexerStatefulSetBuilder {
	b.replicas = replicas
	return b
}

// WithStorageSize sets the storage size
func (b *IndexerStatefulSetBuilder) WithStorageSize(size string) *IndexerStatefulSetBuilder {
	b.storageSize = size
	return b
}

// WithStorageClassName sets the storage class name
func (b *IndexerStatefulSetBuilder) WithStorageClassName(className string) *IndexerStatefulSetBuilder {
	b.storageClassName = &className
	return b
}

// WithResources sets the resource requirements
func (b *IndexerStatefulSetBuilder) WithResources(resources *corev1.ResourceRequirements) *IndexerStatefulSetBuilder {
	b.resources = resources
	return b
}

// WithImage sets the container image
func (b *IndexerStatefulSetBuilder) WithImage(image string) *IndexerStatefulSetBuilder {
	b.image = image
	return b
}

// WithImagePullPolicy sets the image pull policy for the main container
func (b *IndexerStatefulSetBuilder) WithImagePullPolicy(policy corev1.PullPolicy) *IndexerStatefulSetBuilder {
	b.imagePullPolicy = policy
	return b
}

// WithNodeSelector sets the node selector
func (b *IndexerStatefulSetBuilder) WithNodeSelector(nodeSelector map[string]string) *IndexerStatefulSetBuilder {
	b.nodeSelector = nodeSelector
	return b
}

// WithTolerations sets the tolerations
func (b *IndexerStatefulSetBuilder) WithTolerations(tolerations []corev1.Toleration) *IndexerStatefulSetBuilder {
	b.tolerations = tolerations
	return b
}

// WithAffinity sets the affinity
func (b *IndexerStatefulSetBuilder) WithAffinity(affinity *corev1.Affinity) *IndexerStatefulSetBuilder {
	b.affinity = affinity
	return b
}

// WithImagePullSecrets sets the image pull secrets
func (b *IndexerStatefulSetBuilder) WithImagePullSecrets(secrets []corev1.LocalObjectReference) *IndexerStatefulSetBuilder {
	b.imagePullSecrets = secrets
	return b
}

// WithTopologySpreadConstraints sets the topology spread constraints
func (b *IndexerStatefulSetBuilder) WithTopologySpreadConstraints(constraints []corev1.TopologySpreadConstraint) *IndexerStatefulSetBuilder {
	b.topologySpreadConstraints = constraints
	return b
}

// WithLabels sets custom labels
func (b *IndexerStatefulSetBuilder) WithLabels(labels map[string]string) *IndexerStatefulSetBuilder {
	maps.Copy(b.labels, labels)
	return b
}

// WithAnnotations sets custom annotations
func (b *IndexerStatefulSetBuilder) WithAnnotations(annotations map[string]string) *IndexerStatefulSetBuilder {
	maps.Copy(b.annotations, annotations)
	return b
}

// WithPodAnnotations sets pod annotations
func (b *IndexerStatefulSetBuilder) WithPodAnnotations(annotations map[string]string) *IndexerStatefulSetBuilder {
	// A copy: the cert/config hashes added later must not leak into the CR spec.
	b.podAnnotations = maps.Clone(annotations)
	return b
}

// WithEnv adds environment variables
func (b *IndexerStatefulSetBuilder) WithEnv(env []corev1.EnvVar) *IndexerStatefulSetBuilder {
	b.env = env
	return b
}

// WithEnvFrom adds environment variable sources
func (b *IndexerStatefulSetBuilder) WithEnvFrom(envFrom []corev1.EnvFromSource) *IndexerStatefulSetBuilder {
	b.envFrom = envFrom
	return b
}

// WithVolumes adds volumes
func (b *IndexerStatefulSetBuilder) WithVolumes(volumes []corev1.Volume) *IndexerStatefulSetBuilder {
	b.volumes = volumes
	return b
}

// WithVolumeMounts adds volume mounts
func (b *IndexerStatefulSetBuilder) WithVolumeMounts(mounts []corev1.VolumeMount) *IndexerStatefulSetBuilder {
	b.volumeMounts = mounts
	return b
}

// WithJavaOpts sets the JVM options
func (b *IndexerStatefulSetBuilder) WithJavaOpts(opts string) *IndexerStatefulSetBuilder {
	b.javaOpts = opts
	return b
}

// WithCertHash sets the certificate hash annotation on pods
// This triggers pod restart when certificates are renewed
func (b *IndexerStatefulSetBuilder) WithCertHash(hash string) *IndexerStatefulSetBuilder {
	if hash != "" {
		if b.podAnnotations == nil {
			b.podAnnotations = make(map[string]string)
		}
		b.podAnnotations[constants.AnnotationCertHash] = hash
	}
	return b
}

// WithSpecHash sets the spec hash annotation on the StatefulSet
// This enables detection of CRD spec changes (version, resources, replicas, etc.)
func (b *IndexerStatefulSetBuilder) WithSpecHash(hash string) *IndexerStatefulSetBuilder {
	if hash != "" {
		b.annotations[constants.AnnotationSpecHash] = hash
	}
	return b
}

// WithConfigHash sets the config hash annotation on pods
// This triggers pod restart when ConfigMap content changes
func (b *IndexerStatefulSetBuilder) WithConfigHash(hash string) *IndexerStatefulSetBuilder {
	if hash != "" {
		if b.podAnnotations == nil {
			b.podAnnotations = make(map[string]string)
		}
		b.podAnnotations[constants.AnnotationConfigHash] = hash
	}
	return b
}

// WithCluster sets the WazuhCluster reference for monitoring configuration
// This is required for adding the Prometheus exporter plugin
func (b *IndexerStatefulSetBuilder) WithCluster(cluster *wazuhv1.WazuhCluster) *IndexerStatefulSetBuilder {
	b.cluster = cluster
	return b
}

// WithExtraInitContainers sets extra init containers
func (b *IndexerStatefulSetBuilder) WithExtraInitContainers(containers []corev1.Container) *IndexerStatefulSetBuilder {
	b.extraInitContainers = containers
	return b
}

// WithExtraContainers sets extra sidecar containers
func (b *IndexerStatefulSetBuilder) WithExtraContainers(containers []corev1.Container) *IndexerStatefulSetBuilder {
	b.extraContainers = containers
	return b
}

// WithTerminationGracePeriodSeconds sets the termination grace period for pods
func (b *IndexerStatefulSetBuilder) WithTerminationGracePeriodSeconds(seconds *int64) *IndexerStatefulSetBuilder {
	b.terminationGracePeriodSeconds = seconds
	return b
}

// WithServiceAccountName sets the ServiceAccount name on the PodSpec
func (b *IndexerStatefulSetBuilder) WithServiceAccountName(name string) *IndexerStatefulSetBuilder {
	b.serviceAccountName = name
	return b
}

// WithSecurityContext sets the pod-level security context override
// The provided context is merged with the builder defaults (FSGroup, RunAsUser, SeccompProfile).
func (b *IndexerStatefulSetBuilder) WithSecurityContext(sc *corev1.PodSecurityContext) *IndexerStatefulSetBuilder {
	b.securityContext = sc
	return b
}

// WithContainerSecurityContext sets the container-level security context override
// The provided context is merged with the builder defaults (AllowPrivilegeEscalation=false, Drop ALL).
func (b *IndexerStatefulSetBuilder) WithContainerSecurityContext(sc *corev1.SecurityContext) *IndexerStatefulSetBuilder {
	b.containerSecurityContext = sc
	return b
}

// WithUpdateStrategy sets the StatefulSet update strategy type
func (b *IndexerStatefulSetBuilder) WithUpdateStrategy(strategy appsv1.StatefulSetUpdateStrategyType) *IndexerStatefulSetBuilder {
	b.updateStrategy = strategy
	return b
}

// Build creates the StatefulSet
func (b *IndexerStatefulSetBuilder) Build() *appsv1.StatefulSet {
	labels := b.buildLabels()
	selectorLabels := b.buildSelectorLabels()

	// Default image if not set - use Wazuh indexer image
	image := b.image
	if image == "" {
		image = fmt.Sprintf("%s:%s", constants.DefaultWazuhIndexerImage, b.version)
	}

	// Default image pull policy if not set
	imagePullPolicy := b.imagePullPolicy
	if imagePullPolicy == "" {
		imagePullPolicy = corev1.PullIfNotPresent
	}

	// Default resources if not set
	resources := b.resources
	if resources == nil {
		resources = &corev1.ResourceRequirements{
			Requests: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse(constants.DefaultIndexerCPURequest),
				corev1.ResourceMemory: resource.MustParse(constants.DefaultIndexerMemoryRequest),
			},
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse(constants.DefaultIndexerCPULimit),
				corev1.ResourceMemory: resource.MustParse(constants.DefaultIndexerMemoryLimit),
			},
		}
	}

	// Build volumes
	volumes := b.buildVolumes()

	// Build volume mounts
	volumeMounts := b.buildVolumeMounts()

	// Build env vars
	env := b.buildEnvVars()

	// Security contexts: the operator defaults, overridden field by field by the user.
	podSecCtx := indexerPodSecurityContext(b.securityContext)
	containerSecCtx := indexerContainerSecurityContext(b.containerSecurityContext)

	// Build init containers and append extras
	initContainers := b.buildInitContainers(image)
	initContainers = append(initContainers, b.extraInitContainers...)

	// Build containers list and append extras
	containers := []corev1.Container{
		{
			Name:            constants.ContainerNameOpenSearch,
			Image:           image,
			ImagePullPolicy: imagePullPolicy,
			Resources:       *resources,
			SecurityContext: containerSecCtx,
			Ports: []corev1.ContainerPort{
				{Name: constants.PortNameIndexerREST, ContainerPort: constants.PortIndexerREST, Protocol: corev1.ProtocolTCP},
				{Name: constants.PortNameIndexerTransport, ContainerPort: constants.PortIndexerTransport, Protocol: corev1.ProtocolTCP},
				{Name: constants.PortNameIndexerMetrics, ContainerPort: constants.PortIndexerMetrics, Protocol: corev1.ProtocolTCP},
			},
			Env:          env,
			EnvFrom:      b.envFrom,
			VolumeMounts: volumeMounts,
			StartupProbe: indexerStartupProbe(),
			LivenessProbe: &corev1.Probe{
				ProbeHandler: corev1.ProbeHandler{
					TCPSocket: &corev1.TCPSocketAction{
						Port: intstr.FromInt(int(constants.PortIndexerREST)),
					},
				},
				InitialDelaySeconds: 120,
				PeriodSeconds:       30,
				TimeoutSeconds:      5,
				FailureThreshold:    5,
			},
			ReadinessProbe: &corev1.Probe{
				ProbeHandler: corev1.ProbeHandler{
					TCPSocket: &corev1.TCPSocketAction{
						Port: intstr.FromInt(int(constants.PortIndexerREST)),
					},
				},
				InitialDelaySeconds: 60,
				PeriodSeconds:       10,
				TimeoutSeconds:      5,
				FailureThreshold:    3,
			},
		},
	}
	containers = append(containers, b.extraContainers...)

	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:        b.name,
			Namespace:   b.namespace,
			Labels:      labels,
			Annotations: b.annotations,
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas:    &b.replicas,
			ServiceName: constants.IndexerHeadlessName(b.clusterName),
			// MinReadySeconds ensures pod is stable before considered available
			// This prevents premature progression during rolling updates
			MinReadySeconds: 30,
			// Parallel allows all pods to start simultaneously, which is required for
			// OpenSearch cluster formation - nodes need to discover each other at startup
			PodManagementPolicy: appsv1.ParallelPodManagement,
			UpdateStrategy:      rolling.StatefulSetUpdateStrategy(b.resolveUpdateStrategy()),
			Selector: &metav1.LabelSelector{
				MatchLabels: selectorLabels,
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      labels,
					Annotations: b.podAnnotations,
				},
				Spec: corev1.PodSpec{
					TerminationGracePeriodSeconds: b.terminationGracePeriodSeconds,
					ServiceAccountName:            b.serviceAccountName,
					NodeSelector:                  b.nodeSelector,
					Tolerations:                   b.tolerations,
					Affinity:                      b.affinity,
					ImagePullSecrets:              b.imagePullSecrets,
					TopologySpreadConstraints:     b.topologySpreadConstraints,
					SecurityContext:               podSecCtx,
					InitContainers:                initContainers,
					Containers:                    containers,
					Volumes:                       volumes,
				},
			},
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:   constants.VolumeNameIndexerData,
						Labels: selectorLabels,
					},
					Spec: corev1.PersistentVolumeClaimSpec{
						AccessModes: []corev1.PersistentVolumeAccessMode{
							corev1.ReadWriteOnce,
						},
						StorageClassName: b.storageClassName,
						Resources: corev1.VolumeResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceStorage: resource.MustParse(b.storageSize),
							},
						},
					},
				},
			},
		},
	}

	return sts
}

// buildLabels builds the complete label set
func (b *IndexerStatefulSetBuilder) buildLabels() map[string]string {
	labels := constants.CommonLabels(b.clusterName, constants.ComponentIndexer, b.version)
	maps.Copy(labels, b.labels)
	return labels
}

// buildSelectorLabels builds the selector labels
func (b *IndexerStatefulSetBuilder) buildSelectorLabels() map[string]string {
	return constants.SelectorLabels(b.clusterName, constants.ComponentIndexer)
}

// buildVolumes builds the volume list
func (b *IndexerStatefulSetBuilder) buildVolumes() []corev1.Volume {
	volumes := []corev1.Volume{
		{
			Name: constants.VolumeNameIndexerConfig,
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: constants.IndexerConfigName(b.clusterName),
					},
				},
			},
		},
		{
			Name: constants.VolumeNameIndexerCerts,
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{
					SecretName: constants.IndexerCertsName(b.clusterName),
				},
			},
		},
		{
			Name: constants.VolumeNameAdminCerts,
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{
					SecretName: constants.AdminCertsName(b.clusterName),
				},
			},
		},
		{
			Name: constants.VolumeNameIndexerSecurity,
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{
					SecretName: constants.IndexerSecurityName(b.clusterName),
				},
			},
		},
		{
			Name: constants.VolumeNameConfigProcessed,
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{
					SizeLimit: func() *resource.Quantity { q := resource.MustParse("10Mi"); return &q }(),
				},
			},
		},
	}

	// Add repository plugin volumes (secrets + keystore)
	if b.cluster != nil {
		installer := plugins.NewFromCluster(b.cluster)
		if installer != nil && installer.NeedsInstallation() {
			volumes = append(volumes, installer.GetSecretVolumes()...)
			volumes = append(volumes, installer.GetKeystoreVolume())
		}
	}

	// Add custom volumes
	volumes = append(volumes, b.volumes...)

	return volumes
}

// buildVolumeMounts builds the volume mount list
func (b *IndexerStatefulSetBuilder) buildVolumeMounts() []corev1.VolumeMount {
	configPath := constants.IndexerConfigFilePath(b.version)
	securityConfigDir := constants.IndexerSecurityConfigDir(b.version)
	certsDir := constants.IndexerCertsDir(b.version)

	mounts := []corev1.VolumeMount{
		{
			Name:      constants.VolumeNameIndexerData,
			MountPath: constants.PathIndexerData,
		},
		// Mount opensearch.yml at the correct location based on Wazuh version
		{
			Name:      constants.VolumeNameConfigProcessed,
			MountPath: configPath,
			SubPath:   constants.ConfigMapKeyOpenSearchYml,
			ReadOnly:  true,
		},
		// Mount certificates as directory (without subPath) to enable hot reload
		// When secrets are mounted without subPath, Kubernetes automatically updates
		// the files when the Secret changes, enabling OpenSearch SSL hot reload
		{
			Name:      constants.VolumeNameIndexerCerts,
			MountPath: certsDir,
			ReadOnly:  true,
		},
		// Admin certificates for securityadmin tool
		{
			Name:      constants.VolumeNameAdminCerts,
			MountPath: constants.PathIndexerAdminCerts,
			ReadOnly:  true,
		},
		// Security config at the correct location based on Wazuh version
		// All files are required for the security plugin to auto-initialize the
		// .opendistro_security index when allow_default_init_securityindex is true.
		{
			Name:      constants.VolumeNameConfigProcessed,
			MountPath: securityConfigDir + "/internal_users.yml",
			SubPath:   constants.SecretKeyInternalUsers,
			ReadOnly:  true,
		},
		{
			Name:      constants.VolumeNameConfigProcessed,
			MountPath: securityConfigDir + "/roles_mapping.yml",
			SubPath:   constants.SecretKeyRolesMapping,
			ReadOnly:  true,
		},
		{
			Name:      constants.VolumeNameConfigProcessed,
			MountPath: securityConfigDir + "/roles.yml",
			SubPath:   constants.SecretKeyRoles,
			ReadOnly:  true,
		},
		{
			Name:      constants.VolumeNameConfigProcessed,
			MountPath: securityConfigDir + "/action_groups.yml",
			SubPath:   constants.SecretKeyActionGroups,
			ReadOnly:  true,
		},
		{
			Name:      constants.VolumeNameConfigProcessed,
			MountPath: securityConfigDir + "/tenants.yml",
			SubPath:   constants.SecretKeyTenants,
			ReadOnly:  true,
		},
		{
			Name:      constants.VolumeNameConfigProcessed,
			MountPath: securityConfigDir + "/config.yml",
			SubPath:   constants.SecretKeySecurityConfig,
			ReadOnly:  true,
		},
	}

	// Add plugins directory mount if monitoring is enabled
	// This allows the prometheus-exporter plugin to be loaded from persistent storage
	if b.cluster != nil {
		pluginsMount := monitoring.GetPluginsVolumeMountFromSpec(b.cluster)
		if pluginsMount != nil {
			mounts = append(mounts, *pluginsMount)
		}
	}

	// Add repository plugin mounts (plugins directory + keystore)
	if b.cluster != nil {
		installer := plugins.NewFromCluster(b.cluster)
		if installer != nil && installer.NeedsInstallation() {
			// Add plugins directory mount if monitoring didn't already add it
			if monitoring.GetPluginsVolumeMountFromSpec(b.cluster) == nil {
				mounts = append(mounts, installer.GetPluginsVolumeMount())
			}
			mounts = append(mounts, installer.GetKeystoreVolumeMount())
		}
	}

	// Add custom volume mounts
	mounts = append(mounts, b.volumeMounts...)

	return mounts
}

// buildEnvVars builds the environment variables
func (b *IndexerStatefulSetBuilder) buildEnvVars() []corev1.EnvVar {
	env := []corev1.EnvVar{
		{
			Name:  "cluster.name",
			Value: b.clusterName,
		},
		{
			Name: "node.name",
			ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{
					FieldPath: "metadata.name",
				},
			},
		},
		{
			Name:  "discovery.seed_hosts",
			Value: b.name,
		},
		{
			Name:  "OPENSEARCH_JAVA_OPTS",
			Value: b.javaOpts,
		},
		{
			Name:  "bootstrap.memory_lock",
			Value: "false",
		},
		{
			Name:  "network.host",
			Value: "0.0.0.0",
		},
		// Required for OpenSearch 2.12+
		{
			Name: "OPENSEARCH_INITIAL_ADMIN_PASSWORD",
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: constants.IndexerCredentialsName(b.clusterName),
					},
					Key: constants.SecretKeyAdminPassword,
				},
			},
		},
	}

	// Add initial master nodes for cluster formation
	env = append(env, corev1.EnvVar{
		Name:  "cluster.initial_master_nodes",
		Value: b.buildInitialMasterNodes(),
	})

	// Add custom env vars
	env = append(env, b.env...)

	return env
}

// buildInitialMasterNodes builds the initial master nodes list
func (b *IndexerStatefulSetBuilder) buildInitialMasterNodes() string {
	var nodes strings.Builder
	for i := range b.replicas {
		if i > 0 {
			nodes.WriteString(",")
		}
		fmt.Fprintf(&nodes, "%s-%d", b.name, i)
	}
	return nodes.String()
}

// buildInitContainers creates the init containers for the StatefulSet
func (b *IndexerStatefulSetBuilder) buildInitContainers(_ string) []corev1.Container {
	initContainers := []corev1.Container{
		{
			Name:    "init-config",
			Image:   constants.ImageBusyboxStable,
			Command: []string{"sh", "-c"},
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: new(false),
				ReadOnlyRootFilesystem:   new(false), // Needs to write to /tmp/config
				Capabilities: &corev1.Capabilities{
					Drop: []corev1.Capability{"ALL"},
				},
			},
			Args: []string{`
set -e
echo "Substituting environment variables in opensearch.yml..."
sed -e "s|\${NODE_NAME}|$NODE_NAME|g" \
    -e "s|\${CLUSTER_NAME}|$CLUSTER_NAME|g" \
    /tmp/config-template/opensearch.yml > /tmp/config/opensearch.yml

echo "Copying security configuration files..."
cp /tmp/security-template/*.yml /tmp/config/ 2>/dev/null || true

echo "Configuration files prepared"
ls -la /tmp/config/
`},
			Env: []corev1.EnvVar{
				{
					Name: "NODE_NAME",
					ValueFrom: &corev1.EnvVarSource{
						FieldRef: &corev1.ObjectFieldSelector{
							FieldPath: "metadata.name",
						},
					},
				},
				{
					Name:  "CLUSTER_NAME",
					Value: b.clusterName,
				},
			},
			VolumeMounts: []corev1.VolumeMount{
				{
					Name:      constants.VolumeNameIndexerConfig,
					MountPath: "/tmp/config-template",
					ReadOnly:  true,
				},
				{
					Name:      constants.VolumeNameIndexerSecurity,
					MountPath: "/tmp/security-template",
					ReadOnly:  true,
				},
				{
					Name:      constants.VolumeNameConfigProcessed,
					MountPath: "/tmp/config",
				},
			},
		},
		{
			Name:    "volume-mount-hack",
			Image:   constants.ImageBusyboxStable,
			Command: []string{"sh", "-c", fmt.Sprintf("chown -R 1000:1000 %s || true", constants.PathIndexerData)},
			SecurityContext: &corev1.SecurityContext{
				RunAsUser: new(int64(0)),
			},
			VolumeMounts: []corev1.VolumeMount{
				{
					Name:      constants.VolumeNameIndexerData,
					MountPath: constants.PathIndexerData,
				},
			},
		},
		{
			Name:            "increase-the-vm-max-map-count",
			Image:           constants.ImageBusyboxStable,
			ImagePullPolicy: corev1.PullIfNotPresent,
			Command: []string{
				"/bin/sh", "-ec",
				fmt.Sprintf(`CURRENT=$(sysctl -n vm.max_map_count)
DESIRED="%d"
if [ "$DESIRED" -gt "$CURRENT" ]; then
  sysctl -w vm.max_map_count=$DESIRED
fi`, config.VMMaxMapCount()),
			},
			SecurityContext: &corev1.SecurityContext{
				Capabilities: &corev1.Capabilities{
					Add: []corev1.Capability{
						"SYS_ADMIN",
					},
				},
				Privileged: new(true),
				RunAsUser:  new(int64(0)),
			},
		},
	}

	// Add Prometheus exporter plugin installation init container if monitoring is enabled
	if b.cluster != nil {
		pluginContainer := monitoring.BuildPluginInstallInitContainerFromSpec(b.cluster)
		if pluginContainer != nil {
			initContainers = append(initContainers, *pluginContainer)
		}
	}

	// Add repository plugin installation and keystore setup init containers
	if b.cluster != nil {
		installer := plugins.NewFromCluster(b.cluster)
		if installer != nil && installer.NeedsInstallation() {
			initContainers = append(initContainers, installer.BuildInstallInitContainer(), installer.BuildKeystoreInitContainer())
		}
	}

	return initContainers
}

// resolveUpdateStrategy returns the configured strategy or defaults to RollingUpdate
func (b *IndexerStatefulSetBuilder) resolveUpdateStrategy() appsv1.StatefulSetUpdateStrategyType {
	if b.updateStrategy != "" {
		return b.updateStrategy
	}
	return appsv1.RollingUpdateStatefulSetStrategyType
}

// indexerStartupProbe gives the indexer up to 10 minutes to open its REST port. A cold
// JVM with a large heap on slow disks can take longer than the liveness budget
// (120s + 5x30s); liveness and readiness only start once this probe succeeds, so a
// slow first start is no longer killed and restarted from scratch.
func indexerStartupProbe() *corev1.Probe {
	return &corev1.Probe{
		ProbeHandler: corev1.ProbeHandler{
			TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt(int(constants.PortIndexerREST))},
		},
		PeriodSeconds:    10,
		TimeoutSeconds:   5,
		FailureThreshold: 60,
	}
}

// indexerPodSecurityContext returns the indexer pod security context: FSGroup/RunAsUser
// 1000 and the RuntimeDefault seccomp profile, each field overridden by the user's when set.
// RunAsNonRoot is not set by default: the volume-mount-hack init container runs as root.
func indexerPodSecurityContext(override *corev1.PodSecurityContext) *corev1.PodSecurityContext {
	sc := &corev1.PodSecurityContext{
		FSGroup:   new(int64(1000)),
		RunAsUser: new(int64(1000)),
		SeccompProfile: &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		},
	}
	if override == nil {
		return sc
	}
	if override.FSGroup != nil {
		sc.FSGroup = override.FSGroup
	}
	if override.RunAsUser != nil {
		sc.RunAsUser = override.RunAsUser
	}
	if override.RunAsGroup != nil {
		sc.RunAsGroup = override.RunAsGroup
	}
	if override.RunAsNonRoot != nil {
		sc.RunAsNonRoot = override.RunAsNonRoot
	}
	if override.SeccompProfile != nil {
		sc.SeccompProfile = override.SeccompProfile
	}
	if override.SELinuxOptions != nil {
		sc.SELinuxOptions = override.SELinuxOptions
	}
	if len(override.Sysctls) > 0 {
		sc.Sysctls = override.Sysctls
	}
	if override.SupplementalGroups != nil {
		sc.SupplementalGroups = override.SupplementalGroups
	}
	return sc
}

// indexerContainerSecurityContext returns the OpenSearch container security context: no
// privilege escalation and every capability dropped, each field overridden by the user's.
func indexerContainerSecurityContext(override *corev1.SecurityContext) *corev1.SecurityContext {
	sc := &corev1.SecurityContext{
		AllowPrivilegeEscalation: new(false),
		Capabilities: &corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
		},
	}
	if override == nil {
		return sc
	}
	if override.AllowPrivilegeEscalation != nil {
		sc.AllowPrivilegeEscalation = override.AllowPrivilegeEscalation
	}
	if override.Capabilities != nil {
		sc.Capabilities = override.Capabilities
	}
	if override.RunAsUser != nil {
		sc.RunAsUser = override.RunAsUser
	}
	if override.RunAsGroup != nil {
		sc.RunAsGroup = override.RunAsGroup
	}
	if override.RunAsNonRoot != nil {
		sc.RunAsNonRoot = override.RunAsNonRoot
	}
	if override.ReadOnlyRootFilesystem != nil {
		sc.ReadOnlyRootFilesystem = override.ReadOnlyRootFilesystem
	}
	if override.Privileged != nil {
		sc.Privileged = override.Privileged
	}
	if override.SeccompProfile != nil {
		sc.SeccompProfile = override.SeccompProfile
	}
	if override.SELinuxOptions != nil {
		sc.SELinuxOptions = override.SELinuxOptions
	}
	return sc
}
