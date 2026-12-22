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

package deployments

import (
	"fmt"
	"maps"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/monitoring"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/plugins"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/rolling"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// NodePoolStatefulSetBuilder builds a StatefulSet for an OpenSearch nodePool
// This is used in advanced topology mode where each nodePool has dedicated roles
type NodePoolStatefulSetBuilder struct {
	clusterName               string
	namespace                 string
	poolName                  string
	version                   string
	replicas                  int32
	roles                     []string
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
	// Service account name
	serviceAccountName string
	// Update strategy for the StatefulSet
	updateStrategy appsv1.StatefulSetUpdateStrategyType
	// Image pull policy of the OpenSearch container
	imagePullPolicy corev1.PullPolicy
	// Pod-level security context override
	securityContext *corev1.PodSecurityContext
	// Container-level security context override
	containerSecurityContext *corev1.SecurityContext
}

// NewNodePoolStatefulSetBuilder creates a new NodePoolStatefulSetBuilder
func NewNodePoolStatefulSetBuilder(clusterName, namespace, poolName string) *NodePoolStatefulSetBuilder {
	return &NodePoolStatefulSetBuilder{
		clusterName: clusterName,
		namespace:   namespace,
		poolName:    poolName,
		version:     constants.DefaultWazuhVersion,
		replicas:    1,
		storageSize: constants.DefaultIndexerStorageSize,
		javaOpts:    constants.DefaultIndexerJavaOpts,
		labels:      make(map[string]string),
		annotations: make(map[string]string),
	}
}

// WithVersion sets the Wazuh version (determines OpenSearch image)
func (b *NodePoolStatefulSetBuilder) WithVersion(version string) *NodePoolStatefulSetBuilder {
	b.version = version
	return b
}

// WithReplicas sets the number of replicas
func (b *NodePoolStatefulSetBuilder) WithReplicas(replicas int32) *NodePoolStatefulSetBuilder {
	b.replicas = replicas
	return b
}

// WithRoles sets the OpenSearch node roles
func (b *NodePoolStatefulSetBuilder) WithRoles(roles []string) *NodePoolStatefulSetBuilder {
	b.roles = roles
	return b
}

// WithStorageSize sets the storage size for PVCs
func (b *NodePoolStatefulSetBuilder) WithStorageSize(size string) *NodePoolStatefulSetBuilder {
	b.storageSize = size
	return b
}

// WithStorageClassName sets the storage class name
func (b *NodePoolStatefulSetBuilder) WithStorageClassName(className string) *NodePoolStatefulSetBuilder {
	b.storageClassName = &className
	return b
}

// WithResources sets the resource requirements
func (b *NodePoolStatefulSetBuilder) WithResources(resources *corev1.ResourceRequirements) *NodePoolStatefulSetBuilder {
	b.resources = resources
	return b
}

// WithImage sets the container image
func (b *NodePoolStatefulSetBuilder) WithImage(image string) *NodePoolStatefulSetBuilder {
	b.image = image
	return b
}

// WithNodeSelector sets the node selector
func (b *NodePoolStatefulSetBuilder) WithNodeSelector(nodeSelector map[string]string) *NodePoolStatefulSetBuilder {
	b.nodeSelector = nodeSelector
	return b
}

// WithTolerations sets the tolerations
func (b *NodePoolStatefulSetBuilder) WithTolerations(tolerations []corev1.Toleration) *NodePoolStatefulSetBuilder {
	b.tolerations = tolerations
	return b
}

// WithAffinity sets the affinity
func (b *NodePoolStatefulSetBuilder) WithAffinity(affinity *corev1.Affinity) *NodePoolStatefulSetBuilder {
	b.affinity = affinity
	return b
}

// WithImagePullSecrets sets the image pull secrets
func (b *NodePoolStatefulSetBuilder) WithImagePullSecrets(secrets []corev1.LocalObjectReference) *NodePoolStatefulSetBuilder {
	b.imagePullSecrets = secrets
	return b
}

// WithTopologySpreadConstraints sets the topology spread constraints
func (b *NodePoolStatefulSetBuilder) WithTopologySpreadConstraints(constraints []corev1.TopologySpreadConstraint) *NodePoolStatefulSetBuilder {
	b.topologySpreadConstraints = constraints
	return b
}

// WithLabels adds custom labels
func (b *NodePoolStatefulSetBuilder) WithLabels(labels map[string]string) *NodePoolStatefulSetBuilder {
	maps.Copy(b.labels, labels)
	return b
}

// WithAnnotations adds custom annotations
func (b *NodePoolStatefulSetBuilder) WithAnnotations(annotations map[string]string) *NodePoolStatefulSetBuilder {
	maps.Copy(b.annotations, annotations)
	return b
}

// WithPodAnnotations sets pod annotations
func (b *NodePoolStatefulSetBuilder) WithPodAnnotations(annotations map[string]string) *NodePoolStatefulSetBuilder {
	// A copy: the cert/config hashes added later must not leak into the CR spec.
	b.podAnnotations = maps.Clone(annotations)
	return b
}

// WithEnv adds environment variables
func (b *NodePoolStatefulSetBuilder) WithEnv(env []corev1.EnvVar) *NodePoolStatefulSetBuilder {
	b.env = env
	return b
}

// WithEnvFrom adds environment variable sources
func (b *NodePoolStatefulSetBuilder) WithEnvFrom(envFrom []corev1.EnvFromSource) *NodePoolStatefulSetBuilder {
	b.envFrom = envFrom
	return b
}

// WithVolumes adds volumes
func (b *NodePoolStatefulSetBuilder) WithVolumes(volumes []corev1.Volume) *NodePoolStatefulSetBuilder {
	b.volumes = volumes
	return b
}

// WithVolumeMounts adds volume mounts
func (b *NodePoolStatefulSetBuilder) WithVolumeMounts(mounts []corev1.VolumeMount) *NodePoolStatefulSetBuilder {
	b.volumeMounts = mounts
	return b
}

// WithJavaOpts sets the JVM options
func (b *NodePoolStatefulSetBuilder) WithJavaOpts(opts string) *NodePoolStatefulSetBuilder {
	b.javaOpts = opts
	return b
}

// WithCertHash sets the certificate hash annotation on pods
func (b *NodePoolStatefulSetBuilder) WithCertHash(hash string) *NodePoolStatefulSetBuilder {
	if hash != "" {
		if b.podAnnotations == nil {
			b.podAnnotations = make(map[string]string)
		}
		b.podAnnotations[constants.AnnotationCertHash] = hash
	}
	return b
}

// WithSpecHash sets the spec hash annotation on the StatefulSet
func (b *NodePoolStatefulSetBuilder) WithSpecHash(hash string) *NodePoolStatefulSetBuilder {
	if hash != "" {
		b.annotations[constants.AnnotationSpecHash] = hash
	}
	return b
}

// WithConfigHash sets the config hash annotation on pods
func (b *NodePoolStatefulSetBuilder) WithConfigHash(hash string) *NodePoolStatefulSetBuilder {
	if hash != "" {
		if b.podAnnotations == nil {
			b.podAnnotations = make(map[string]string)
		}
		b.podAnnotations[constants.AnnotationConfigHash] = hash
	}
	return b
}

// WithCluster sets the WazuhCluster reference for monitoring configuration
func (b *NodePoolStatefulSetBuilder) WithCluster(cluster *wazuhv1.WazuhCluster) *NodePoolStatefulSetBuilder {
	b.cluster = cluster
	return b
}

// WithExtraInitContainers sets extra init containers
func (b *NodePoolStatefulSetBuilder) WithExtraInitContainers(containers []corev1.Container) *NodePoolStatefulSetBuilder {
	b.extraInitContainers = containers
	return b
}

// WithExtraContainers sets extra sidecar containers
func (b *NodePoolStatefulSetBuilder) WithExtraContainers(containers []corev1.Container) *NodePoolStatefulSetBuilder {
	b.extraContainers = containers
	return b
}

// WithTerminationGracePeriodSeconds sets the termination grace period for pods
func (b *NodePoolStatefulSetBuilder) WithTerminationGracePeriodSeconds(seconds *int64) *NodePoolStatefulSetBuilder {
	b.terminationGracePeriodSeconds = seconds
	return b
}

// WithServiceAccountName sets the service account name for pods
func (b *NodePoolStatefulSetBuilder) WithServiceAccountName(name string) *NodePoolStatefulSetBuilder {
	b.serviceAccountName = name
	return b
}

// WithUpdateStrategy sets the StatefulSet update strategy type
func (b *NodePoolStatefulSetBuilder) WithUpdateStrategy(strategy appsv1.StatefulSetUpdateStrategyType) *NodePoolStatefulSetBuilder {
	b.updateStrategy = strategy
	return b
}

// WithImagePullPolicy sets the image pull policy of the OpenSearch container
func (b *NodePoolStatefulSetBuilder) WithImagePullPolicy(policy corev1.PullPolicy) *NodePoolStatefulSetBuilder {
	b.imagePullPolicy = policy
	return b
}

// WithSecurityContext sets the pod-level security context override, merged with the
// builder defaults (FSGroup, RunAsUser, SeccompProfile).
func (b *NodePoolStatefulSetBuilder) WithSecurityContext(sc *corev1.PodSecurityContext) *NodePoolStatefulSetBuilder {
	b.securityContext = sc
	return b
}

// WithContainerSecurityContext sets the container-level security context override, merged
// with the builder defaults (AllowPrivilegeEscalation=false, Drop ALL).
func (b *NodePoolStatefulSetBuilder) WithContainerSecurityContext(sc *corev1.SecurityContext) *NodePoolStatefulSetBuilder {
	b.containerSecurityContext = sc
	return b
}

// resolveUpdateStrategy returns the configured strategy or defaults to RollingUpdate
func (b *NodePoolStatefulSetBuilder) resolveUpdateStrategy() appsv1.StatefulSetUpdateStrategyType {
	if b.updateStrategy != "" {
		return b.updateStrategy
	}
	return appsv1.RollingUpdateStatefulSetStrategyType
}

// Build creates the StatefulSet for this nodePool
func (b *NodePoolStatefulSetBuilder) Build() *appsv1.StatefulSet {
	name := constants.IndexerNodePoolName(b.clusterName, b.poolName)
	headlessServiceName := constants.IndexerNodePoolHeadlessName(b.clusterName, b.poolName)
	configMapName := constants.IndexerNodePoolConfigName(b.clusterName, b.poolName)

	labels := b.buildLabels()
	selectorLabels := b.buildSelectorLabels()

	// Default image if not set
	image := b.image
	if image == "" {
		image = fmt.Sprintf("%s:%s", constants.DefaultWazuhIndexerImage, b.version)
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
	volumes := b.buildVolumes(configMapName)

	// Build volume mounts
	volumeMounts := b.buildVolumeMounts()

	// Build env vars
	env := b.buildEnvVars()

	imagePullPolicy := b.imagePullPolicy
	if imagePullPolicy == "" {
		imagePullPolicy = corev1.PullIfNotPresent
	}

	// Build init containers and append extras
	initContainers := b.buildInitContainers(image, configMapName)
	initContainers = append(initContainers, b.extraInitContainers...)

	// Build containers list and append extras
	containers := []corev1.Container{
		{
			Name:            constants.ContainerNameOpenSearch,
			Image:           image,
			ImagePullPolicy: imagePullPolicy,
			Resources:       *resources,
			SecurityContext: indexerContainerSecurityContext(b.containerSecurityContext),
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
			Name:        name,
			Namespace:   b.namespace,
			Labels:      labels,
			Annotations: b.annotations,
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas:    &b.replicas,
			ServiceName: headlessServiceName,
			// MinReadySeconds ensures pod is stable before considered available
			// This prevents premature progression during rolling updates
			MinReadySeconds: 30,
			// Parallel allows all pods to start simultaneously for cluster formation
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
					SecurityContext:               indexerPodSecurityContext(b.securityContext),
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
func (b *NodePoolStatefulSetBuilder) buildLabels() map[string]string {
	labels := constants.CommonLabels(b.clusterName, constants.ComponentIndexer, b.version)
	// Add nodePool-specific labels
	labels[constants.LabelNodePool] = b.poolName
	maps.Copy(labels, b.labels)
	return labels
}

// buildSelectorLabels builds the selector labels
func (b *NodePoolStatefulSetBuilder) buildSelectorLabels() map[string]string {
	labels := constants.SelectorLabels(b.clusterName, constants.ComponentIndexer)
	// Add nodePool label to selector for pool-specific targeting
	labels[constants.LabelNodePool] = b.poolName
	return labels
}

// buildVolumes builds the volume list
func (b *NodePoolStatefulSetBuilder) buildVolumes(configMapName string) []corev1.Volume {
	volumes := []corev1.Volume{
		{
			Name: constants.VolumeNameIndexerConfig,
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: configMapName,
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
func (b *NodePoolStatefulSetBuilder) buildVolumeMounts() []corev1.VolumeMount {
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
		// Mount certificates as directory for hot reload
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
func (b *NodePoolStatefulSetBuilder) buildEnvVars() []corev1.EnvVar {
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

	// Add custom env vars
	env = append(env, b.env...)

	return env
}

// buildInitContainers creates the init containers for the StatefulSet
func (b *NodePoolStatefulSetBuilder) buildInitContainers(_, _ string) []corev1.Container {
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
			Name:  "increase-the-vm-max-map-count",
			Image: constants.ImageBusyboxStable,
			Command: []string{
				"sh", "-c",
				"sysctl -w vm.max_map_count=262144 || echo 'sysctl failed - vm.max_map_count might need to be set on the host node'",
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
