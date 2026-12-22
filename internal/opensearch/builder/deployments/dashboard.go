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
	"strconv"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// DashboardDeploymentBuilder builds a Deployment for OpenSearch Dashboard
type DashboardDeploymentBuilder struct {
	name                          string
	namespace                     string
	clusterName                   string
	version                       string
	replicas                      int32
	resources                     *corev1.ResourceRequirements
	image                         string
	nodeSelector                  map[string]string
	tolerations                   []corev1.Toleration
	affinity                      *corev1.Affinity
	imagePullSecrets              []corev1.LocalObjectReference
	topologySpreadConstraints     []corev1.TopologySpreadConstraint
	labels                        map[string]string
	annotations                   map[string]string
	podAnnotations                map[string]string
	env                           []corev1.EnvVar
	envFrom                       []corev1.EnvFromSource
	volumes                       []corev1.Volume
	volumeMounts                  []corev1.VolumeMount
	indexerURL                    string
	wazuhPlugin                   bool
	runAs                         bool
	terminationGracePeriodSeconds *int64
	enableSSL                     bool
	// Extra init containers
	extraInitContainers []corev1.Container
	// Extra sidecar containers
	extraContainers []corev1.Container
	// Service account name
	serviceAccountName string
	// Image pull policy
	imagePullPolicy corev1.PullPolicy
	// Pod-level security context override
	securityContext *corev1.PodSecurityContext
	// Container-level security context override
	containerSecurityContext *corev1.SecurityContext
}

// NewDashboardDeploymentBuilder creates a new DashboardDeploymentBuilder
func NewDashboardDeploymentBuilder(clusterName, namespace string) *DashboardDeploymentBuilder {
	name := constants.DashboardName(clusterName)
	indexerURL := fmt.Sprintf("https://%s:%d", constants.IndexerServiceFQDN(clusterName, namespace), constants.PortIndexerREST)
	return &DashboardDeploymentBuilder{
		name:        name,
		namespace:   namespace,
		clusterName: clusterName,
		version:     constants.DefaultWazuhVersion, // Use Wazuh version as default (wazuhPlugin=true by default)
		replicas:    constants.DefaultDashboardReplicas,
		indexerURL:  indexerURL,
		wazuhPlugin: true,
		enableSSL:   true,
		labels:      make(map[string]string),
		annotations: make(map[string]string),
	}
}

// WithVersion sets the OpenSearch Dashboard version
func (b *DashboardDeploymentBuilder) WithVersion(version string) *DashboardDeploymentBuilder {
	b.version = version
	return b
}

// WithReplicas sets the number of replicas
func (b *DashboardDeploymentBuilder) WithReplicas(replicas int32) *DashboardDeploymentBuilder {
	b.replicas = replicas
	return b
}

// WithResources sets the resource requirements
func (b *DashboardDeploymentBuilder) WithResources(resources *corev1.ResourceRequirements) *DashboardDeploymentBuilder {
	b.resources = resources
	return b
}

// WithImage sets the container image
func (b *DashboardDeploymentBuilder) WithImage(image string) *DashboardDeploymentBuilder {
	b.image = image
	return b
}

// WithImagePullPolicy sets the image pull policy for the main container
func (b *DashboardDeploymentBuilder) WithImagePullPolicy(policy corev1.PullPolicy) *DashboardDeploymentBuilder {
	b.imagePullPolicy = policy
	return b
}

// WithNodeSelector sets the node selector
func (b *DashboardDeploymentBuilder) WithNodeSelector(nodeSelector map[string]string) *DashboardDeploymentBuilder {
	b.nodeSelector = nodeSelector
	return b
}

// WithTolerations sets the tolerations
func (b *DashboardDeploymentBuilder) WithTolerations(tolerations []corev1.Toleration) *DashboardDeploymentBuilder {
	b.tolerations = tolerations
	return b
}

// WithAffinity sets the affinity
func (b *DashboardDeploymentBuilder) WithAffinity(affinity *corev1.Affinity) *DashboardDeploymentBuilder {
	b.affinity = affinity
	return b
}

// WithImagePullSecrets sets the image pull secrets
func (b *DashboardDeploymentBuilder) WithImagePullSecrets(secrets []corev1.LocalObjectReference) *DashboardDeploymentBuilder {
	b.imagePullSecrets = secrets
	return b
}

// WithTopologySpreadConstraints sets the topology spread constraints
func (b *DashboardDeploymentBuilder) WithTopologySpreadConstraints(constraints []corev1.TopologySpreadConstraint) *DashboardDeploymentBuilder {
	b.topologySpreadConstraints = constraints
	return b
}

// WithLabels sets custom labels
func (b *DashboardDeploymentBuilder) WithLabels(labels map[string]string) *DashboardDeploymentBuilder {
	maps.Copy(b.labels, labels)
	return b
}

// WithAnnotations sets custom annotations
func (b *DashboardDeploymentBuilder) WithAnnotations(annotations map[string]string) *DashboardDeploymentBuilder {
	maps.Copy(b.annotations, annotations)
	return b
}

// WithPodAnnotations sets pod annotations
func (b *DashboardDeploymentBuilder) WithPodAnnotations(annotations map[string]string) *DashboardDeploymentBuilder {
	b.podAnnotations = annotations
	return b
}

// WithEnv adds environment variables
func (b *DashboardDeploymentBuilder) WithEnv(env []corev1.EnvVar) *DashboardDeploymentBuilder {
	b.env = env
	return b
}

// WithEnvFrom adds environment variable sources
func (b *DashboardDeploymentBuilder) WithEnvFrom(envFrom []corev1.EnvFromSource) *DashboardDeploymentBuilder {
	b.envFrom = envFrom
	return b
}

// WithVolumes adds volumes
func (b *DashboardDeploymentBuilder) WithVolumes(volumes []corev1.Volume) *DashboardDeploymentBuilder {
	b.volumes = volumes
	return b
}

// WithVolumeMounts adds volume mounts
func (b *DashboardDeploymentBuilder) WithVolumeMounts(mounts []corev1.VolumeMount) *DashboardDeploymentBuilder {
	b.volumeMounts = mounts
	return b
}

// WithIndexerURL sets the OpenSearch indexer URL
func (b *DashboardDeploymentBuilder) WithIndexerURL(url string) *DashboardDeploymentBuilder {
	b.indexerURL = url
	return b
}

// WithWazuhPlugin enables or disables the Wazuh plugin
func (b *DashboardDeploymentBuilder) WithWazuhPlugin(enabled bool) *DashboardDeploymentBuilder {
	b.wazuhPlugin = enabled
	return b
}

// WithRunAs sets whether the Wazuh app authenticates to the Manager API using
// run_as (auth-context impersonation). It is consumed by wazuh_app_config.sh
// (RUN_AS env) when rendering the effective wazuh.yml hosts block. Including it
// in the pod spec ensures a change rolls out the dashboard.
func (b *DashboardDeploymentBuilder) WithRunAs(runAs bool) *DashboardDeploymentBuilder {
	b.runAs = runAs
	return b
}

// WithEnableSSL sets whether the dashboard server should use SSL
func (b *DashboardDeploymentBuilder) WithEnableSSL(enabled bool) *DashboardDeploymentBuilder {
	b.enableSSL = enabled
	return b
}

// WithCertHash sets the certificate hash annotation on pods
// This triggers pod restart when certificates are renewed
func (b *DashboardDeploymentBuilder) WithCertHash(hash string) *DashboardDeploymentBuilder {
	if hash != "" {
		if b.podAnnotations == nil {
			b.podAnnotations = make(map[string]string)
		}
		b.podAnnotations[constants.AnnotationCertHash] = hash
	}
	return b
}

// WithSpecHash sets the spec hash annotation on the Deployment
// This enables detection of CRD spec changes (version, resources, replicas, etc.)
func (b *DashboardDeploymentBuilder) WithSpecHash(hash string) *DashboardDeploymentBuilder {
	if hash != "" {
		b.annotations[constants.AnnotationSpecHash] = hash
	}
	return b
}

// WithConfigHash sets the config hash annotation on pods
// This triggers pod restart when ConfigMap content changes
func (b *DashboardDeploymentBuilder) WithConfigHash(hash string) *DashboardDeploymentBuilder {
	if hash != "" {
		if b.podAnnotations == nil {
			b.podAnnotations = make(map[string]string)
		}
		b.podAnnotations[constants.AnnotationConfigHash] = hash
	}
	return b
}

// WithExtraInitContainers sets extra init containers
func (b *DashboardDeploymentBuilder) WithExtraInitContainers(containers []corev1.Container) *DashboardDeploymentBuilder {
	b.extraInitContainers = containers
	return b
}

// WithExtraContainers sets extra sidecar containers
func (b *DashboardDeploymentBuilder) WithExtraContainers(containers []corev1.Container) *DashboardDeploymentBuilder {
	b.extraContainers = containers
	return b
}

// WithTerminationGracePeriodSeconds sets the termination grace period for pods
func (b *DashboardDeploymentBuilder) WithTerminationGracePeriodSeconds(seconds *int64) *DashboardDeploymentBuilder {
	b.terminationGracePeriodSeconds = seconds
	return b
}

// WithServiceAccountName sets the ServiceAccount name on the PodSpec
func (b *DashboardDeploymentBuilder) WithServiceAccountName(name string) *DashboardDeploymentBuilder {
	b.serviceAccountName = name
	return b
}

// WithSecurityContext sets the pod-level security context override
// Non-nil fields in sc will override the corresponding defaults.
func (b *DashboardDeploymentBuilder) WithSecurityContext(sc *corev1.PodSecurityContext) *DashboardDeploymentBuilder {
	b.securityContext = sc
	return b
}

// WithContainerSecurityContext sets the container-level security context override
// Non-nil fields in sc will override the corresponding defaults.
func (b *DashboardDeploymentBuilder) WithContainerSecurityContext(sc *corev1.SecurityContext) *DashboardDeploymentBuilder {
	b.containerSecurityContext = sc
	return b
}

// Build creates the Deployment
func (b *DashboardDeploymentBuilder) Build() *appsv1.Deployment {
	labels := b.buildLabels()
	selectorLabels := b.buildSelectorLabels()

	// Default image if not set
	image := b.image
	if image == "" {
		if b.wazuhPlugin {
			image = fmt.Sprintf("wazuh/wazuh-dashboard:%s", b.version)
		} else {
			image = fmt.Sprintf("opensearchproject/opensearch-dashboards:%s", b.version)
		}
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
				corev1.ResourceCPU:    resource.MustParse(constants.DefaultDashboardCPURequest),
				corev1.ResourceMemory: resource.MustParse(constants.DefaultDashboardMemoryRequest),
			},
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse(constants.DefaultDashboardCPULimit),
				corev1.ResourceMemory: resource.MustParse(constants.DefaultDashboardMemoryLimit),
			},
		}
	}

	// Build volumes
	volumes := b.buildVolumes()

	// Build volume mounts
	volumeMounts := b.buildVolumeMounts()

	// Build env vars
	env := b.buildEnvVars()

	// Build pod-level security context with defaults, then merge user overrides
	// Defaults: RunAsNonRoot=true, RunAsUser=1000, FSGroup=1000, SeccompProfile=RuntimeDefault
	podSecCtx := &corev1.PodSecurityContext{
		RunAsNonRoot: func() *bool { b := true; return &b }(),
		RunAsUser:    func() *int64 { u := int64(1000); return &u }(),
		FSGroup:      func() *int64 { g := int64(1000); return &g }(),
		SeccompProfile: &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		},
	}
	if b.securityContext != nil {
		if b.securityContext.FSGroup != nil {
			podSecCtx.FSGroup = b.securityContext.FSGroup
		}
		if b.securityContext.RunAsUser != nil {
			podSecCtx.RunAsUser = b.securityContext.RunAsUser
		}
		if b.securityContext.RunAsGroup != nil {
			podSecCtx.RunAsGroup = b.securityContext.RunAsGroup
		}
		if b.securityContext.RunAsNonRoot != nil {
			podSecCtx.RunAsNonRoot = b.securityContext.RunAsNonRoot
		}
		if b.securityContext.SeccompProfile != nil {
			podSecCtx.SeccompProfile = b.securityContext.SeccompProfile
		}
		if b.securityContext.SELinuxOptions != nil {
			podSecCtx.SELinuxOptions = b.securityContext.SELinuxOptions
		}
		if b.securityContext.Sysctls != nil {
			podSecCtx.Sysctls = b.securityContext.Sysctls
		}
		if b.securityContext.SupplementalGroups != nil {
			podSecCtx.SupplementalGroups = b.securityContext.SupplementalGroups
		}
	}

	// Build container-level security context with defaults, then merge user overrides
	// Defaults: AllowPrivilegeEscalation=true (dashboard requires it)
	containerSecCtx := &corev1.SecurityContext{
		AllowPrivilegeEscalation: func() *bool { b := true; return &b }(),
	}
	if b.containerSecurityContext != nil {
		if b.containerSecurityContext.AllowPrivilegeEscalation != nil {
			containerSecCtx.AllowPrivilegeEscalation = b.containerSecurityContext.AllowPrivilegeEscalation
		}
		if b.containerSecurityContext.Capabilities != nil {
			containerSecCtx.Capabilities = b.containerSecurityContext.Capabilities
		}
		if b.containerSecurityContext.RunAsUser != nil {
			containerSecCtx.RunAsUser = b.containerSecurityContext.RunAsUser
		}
		if b.containerSecurityContext.RunAsGroup != nil {
			containerSecCtx.RunAsGroup = b.containerSecurityContext.RunAsGroup
		}
		if b.containerSecurityContext.RunAsNonRoot != nil {
			containerSecCtx.RunAsNonRoot = b.containerSecurityContext.RunAsNonRoot
		}
		if b.containerSecurityContext.ReadOnlyRootFilesystem != nil {
			containerSecCtx.ReadOnlyRootFilesystem = b.containerSecurityContext.ReadOnlyRootFilesystem
		}
		if b.containerSecurityContext.Privileged != nil {
			containerSecCtx.Privileged = b.containerSecurityContext.Privileged
		}
		if b.containerSecurityContext.SeccompProfile != nil {
			containerSecCtx.SeccompProfile = b.containerSecurityContext.SeccompProfile
		}
		if b.containerSecurityContext.SELinuxOptions != nil {
			containerSecCtx.SELinuxOptions = b.containerSecurityContext.SELinuxOptions
		}
	}

	// Build init containers and append extras
	initContainers := []corev1.Container{
		{
			Name:  "config-processor",
			Image: constants.ImageBusyboxStable,
			Command: []string{
				"sh",
				"-c",
				dashboardConfigProcessScript,
			},
			Env: env,
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: func() *bool { b := false; return &b }(),
				ReadOnlyRootFilesystem:   func() *bool { b := true; return &b }(),
				Capabilities: &corev1.Capabilities{
					Drop: []corev1.Capability{"ALL"},
				},
			},
			VolumeMounts: []corev1.VolumeMount{
				{
					Name:      constants.VolumeNameDashboardConfig,
					MountPath: "/config-template",
					ReadOnly:  true,
				},
				{
					Name:      constants.VolumeNameDashboardConfigProcessed,
					MountPath: "/config-processed",
				},
			},
		},
	}
	initContainers = append(initContainers, b.extraInitContainers...)

	// Build containers list and append extras
	containers := []corev1.Container{
		{
			Name:            "dashboard",
			Image:           image,
			ImagePullPolicy: imagePullPolicy,
			Resources:       *resources,
			SecurityContext: containerSecCtx,
			Ports: []corev1.ContainerPort{
				{Name: constants.PortNameDashboardHTTP, ContainerPort: constants.PortDashboardHTTP, Protocol: corev1.ProtocolTCP},
			},
			Env:          env,
			EnvFrom:      b.envFrom,
			VolumeMounts: volumeMounts,
			// Probes hit /api/status, not /app/login. /app/login is the basicauth login page, so
			// it only answers 200 when auth.type is basicauth; with an external IdP
			// (OpenSearchAuthConfig with OIDC/SAML/JWT) it answers 401 to the unauthenticated
			// kubelet, the probe fails and the dashboard never turns healthy even though it serves
			// real users fine. /api/status answers 200 under every auth type - but only because the
			// generated config lists it in opensearch_security.auth.unauthenticated_routes, which
			// the security plugin defaults to empty. The two changes only work together.
			// The first start optimizes the plugin bundles, which can take longer than the
			// liveness budget (60s + 3x30s): give it up to 10 minutes before liveness starts.
			StartupProbe: &corev1.Probe{
				ProbeHandler: corev1.ProbeHandler{
					HTTPGet: &corev1.HTTPGetAction{
						Path: constants.PathDashboardStatusAPI,
						Port: intstr.FromInt(int(constants.PortDashboardHTTP)),
						Scheme: func() corev1.URIScheme {
							if b.enableSSL {
								return corev1.URISchemeHTTPS
							}
							return corev1.URISchemeHTTP
						}(),
					},
				},
				PeriodSeconds:    10,
				TimeoutSeconds:   5,
				FailureThreshold: 60,
			},
			LivenessProbe: &corev1.Probe{
				ProbeHandler: corev1.ProbeHandler{
					HTTPGet: &corev1.HTTPGetAction{
						Path: constants.PathDashboardStatusAPI,
						Port: intstr.FromInt(int(constants.PortDashboardHTTP)),
						Scheme: func() corev1.URIScheme {
							if b.enableSSL {
								return corev1.URISchemeHTTPS
							}
							return corev1.URISchemeHTTP
						}(),
					},
				},
				InitialDelaySeconds: 60,
				PeriodSeconds:       30,
				TimeoutSeconds:      5,
				FailureThreshold:    3,
			},
			ReadinessProbe: &corev1.Probe{
				ProbeHandler: corev1.ProbeHandler{
					HTTPGet: &corev1.HTTPGetAction{
						Path: constants.PathDashboardStatusAPI,
						Port: intstr.FromInt(int(constants.PortDashboardHTTP)),
						Scheme: func() corev1.URIScheme {
							if b.enableSSL {
								return corev1.URISchemeHTTPS
							}
							return corev1.URISchemeHTTP
						}(),
					},
				},
				InitialDelaySeconds: 30,
				PeriodSeconds:       10,
				TimeoutSeconds:      5,
				FailureThreshold:    3,
			},
		},
	}
	containers = append(containers, b.extraContainers...)

	// Configure RollingUpdate strategy with maxUnavailable=0 for graceful rollout
	// This ensures new pods are Ready before old pods are terminated (zero downtime)
	maxUnavailable := intstr.FromInt(0)
	maxSurge := intstr.FromInt(1)

	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:        b.name,
			Namespace:   b.namespace,
			Labels:      labels,
			Annotations: b.annotations,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &b.replicas,
			Strategy: appsv1.DeploymentStrategy{
				Type: appsv1.RollingUpdateDeploymentStrategyType,
				RollingUpdate: &appsv1.RollingUpdateDeployment{
					MaxUnavailable: &maxUnavailable,
					MaxSurge:       &maxSurge,
				},
			},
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
		},
	}

	return deployment
}

// buildLabels builds the complete label set
func (b *DashboardDeploymentBuilder) buildLabels() map[string]string {
	labels := constants.CommonLabels(b.clusterName, constants.ComponentDashboard, b.version)
	maps.Copy(labels, b.labels)
	return labels
}

// buildSelectorLabels builds the selector labels
func (b *DashboardDeploymentBuilder) buildSelectorLabels() map[string]string {
	return constants.SelectorLabels(b.clusterName, constants.ComponentDashboard)
}

// buildVolumes builds the volume list
func (b *DashboardDeploymentBuilder) buildVolumes() []corev1.Volume {
	// Default mode for script to be executable
	scriptMode := int32(0o755)

	volumes := []corev1.Volume{
		{
			Name: constants.VolumeNameDashboardConfig,
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: constants.DashboardConfigName(b.clusterName),
					},
				},
			},
		},
		{
			Name: constants.VolumeNameDashboardConfigProcessed,
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{
					SizeLimit: func() *resource.Quantity { q := resource.MustParse("10Mi"); return &q }(),
				},
			},
		},
		// Combined certs volume that mounts dashboard certs with correct filenames
		// This creates a single directory with all needed certs for the dashboard
		{
			Name: constants.VolumeNameDashboardCerts,
			VolumeSource: corev1.VolumeSource{
				Projected: &corev1.ProjectedVolumeSource{
					Sources: []corev1.VolumeProjection{
						{
							Secret: &corev1.SecretProjection{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: constants.DashboardCertsName(b.clusterName),
								},
								Items: []corev1.KeyToPath{
									{Key: constants.SecretKeyTLSCert, Path: "dashboard.pem"},
									{Key: constants.SecretKeyTLSKey, Path: "dashboard-key.pem"},
								},
							},
						},
						{
							Secret: &corev1.SecretProjection{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: constants.IndexerCertsName(b.clusterName),
								},
								Items: []corev1.KeyToPath{
									{Key: constants.SecretKeyCACert, Path: constants.SecretKeyRootCA},
								},
							},
						},
					},
				},
			},
		},
		// Custom wazuh_app_config.sh script from ConfigMap
		{
			Name: constants.VolumeNameWazuhAppConfigScript,
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: constants.DashboardConfigName(b.clusterName),
					},
					Items: []corev1.KeyToPath{
						{
							Key:  "wazuh_app_config.sh",
							Path: "wazuh_app_config.sh",
							Mode: &scriptMode,
						},
					},
				},
			},
		},
		// Wazuh plugin config (wazuh.yml) - stored in a Secret because it contains API credentials
		{
			Name: constants.VolumeNameWazuhConfig,
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{
					SecretName: constants.DashboardWazuhConfigSecretName(b.clusterName),
					Items: []corev1.KeyToPath{
						{
							Key:  "wazuh.yml",
							Path: "wazuh.yml",
						},
					},
				},
			},
		},
	}

	// Add custom volumes
	volumes = append(volumes, b.volumes...)

	return volumes
}

// buildVolumeMounts builds the volume mount list
func (b *DashboardDeploymentBuilder) buildVolumeMounts() []corev1.VolumeMount {
	mounts := []corev1.VolumeMount{
		{
			Name:      constants.VolumeNameDashboardConfigProcessed,
			MountPath: constants.PathDashboardConfig + "/" + constants.ConfigMapKeyDashboardYml,
			SubPath:   constants.ConfigMapKeyDashboardYml,
		},
		// Mount all certs as a directory (contains root-ca.pem, dashboard.pem, dashboard-key.pem)
		{
			Name:      constants.VolumeNameDashboardCerts,
			MountPath: constants.PathDashboardConfig + "/certs",
			ReadOnly:  true,
		},
		// Mount custom wazuh_app_config.sh script at /wazuh_app_config.sh (replaces default to avoid hardcoded host ID)
		// The entrypoint.sh calls /wazuh_app_config.sh directly, not /usr/share/wazuh-dashboard/config/wazuh_app_config.sh
		{
			Name:      constants.VolumeNameWazuhAppConfigScript,
			MountPath: "/wazuh_app_config.sh",
			SubPath:   "wazuh_app_config.sh",
			ReadOnly:  true,
		},
		// Mount wazuh.yml config (pre-configured by operator)
		{
			Name:      constants.VolumeNameWazuhConfig,
			MountPath: constants.PathDashboardConfig + "/wazuh.yml",
			SubPath:   "wazuh.yml",
			ReadOnly:  true,
		},
	}

	// Add custom volume mounts
	mounts = append(mounts, b.volumeMounts...)

	return mounts
}

// dashboardConfigProcessScript substitutes ${INDEXER_USERNAME} and ${INDEXER_PASSWORD} in the
// dashboard config template. The credentials stay in a Secret (never in the ConfigMap), so the
// placeholders are only resolved here, at pod start.
//
// It uses awk with literal (non-regex) replacement instead of sed: sed treats "/" as the s///
// delimiter and "&" as "the matched text" in the replacement, so a password containing those
// silently corrupts the config or breaks the substitution outright. Operator-generated passwords
// are alphanumeric and never hit this, but credentials supplied through spec.indexer.credentials
// are arbitrary. Values are also escaped for the YAML double-quoted scalar they land in.
const dashboardConfigProcessScript = `awk '
function esc(v,   out, i, c) {
  out = ""
  for (i = 1; i <= length(v); i++) {
    c = substr(v, i, 1)
    if (c == "\\") out = out "\\\\"
    else if (c == "\"") out = out "\\\""
    else out = out c
  }
  return out
}
function rep(s, from, to,   out, p) {
  out = ""
  while ((p = index(s, from)) > 0) {
    out = out substr(s, 1, p - 1) to
    s = substr(s, p + length(from))
  }
  return out s
}
BEGIN {
  u = esc(ENVIRON["INDEXER_USERNAME"])
  p = esc(ENVIRON["INDEXER_PASSWORD"])
}
{
  line = $0
  line = rep(line, "${INDEXER_USERNAME}", u)
  line = rep(line, "${INDEXER_PASSWORD}", p)
  print line
}
' /config-template/opensearch_dashboards.yml > /config-processed/opensearch_dashboards.yml`

// buildEnvVars builds the environment variables
func (b *DashboardDeploymentBuilder) buildEnvVars() []corev1.EnvVar {
	env := []corev1.EnvVar{
		{
			Name:  "OPENSEARCH_HOSTS",
			Value: b.indexerURL,
		},
		{
			Name:  "SERVER_SSL_ENABLED",
			Value: "true",
		},
		{
			Name:  "SERVER_SSL_CERTIFICATE",
			Value: constants.PathDashboardConfig + "/certs/dashboard.pem",
		},
		{
			Name:  "SERVER_SSL_KEY",
			Value: constants.PathDashboardConfig + "/certs/dashboard-key.pem",
		},
		{
			Name:  "OPENSEARCH_SSL_CERTIFICATEAUTHORITIES",
			Value: constants.PathDashboardConfig + "/certs/root-ca.pem",
		},
		// DASHBOARD_USERNAME and DASHBOARD_PASSWORD are used by entrypoint.sh to populate keystore
		// These override the opensearch_dashboards.yml config
		{
			Name: "DASHBOARD_USERNAME",
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: constants.IndexerCredentialsName(b.clusterName),
					},
					Key: constants.SecretKeyAdminUsername,
				},
			},
		},
		{
			Name: "DASHBOARD_PASSWORD",
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: constants.IndexerCredentialsName(b.clusterName),
					},
					Key: constants.SecretKeyAdminPassword,
				},
			},
		},
		// INDEXER_USERNAME and INDEXER_PASSWORD are used by init container to substitute in config
		{
			Name: "INDEXER_USERNAME",
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: constants.IndexerCredentialsName(b.clusterName),
					},
					Key: constants.SecretKeyAdminUsername,
				},
			},
		},
		{
			Name: "INDEXER_PASSWORD",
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

	// Add Wazuh API configuration if plugin is enabled
	// Note: URL should NOT include port (port is specified separately in wazuh.yml)
	if b.wazuhPlugin {
		// Use manager master service FQDN but without port (port specified separately in wazuh.yml)
		wazuhAPIURL := fmt.Sprintf("https://%s", constants.ManagerMasterServiceFQDN(b.clusterName, b.namespace))
		// API_USERNAME and API_PASSWORD are used by wazuh_app_config.sh to configure wazuh.yml
		env = append(env,
			corev1.EnvVar{
				Name:  "WAZUH_API_URL",
				Value: wazuhAPIURL,
			},
			// RUN_AS is consumed by wazuh_app_config.sh to set run_as in the
			// effective wazuh.yml hosts block (auth-context impersonation).
			corev1.EnvVar{
				Name:  "RUN_AS",
				Value: strconv.FormatBool(b.runAs),
			},
			corev1.EnvVar{
				Name: "API_USERNAME",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{
							Name: constants.APICredentialsName(b.clusterName),
						},
						Key: constants.SecretKeyAPIUsername,
					},
				},
			},
			corev1.EnvVar{
				Name: "API_PASSWORD",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{
							Name: constants.APICredentialsName(b.clusterName),
						},
						Key: constants.SecretKeyAPIPassword,
					},
				},
			},
		)
	}

	// Add custom env vars
	env = append(env, b.env...)

	return env
}
