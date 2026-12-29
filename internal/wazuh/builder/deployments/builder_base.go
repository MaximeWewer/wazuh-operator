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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// baseStatefulSetBuilder holds the configuration common to the manager (master) and
// worker StatefulSet builders and the fluent setters shared between them. The type
// parameter T is the concrete builder pointer; each setter returns b.self (the concrete
// builder) so chaining keeps the concrete type and callers can mix shared and
// builder-specific methods in a single chain.
type baseStatefulSetBuilder[T any] struct {
	self T

	name        string
	namespace   string
	clusterName string
	version     string
	replicas    int32
	storageSize string

	storageClassName          *string
	resources                 *corev1.ResourceRequirements
	image                     string
	nodeSelector              map[string]string
	tolerations               []corev1.Toleration
	affinity                  *corev1.Affinity
	imagePullSecrets          []corev1.LocalObjectReference
	apiRequestTimeout         int32 // api.yaml intervals.request_timeout, 0 = not managed
	topologySpreadConstraints []corev1.TopologySpreadConstraint
	labels                    map[string]string
	annotations               map[string]string
	podAnnotations            map[string]string
	env                       []corev1.EnvVar
	envFrom                   []corev1.EnvFromSource
	volumes                   []corev1.Volume
	volumeMounts              []corev1.VolumeMount

	// volumeClaims declares additional per-path PVCs carved out of the default
	// wazuh-data volume (see ManagerVolumeClaimRef).
	volumeClaims []ManagerVolumeClaimRef

	// ConfigMap-backed content mounted into the manager pods.
	ruleConfigMaps           []RuleConfigMapRef
	decoderConfigMaps        []DecoderConfigMapRef
	agentGroupFiles          []AgentGroupFileRef
	integrationConfigMaps    []IntegrationConfigMapRef
	cdbListConfigMaps        []CDBListConfigMapRef
	cdbListInitFetches       []CDBListInitFetchRef
	activeResponseConfigMaps []ActiveResponseConfigMapRef

	// filebeatPipeline mounts the pipeline.json key of the manager ConfigMap over the
	// alerts ingest pipeline of the Filebeat Wazuh module (set by a WazuhFilebeat).
	filebeatPipeline bool

	extraInitContainers           []corev1.Container
	extraContainers               []corev1.Container
	terminationGracePeriodSeconds *int64
	serviceAccountName            string
	imagePullPolicy               corev1.PullPolicy
	securityContext               *corev1.PodSecurityContext
	containerSecurityContext      *corev1.SecurityContext
	updateStrategy                appsv1.StatefulSetUpdateStrategyType

	// installAPICert stages the operator-issued Wazuh API server certificate in the
	// fix-permissions init container (master only; workers do not serve the API cert).
	installAPICert bool
}

// setPodAnnotation lazily initializes podAnnotations and sets key=hash when hash != "".
func (b *baseStatefulSetBuilder[T]) setPodAnnotation(key, hash string) T {
	if hash != "" {
		if b.podAnnotations == nil {
			b.podAnnotations = make(map[string]string)
		}
		b.podAnnotations[key] = hash
	}
	return b.self
}

// WithVersion sets the Wazuh version
func (b *baseStatefulSetBuilder[T]) WithVersion(version string) T {
	b.version = version
	return b.self
}

// WithReplicas sets the number of replicas
func (b *baseStatefulSetBuilder[T]) WithReplicas(replicas int32) T {
	b.replicas = replicas
	return b.self
}

// WithStorageSize sets the storage size
func (b *baseStatefulSetBuilder[T]) WithStorageSize(size string) T {
	b.storageSize = size
	return b.self
}

// WithStorageClassName sets the storage class name
func (b *baseStatefulSetBuilder[T]) WithStorageClassName(className string) T {
	b.storageClassName = &className
	return b.self
}

// ManagerVolumeClaimRef is a per-path dedicated PVC for a manager StatefulSet, carved out
// of the default wazuh-data volume. Path is an absolute directory under /var/ossec mounted
// as the whole PVC (no subPath). StorageClass nil falls back to the builder's default class.
type ManagerVolumeClaimRef struct {
	Path         string
	Size         string
	StorageClass *string
	AccessMode   corev1.PersistentVolumeAccessMode
}

// WithVolumeClaims sets the per-path dedicated PVCs.
func (b *baseStatefulSetBuilder[T]) WithVolumeClaims(vcs []ManagerVolumeClaimRef) T {
	b.volumeClaims = vcs
	return b.self
}

// managerAPIProbeHandler returns a probe handler that verifies the Wazuh Manager
// API is actually serving HTTP, not merely accepting TCP. A wedged apid (or a
// broken wazuh-db that leaves apid accepting TCP) keeps a plain TCPSocket probe
// green while the manager no longer serves; this catches that.
//
// It deliberately treats HTTP 401 (auth required) as healthy: every real API
// endpoint needs a token, so this check does NOT depend on wazuh-db and cannot
// crash-loop the pod on database corruption. That signal is surfaced through
// metrics/conditions (wazuh_api_reachable, AgentsReporting) instead.
func managerAPIProbeHandler() corev1.ProbeHandler {
	return corev1.ProbeHandler{
		Exec: &corev1.ExecAction{
			Command: []string{"sh", "-c", fmt.Sprintf(
				`code=$(curl -sk -o /dev/null -m 3 -w '%%{http_code}' https://127.0.0.1:%d/ 2>/dev/null); [ "$code" = "200" ] || [ "$code" = "401" ]`,
				constants.PortManagerAPI)},
		},
	}
}

// managerStartupProbe gives wazuh-manager up to 10 minutes to bring its API up (ruleset
// compilation, cluster sync and the API on a busy node can exceed the liveness budget of
// 90s + 3x30s). Liveness and readiness only start once it succeeds, so a slow first start
// is no longer killed and restarted from scratch.
func managerStartupProbe() *corev1.Probe {
	return &corev1.Probe{
		ProbeHandler:     managerAPIProbeHandler(),
		PeriodSeconds:    10,
		TimeoutSeconds:   5,
		FailureThreshold: 60,
	}
}

// buildFixOwnershipInitContainer chowns to wazuh (999) the files the earlier init
// containers wrote on the volumes (cdb-fetch lists, seeded defaults, per-path volume
// claims...).
//
// It walks only the writable volume mounts under /var/ossec, never the image layer: an
// init container's root filesystem is its own throw-away overlay, so chowning image files
// there has no effect on the manager container, yet each chown copies the whole file up
// into that layer - minutes of I/O on every pod start. "-writable" still skips read-only
// files (e.g. the authd.pass Secret) and "! -user 999" the already-correct ones.
func buildFixOwnershipInitContainer(image string, mounts []corev1.VolumeMount) corev1.Container {
	var roots []string
	for _, m := range mounts {
		if m.ReadOnly || !strings.HasPrefix(m.MountPath, constants.PathWazuhBase+"/") {
			continue
		}
		roots = append(roots, m.MountPath)
	}
	// Drop mounts nested under another root: find already descends into them.
	sort.Strings(roots)
	var top []string
	for _, r := range roots {
		if len(top) > 0 && (r == top[len(top)-1] || strings.HasPrefix(r, top[len(top)-1]+"/")) {
			continue
		}
		top = append(top, r)
	}

	script := "echo 'fix-ownership: no writable volume under " + constants.PathWazuhBase + "'"
	if len(top) > 0 {
		quoted := make([]string, len(top))
		for i, r := range top {
			quoted[i] = shellSingleQuote(r)
		}
		script = "find " + strings.Join(quoted, " ") + " -writable ! -user 999 -print0 | xargs -0 -r chown 999:999"
	}

	return corev1.Container{
		Name:         constants.InitContainerNameFixOwnership,
		Image:        image,
		Command:      []string{"/bin/bash", "-c", script},
		VolumeMounts: mounts,
	}
}

// WithResources sets the resource requirements
func (b *baseStatefulSetBuilder[T]) WithResources(resources *corev1.ResourceRequirements) T {
	b.resources = resources
	return b.self
}

// WithImage sets the container image
func (b *baseStatefulSetBuilder[T]) WithImage(image string) T {
	b.image = image
	return b.self
}

// WithImagePullPolicy sets the image pull policy for the main container
func (b *baseStatefulSetBuilder[T]) WithImagePullPolicy(policy corev1.PullPolicy) T {
	b.imagePullPolicy = policy
	return b.self
}

// WithNodeSelector sets the node selector
func (b *baseStatefulSetBuilder[T]) WithNodeSelector(nodeSelector map[string]string) T {
	b.nodeSelector = nodeSelector
	return b.self
}

// WithTolerations sets the tolerations
func (b *baseStatefulSetBuilder[T]) WithTolerations(tolerations []corev1.Toleration) T {
	b.tolerations = tolerations
	return b.self
}

// WithAffinity sets the affinity
func (b *baseStatefulSetBuilder[T]) WithAffinity(affinity *corev1.Affinity) T {
	b.affinity = affinity
	return b.self
}

// WithAPIRequestTimeout sets the Wazuh API request_timeout written to api.yaml at pod
// start; 0 leaves api.yaml as it is.
func (b *baseStatefulSetBuilder[T]) WithAPIRequestTimeout(seconds int32) T {
	b.apiRequestTimeout = seconds
	return b.self
}

// WithImagePullSecrets sets the image pull secrets
func (b *baseStatefulSetBuilder[T]) WithImagePullSecrets(secrets []corev1.LocalObjectReference) T {
	b.imagePullSecrets = secrets
	return b.self
}

// WithTopologySpreadConstraints sets the topology spread constraints
func (b *baseStatefulSetBuilder[T]) WithTopologySpreadConstraints(constraints []corev1.TopologySpreadConstraint) T {
	b.topologySpreadConstraints = constraints
	return b.self
}

// WithLabels sets custom labels
func (b *baseStatefulSetBuilder[T]) WithLabels(labels map[string]string) T {
	maps.Copy(b.labels, labels)
	return b.self
}

// WithAnnotations sets custom annotations
func (b *baseStatefulSetBuilder[T]) WithAnnotations(annotations map[string]string) T {
	maps.Copy(b.annotations, annotations)
	return b.self
}

// WithPodAnnotations sets pod annotations
func (b *baseStatefulSetBuilder[T]) WithPodAnnotations(annotations map[string]string) T {
	b.podAnnotations = annotations
	return b.self
}

// WithEnv adds environment variables
func (b *baseStatefulSetBuilder[T]) WithEnv(env []corev1.EnvVar) T {
	b.env = env
	return b.self
}

// WithEnvFrom adds environment variable sources
func (b *baseStatefulSetBuilder[T]) WithEnvFrom(envFrom []corev1.EnvFromSource) T {
	b.envFrom = envFrom
	return b.self
}

// WithVolumes adds volumes
func (b *baseStatefulSetBuilder[T]) WithVolumes(volumes []corev1.Volume) T {
	b.volumes = volumes
	return b.self
}

// WithVolumeMounts adds volume mounts
func (b *baseStatefulSetBuilder[T]) WithVolumeMounts(mounts []corev1.VolumeMount) T {
	b.volumeMounts = mounts
	return b.self
}

// WithCertHash sets the certificate hash annotation on pods
// This triggers pod restart when certificates are renewed
func (b *baseStatefulSetBuilder[T]) WithCertHash(hash string) T {
	return b.setPodAnnotation(constants.AnnotationCertHash, hash)
}

// WithSpecHash sets the spec hash annotation on the StatefulSet
// This enables detection of CRD spec changes (version, resources, replicas, etc.)
func (b *baseStatefulSetBuilder[T]) WithSpecHash(hash string) T {
	if hash != "" {
		b.annotations[constants.AnnotationSpecHash] = hash
	}
	return b.self
}

// WithConfigHash sets the config hash annotation on pods
// This triggers pod restart when ConfigMap content changes
func (b *baseStatefulSetBuilder[T]) WithConfigHash(hash string) T {
	return b.setPodAnnotation(constants.AnnotationConfigHash, hash)
}

// WithRuleConfigMaps sets the rule ConfigMaps to mount
// Each rule ConfigMap contains custom Wazuh detection rules mounted to
// /var/ossec/etc/rules/{filename}.xml
func (b *baseStatefulSetBuilder[T]) WithRuleConfigMaps(refs []RuleConfigMapRef) T {
	b.ruleConfigMaps = refs
	return b.self
}

// WithRuleHash sets the rule hash annotation on pods (restart on rule change)
func (b *baseStatefulSetBuilder[T]) WithRuleHash(hash string) T {
	return b.setPodAnnotation(constants.AnnotationRuleHash, hash)
}

// WithDecoderConfigMaps sets the decoder ConfigMaps to mount
// Each decoder ConfigMap contains custom Wazuh log decoders mounted to
// /var/ossec/etc/decoders/{filename}.xml
func (b *baseStatefulSetBuilder[T]) WithDecoderConfigMaps(refs []DecoderConfigMapRef) T {
	b.decoderConfigMaps = refs
	return b.self
}

// WithDecoderHash sets the decoder hash annotation on pods (restart on decoder change)
func (b *baseStatefulSetBuilder[T]) WithDecoderHash(hash string) T {
	return b.setPodAnnotation(constants.AnnotationDecoderHash, hash)
}

// WithIntegrationConfigMaps sets the integration script ConfigMaps to mount
// Each ConfigMap holds a custom integration script mounted executable to
// /var/ossec/integrations/<filename>
func (b *baseStatefulSetBuilder[T]) WithIntegrationConfigMaps(refs []IntegrationConfigMapRef) T {
	b.integrationConfigMaps = refs
	return b.self
}

// WithIntegrationHash sets the integration hash annotation on pods (restart on change)
func (b *baseStatefulSetBuilder[T]) WithIntegrationHash(hash string) T {
	return b.setPodAnnotation(constants.AnnotationIntegrationHash, hash)
}

// WithCDBListConfigMaps sets the CDB list ConfigMaps to mount
// Each ConfigMap contains a CDB list mounted to /var/ossec/etc/lists/<filename>
func (b *baseStatefulSetBuilder[T]) WithCDBListConfigMaps(refs []CDBListConfigMapRef) T {
	b.cdbListConfigMaps = refs
	return b.self
}

// WithCDBListInitFetches sets the large CDB lists delivered by the cdb-fetch init
// container. Each list is fetched from its URL and converted directly into
// /var/ossec/etc/lists/<listName> on the PVC at pod startup.
func (b *baseStatefulSetBuilder[T]) WithCDBListInitFetches(refs []CDBListInitFetchRef) T {
	b.cdbListInitFetches = refs
	return b.self
}

// WithCDBListHash sets the CDB list hash annotation on pods (restart on change)
func (b *baseStatefulSetBuilder[T]) WithCDBListHash(hash string) T {
	return b.setPodAnnotation(constants.AnnotationCDBListHash, hash)
}

// WithActiveResponseConfigMaps sets the active response script ConfigMaps to mount
// Each ConfigMap holds a custom active response script mounted executable to
// /var/ossec/active-response/bin/<filename>
func (b *baseStatefulSetBuilder[T]) WithActiveResponseConfigMaps(refs []ActiveResponseConfigMapRef) T {
	b.activeResponseConfigMaps = refs
	return b.self
}

// WithActiveResponseHash sets the active response hash annotation on pods (restart on change)
func (b *baseStatefulSetBuilder[T]) WithActiveResponseHash(hash string) T {
	return b.setPodAnnotation(constants.AnnotationActiveResponseHash, hash)
}

// WithFilebeatPipeline mounts the manager ConfigMap's pipeline.json over the Filebeat
// Wazuh module's alerts ingest pipeline. Only set it when the ConfigMap holds that key.
func (b *baseStatefulSetBuilder[T]) WithFilebeatPipeline(enabled bool) T {
	b.filebeatPipeline = enabled
	return b.self
}

// WithAgentGroupFiles sets the agent group file ConfigMaps to mount
// Each ConfigMap contains files for a specific agent group mounted to
// /var/ossec/etc/shared/<groupName>/<filename>
func (b *baseStatefulSetBuilder[T]) WithAgentGroupFiles(refs []AgentGroupFileRef) T {
	b.agentGroupFiles = refs
	return b.self
}

// WithAgentGroupFilesHash sets the agent group files hash annotation on pods (restart on change)
func (b *baseStatefulSetBuilder[T]) WithAgentGroupFilesHash(hash string) T {
	return b.setPodAnnotation(constants.AnnotationAgentGroupFilesHash, hash)
}

// WithExtraInitContainers sets extra init containers
func (b *baseStatefulSetBuilder[T]) WithExtraInitContainers(containers []corev1.Container) T {
	b.extraInitContainers = containers
	return b.self
}

// WithExtraContainers sets extra sidecar containers
func (b *baseStatefulSetBuilder[T]) WithExtraContainers(containers []corev1.Container) T {
	b.extraContainers = containers
	return b.self
}

// WithTerminationGracePeriodSeconds sets the termination grace period for pods
func (b *baseStatefulSetBuilder[T]) WithTerminationGracePeriodSeconds(seconds *int64) T {
	b.terminationGracePeriodSeconds = seconds
	return b.self
}

// WithServiceAccountName sets the ServiceAccount name on the PodSpec
func (b *baseStatefulSetBuilder[T]) WithServiceAccountName(name string) T {
	b.serviceAccountName = name
	return b.self
}

// WithSecurityContext sets the pod-level security context override
// Non-nil fields in sc will override the corresponding defaults.
func (b *baseStatefulSetBuilder[T]) WithSecurityContext(sc *corev1.PodSecurityContext) T {
	b.securityContext = sc
	return b.self
}

// WithContainerSecurityContext sets the container-level security context override
// Non-nil fields in sc will override the corresponding defaults.
func (b *baseStatefulSetBuilder[T]) WithContainerSecurityContext(sc *corev1.SecurityContext) T {
	b.containerSecurityContext = sc
	return b.self
}

// WithUpdateStrategy sets the StatefulSet update strategy type
func (b *baseStatefulSetBuilder[T]) WithUpdateStrategy(strategy appsv1.StatefulSetUpdateStrategyType) T {
	b.updateStrategy = strategy
	return b.self
}

// resolveUpdateStrategy returns the configured strategy or defaults to RollingUpdate
func (b *baseStatefulSetBuilder[T]) resolveUpdateStrategy() appsv1.StatefulSetUpdateStrategyType {
	if b.updateStrategy != "" {
		return b.updateStrategy
	}
	return appsv1.RollingUpdateStatefulSetStrategyType
}

// configMapVolumes returns the ConfigMap-backed volumes for every kind of mounted
// content (rules, decoders, agent-group files, integration scripts, CDB lists, active
// response scripts). Shared by the master and worker builders; the order is stable so
// the rendered StatefulSet is deterministic.
func (b *baseStatefulSetBuilder[T]) configMapVolumes() []corev1.Volume {
	var volumes []corev1.Volume

	// Add rule ConfigMap volumes
	for _, ref := range b.ruleConfigMaps {
		volumes = append(volumes, corev1.Volume{
			Name: boundedVolumeName("wazuh-rule", ref.Name),
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: ref.Name,
					},
				},
			},
		})
	}

	// Add decoder ConfigMap volumes
	for _, ref := range b.decoderConfigMaps {
		volumes = append(volumes, corev1.Volume{
			Name: boundedVolumeName("wazuh-decoder", ref.Name),
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: ref.Name,
					},
				},
			},
		})
	}

	// Add agent group file ConfigMap volumes
	for _, ref := range b.agentGroupFiles {
		volumes = append(volumes, corev1.Volume{
			Name: boundedVolumeName("agentgroup-files", ref.ConfigMapName),
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: ref.ConfigMapName,
					},
				},
			},
		})
	}

	// Add integration script ConfigMap volumes. Mounted read-only via subPath into
	// /var/ossec/integrations; DefaultMode 0750 + the pod fsGroup (wazuh) yield
	// root:wazuh 0750 - exactly what Wazuh requires for a custom integration script.
	for _, ref := range b.integrationConfigMaps {
		volumes = append(volumes, corev1.Volume{
			Name: boundedVolumeName("wazuh-integration", ref.Name),
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: ref.Name,
					},
					DefaultMode: &integrationScriptMode,
				},
			},
		})
	}

	// Add CDB list ConfigMap volumes
	for _, ref := range b.cdbListConfigMaps {
		volumes = append(volumes, corev1.Volume{
			Name: boundedVolumeName("wazuh-cdblist", ref.Name),
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: ref.Name,
					},
				},
			},
		})
	}

	// Add active response script ConfigMap volumes. Mounted executable via subPath into
	// /var/ossec/active-response/bin; DefaultMode 0750 + the pod fsGroup (wazuh) yield
	// root:wazuh 0750 - exactly what Wazuh requires for a custom active response script.
	for _, ref := range b.activeResponseConfigMaps {
		volumes = append(volumes, corev1.Volume{
			Name: boundedVolumeName("wazuh-activeresponse", ref.Name),
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: ref.Name,
					},
					DefaultMode: &integrationScriptMode,
				},
			},
		})
	}

	return volumes
}

// configMapMounts returns the volume mounts for every kind of ConfigMap-backed content,
// in the same order as configMapVolumes. Shared by the master and worker builders.
func (b *baseStatefulSetBuilder[T]) configMapMounts() []corev1.VolumeMount {
	var mounts []corev1.VolumeMount

	// Rules and decoders are installed as regular files by the init container (see
	// contentInstallScript), not mounted.

	// Add agent group file mounts at /var/ossec/etc/shared/<groupName>/<filename>
	for _, ref := range b.agentGroupFiles {
		for _, fileName := range ref.FileNames {
			mounts = append(mounts, corev1.VolumeMount{
				Name:      boundedVolumeName("agentgroup-files", ref.ConfigMapName),
				MountPath: fmt.Sprintf("/var/ossec/etc/shared/%s/%s", ref.GroupName, fileName),
				SubPath:   fileName,
				ReadOnly:  true,
			})
		}
	}

	// Add integration script mounts at /var/ossec/integrations/<filename>.
	// Read-only subPath mount; DefaultMode 0750 + fsGroup give root:wazuh 0750.
	for _, ref := range b.integrationConfigMaps {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      boundedVolumeName("wazuh-integration", ref.Name),
			MountPath: fmt.Sprintf("%s/%s", constants.PathWazuhIntegrations, ref.FileName),
			SubPath:   ref.FileName,
			ReadOnly:  true,
		})
	}

	if b.filebeatPipeline {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      constants.VolumeNameWazuhConfigSource,
			MountPath: constants.PathFilebeatAlertsPipeline,
			SubPath:   constants.ConfigMapKeyPipeline,
			ReadOnly:  true,
		})
	}

	// Add active response script mounts at /var/ossec/active-response/bin/<filename>.
	// Read-only subPath mount; DefaultMode 0750 + fsGroup give root:wazuh 0750.
	for _, ref := range b.activeResponseConfigMaps {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      boundedVolumeName("wazuh-activeresponse", ref.Name),
			MountPath: fmt.Sprintf("%s/%s", constants.PathWazuhActiveResponse, ref.FileName),
			SubPath:   ref.FileName,
			ReadOnly:  true,
		})
	}

	return mounts
}

// initScriptHead is the common busybox init-container script: it creates the PVC
// subdirectories and copies the operator-rendered config files into place. Shared by
// the master and worker builders.
const initScriptHead = `echo "Initializing PVC directories and copying configuration files..."
# Create directory structure for ossec.conf (emptyDir)
mkdir -p /wazuh-config-mount/etc
# Create required subdirectories on PVC-backed /var/ossec/etc
mkdir -p /var/ossec/etc/shared /var/ossec/etc/rules /var/ossec/etc/decoders /var/ossec/etc/lists
# Remove the empty rule and decoder files left by a removed WazuhRule or WazuhDecoder: kubelet
# creates an empty file on the volume as the mount point of a subPath mount and never deletes
# it, and analysisd stops on an empty ruleset file ("(1202): Configuration error"), so the
# manager never comes up. kubelet recreates the mount points of this pod's files when the
# manager container starts.
find /var/ossec/etc/rules /var/ossec/etc/decoders -maxdepth 1 -type f -name '*.xml' -size 0 -print -delete
# Create ar.conf in shared directory (required by wazuh-analysisd)
touch /var/ossec/etc/shared/ar.conf
chown 0:999 /var/ossec/etc/shared/ar.conf
chmod 660 /var/ossec/etc/shared/ar.conf
chown 0:999 /var/ossec/etc/shared
chmod 770 /var/ossec/etc/shared
# Seed the built-in "default" agent group. /var/ossec/etc is PVC-backed, so on a fresh
# volume the default group shipped in the image is shadowed by the empty mount; without it
# wazuh-db logs "Unable to find the id of the group 'default'" and every agent stays
# permanently unassigned. Only create agent.conf when missing so existing groups (and their
# generated merged.mg) are never clobbered on restart.
mkdir -p /var/ossec/etc/shared/default
if [ ! -f /var/ossec/etc/shared/default/agent.conf ]; then
    touch /var/ossec/etc/shared/default/agent.conf
fi
chown 0:999 /var/ossec/etc/shared/default /var/ossec/etc/shared/default/agent.conf
chmod 770 /var/ossec/etc/shared/default
chmod 660 /var/ossec/etc/shared/default/agent.conf
# Copy ossec.conf if it exists
if [ -f /config-source/ossec.conf ]; then
    cp /config-source/ossec.conf /wazuh-config-mount/etc/ossec.conf
    chmod 644 /wazuh-config-mount/etc/ossec.conf
    echo "Copied ossec.conf"
fi
# Copy filebeat.yml if it exists
if [ -f /config-source/filebeat.yml ]; then
    cp /config-source/filebeat.yml /etc/filebeat/filebeat.yml
    chmod 644 /etc/filebeat/filebeat.yml
    echo "Copied filebeat.yml"
fi
# Copy wazuh-template.json if it exists
if [ -f /config-source/wazuh-template.json ]; then
    cp /config-source/wazuh-template.json /etc/filebeat/wazuh-template.json
    chmod 644 /etc/filebeat/wazuh-template.json
    echo "Copied wazuh-template.json"
fi
# Copy local_internal_options.conf if it exists
if [ -f /config-source/local_internal_options.conf ]; then
    cp /config-source/local_internal_options.conf /wazuh-config-mount/etc/local_internal_options.conf
    chmod 644 /wazuh-config-mount/etc/local_internal_options.conf
    echo "Copied local_internal_options.conf"
fi
echo "Configuration copy complete"
ls -la /wazuh-config-mount/etc/ 2>/dev/null || true
ls -la /etc/filebeat/ 2>/dev/null || true`

// apiCertInstallScript installs the operator-issued Wazuh API server certificate into the
// PVC-backed API ssl dir. Master-only (workers do not stage the API cert).
const apiCertInstallScript = `# Install the operator-issued Wazuh API server certificate (signed by the common CA,
# SAN includes localhost) into the PVC-backed API ssl dir, replacing the API's default
# self-signed cert. Copied (not mounted) so wazuh-apid can chown it at startup; the
# chown -R below sets ownership to wazuh. Path matches SubPathWazuhAPIConfig.
if [ -f /operator-certs/filebeat.pem ] && [ -f /operator-certs/filebeat-key.pem ]; then
    mkdir -p /wazuh-data/wazuh/api/configuration/ssl
    cp /operator-certs/filebeat.pem /wazuh-data/wazuh/api/configuration/ssl/server.crt
    cp /operator-certs/filebeat-key.pem /wazuh-data/wazuh/api/configuration/ssl/server.key
    chmod 644 /wazuh-data/wazuh/api/configuration/ssl/server.crt
    chmod 640 /wazuh-data/wazuh/api/configuration/ssl/server.key
    echo "Installed operator-managed Wazuh API server certificate"
fi`

// initScriptTail fixes ownership of the PVC-backed data and emptyDir config.
const initScriptTail = `# Fix ownership of all PVC-backed data and emptyDir config
echo "Fixing ownership to wazuh (999:999)..."
chown -R 999:999 /wazuh-data
chown -R 999:999 /wazuh-config-mount
echo "Ownership fix complete"`

// buildInitContainer creates the busybox "fix-permissions" init container, staging the
// operator-issued API certificate on the master (installAPICert) and installing the CDB lists.
func (b *baseStatefulSetBuilder[T]) buildInitContainer() corev1.Container {
	var parts []string
	for _, set := range b.contentFileSets() {
		parts = append(parts, contentInstallScript(set))
	}
	if b.installAPICert {
		parts = append(parts, apiCertInstallScript)
	}
	extra := joinScripts(parts...)
	return buildConfigInitContainer(extra, b.buildInitContainerVolumeMounts())
}

// joinScripts joins the non-empty script fragments with a newline.
func joinScripts(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if p != "" {
			nonEmpty = append(nonEmpty, p)
		}
	}
	return strings.Join(nonEmpty, "\n")
}

// contentFile is a file the init container installs from a ConfigMap mounted under
// PathWazuhContentSources/<volume>: its data key, and its path relative to the set's dir.
type contentFile struct {
	volume string
	key    string
	path   string
}

// contentFileSet is a kind of content the init container installs as regular files.
type contentFileSet struct {
	what     string // for the log line, e.g. "CDB lists"
	dir      string // install directory, e.g. /var/ossec/etc/lists
	manifest string // records the installed paths, to delete the removed ones
	// removeWith are the suffixes of the files deleted along with a removed one (e.g. the
	// compiled .cdb of a list).
	removeWith []string
	files      []contentFile
}

// contentInstallScript copies each file of the set from its ConfigMap to <dir>/<path> as a
// regular file, through a .tmp file the Wazuh cluster does not sync. Regular files, unlike
// subPath mounts, can be updated in place through the Wazuh API, never leave an empty mount
// point behind, and since 4.14 a CDB list must be one for the API to serve it (a link
// leaving etc/lists is ignored). The manifest records the installed paths so the files
// removed since the previous start are deleted, also when the set is now empty.
func contentInstallScript(set contentFileSet) string {
	if len(set.files) == 0 {
		// Delete what an earlier start installed (the last file of the set was removed).
		return fmt.Sprintf("# Remove the %s installed by an earlier start\n"+
			"if [ -f %s ]; then\n"+
			"    while IFS= read -r f; do\n"+
			"        case \"$f\" in ''|/*|*..*) continue ;; esac\n"+
			"        rm -f %s\n"+
			"    done < %s\n"+
			"    rm -f %s\n"+
			"fi", set.what, shellSingleQuote(set.manifest), removeCommandArgs(set), shellSingleQuote(set.manifest), shellSingleQuote(set.manifest))
	}
	files := make([]contentFile, len(set.files))
	copy(files, set.files)
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })

	manifest := shellSingleQuote(set.manifest)
	newManifest := shellSingleQuote(set.manifest + ".new")
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Install the %s from their ConfigMaps\n", set.what)
	fmt.Fprintf(&sb, ": > %s\n", newManifest)
	for _, f := range files {
		src := shellSingleQuote(constants.PathWazuhContentSources + "/" + f.volume + "/" + f.key)
		dest := shellSingleQuote(set.dir + "/" + f.path)
		tmp := shellSingleQuote(set.dir + "/" + f.path + ".tmp")
		fmt.Fprintf(&sb, "mkdir -p \"$(dirname %s)\" && rm -rf %s && cp %s %s && mv %s %s\n", dest, dest, src, tmp, tmp, dest)
		fmt.Fprintf(&sb, "printf '%%s\\n' %s >> %s\n", shellSingleQuote(f.path), newManifest)
	}

	fmt.Fprintf(&sb, "if [ -f %s ]; then\n", manifest)
	sb.WriteString("    while IFS= read -r f; do\n")
	sb.WriteString("        case \"$f\" in ''|/*|*..*) continue ;; esac\n")
	fmt.Fprintf(&sb, "        grep -qxF -- \"$f\" %s || rm -f %s\n", newManifest, removeCommandArgs(set))
	fmt.Fprintf(&sb, "    done < %s\n", manifest)
	sb.WriteString("fi\n")
	fmt.Fprintf(&sb, "mv %s %s\n", newManifest, manifest)
	fmt.Fprintf(&sb, "echo \"Installed %s\"", set.what)
	return sb.String()
}

// removeCommandArgs returns the rm arguments of the manifest entry $f and its companions.
func removeCommandArgs(set contentFileSet) string {
	var remove strings.Builder
	fmt.Fprintf(&remove, "\"%s/$f\"", set.dir)
	for _, suffix := range set.removeWith {
		fmt.Fprintf(&remove, " \"%s/$f%s\"", set.dir, suffix)
	}
	return remove.String()
}

// Manifests of the files the init container installed. They sit in the PVC-backed etc/,
// outside the directories the Wazuh cluster syncs.
const (
	cdbListManifest = constants.PathWazuhConfig + "/.operator-cdblists"
	ruleManifest    = constants.PathWazuhConfig + "/.operator-rules"
	decoderManifest = constants.PathWazuhConfig + "/.operator-decoders"
)

// contentFileSets returns the rules, decoders and CDB lists the init container installs.
func (b *baseStatefulSetBuilder[T]) contentFileSets() []contentFileSet {
	rules := contentFileSet{what: "rules", dir: constants.PathWazuhConfig + "/rules", manifest: ruleManifest}
	for _, ref := range b.ruleConfigMaps {
		rules.files = append(rules.files, contentFile{volume: boundedVolumeName("wazuh-rule", ref.Name), key: ref.FileName, path: ref.FileName})
	}
	decoders := contentFileSet{what: "decoders", dir: constants.PathWazuhConfig + "/decoders", manifest: decoderManifest}
	for _, ref := range b.decoderConfigMaps {
		decoders.files = append(decoders.files, contentFile{volume: boundedVolumeName("wazuh-decoder", ref.Name), key: ref.FileName, path: ref.FileName})
	}
	return []contentFileSet{rules, decoders, cdbListFileSet(b.cdbListConfigMaps)}
}

// cdbListFileSet returns the CDB lists the init container installs into etc/lists.
func cdbListFileSet(refs []CDBListConfigMapRef) contentFileSet {
	set := contentFileSet{what: "CDB lists", dir: constants.PathWazuhConfig + "/lists", manifest: cdbListManifest, removeWith: []string{".cdb"}}
	for _, ref := range refs {
		set.files = append(set.files, contentFile{volume: boundedVolumeName("wazuh-cdblist", ref.Name), key: ref.Key, path: ref.FileName})
	}
	return set
}

// cdbListInstallScript installs the CDB lists into etc/lists (see contentInstallScript).
func cdbListInstallScript(refs []CDBListConfigMapRef) string {
	return contentInstallScript(cdbListFileSet(refs))
}

// buildInitContainerVolumeMounts returns the init-container volume mounts, adding the
// operator cert dir on the master (installAPICert) so the cert install can read it.
func (b *baseStatefulSetBuilder[T]) buildInitContainerVolumeMounts() []corev1.VolumeMount {
	mounts := initBaseVolumeMounts()
	// Rule, decoder and CDB list ConfigMaps, copied into etc/ by contentInstallScript.
	for _, set := range b.contentFileSets() {
		for _, f := range set.files {
			mounts = append(mounts, corev1.VolumeMount{
				Name:      f.volume,
				MountPath: constants.PathWazuhContentSources + "/" + f.volume,
				ReadOnly:  true,
			})
		}
	}
	if b.installAPICert {
		mounts = append(mounts,
			// Operator-issued cert (signed by the common CA, SAN localhost) - copied into
			// the API ssl dir so the Wazuh API serves a CA-verifiable certificate.
			corev1.VolumeMount{
				Name:      constants.VolumeNameWazuhCerts,
				MountPath: "/operator-certs",
				ReadOnly:  true,
			},
		)
	}
	return mounts
}

// buildConfigInitContainer builds the busybox "fix-permissions" init container. extra
// is inserted between the config-copy and ownership-fix sections (may be empty).
func buildConfigInitContainer(extra string, mounts []corev1.VolumeMount) corev1.Container {
	script := initScriptHead
	if extra != "" {
		script += "\n" + extra
	}
	script += "\n" + initScriptTail
	return corev1.Container{
		Name:         constants.InitContainerNamePermissions,
		Image:        constants.ImageBusyboxInit,
		Command:      []string{"/bin/sh", "-c", script},
		VolumeMounts: mounts,
	}
}

// busybox awk programs that reproduce the internal/wazuh/cdblist converters byte-for-byte
// so an init-fetched large list yields the same CDB content the operator would have baked
// into a ConfigMap. They avoid POSIX interval regex ({n}) which busybox awk lacks.
const (
	// cdbFetchAWKIPList mirrors cdblist.IPListToCDB, including the expansion of masks that
	// are not on an octet boundary into the covering prefixes. Address arithmetic uses
	// plain numbers (exact below 2^53) and powers of two are built with loops: busybox awk
	// may be built without its math library, which rejects the ^ operator.
	cdbFetchAWKIPList = `{ sub(/\r$/,""); if (!match($0, "^[0-9][0-9]?[0-9]?\\.[0-9][0-9]?[0-9]?\\.[0-9][0-9]?[0-9]?\\.[0-9][0-9]?[0-9]?(/[0-9][0-9]?)?")) next; tok=substr($0,RSTART,RLENGTH); s=index(tok,"/"); if(s==0){print tok":"; next}; ip=substr(tok,1,s-1); bits=substr(tok,s+1)+0; if(bits>32)next; split(ip,o,"."); if(o[1]>255||o[2]>255||o[3]>255||o[4]>255)next; keep=int((bits+7)/8); if(keep<1)keep=1; v=((o[1]*256+o[2])*256+o[3])*256+o[4]; blk=1; for(e=bits;e<32;e++)blk*=2; v=v-(v%blk); step=1; for(e=keep*8;e<32;e++)step*=2; n=1; for(e=bits;e<keep*8;e++)n*=2; for(i=0;i<n;i++){a=v+i*step; p=int(a/16777216)%256; if(keep>=2)p=p"."int(a/65536)%256; if(keep>=3)p=p"."int(a/256)%256; if(keep==4)p=p"."a%256; else p=p"."; print p":"} }`

	// cdbFetchAWKKeyList mirrors cdblist.KeyListToCDB.
	cdbFetchAWKKeyList = `{ sub(/^[ \t\r]+/,""); sub(/[ \t\r]+$/,""); if($0==""||substr($0,1,1)=="#")next; if(index($0,":")==0)$0=$0":"; print }`

	// cdbFetchAWKCDB mirrors cdblist.Normalize (the "cdb"/default format).
	cdbFetchAWKCDB = `{ sub(/^[ \t\r]+/,""); sub(/[ \t\r]+$/,""); if($0!="")print }`
)

// cdbFetchAWKProgram returns the busybox awk converter for a CDB list format.
func cdbFetchAWKProgram(format string) string {
	switch format {
	case "iplist":
		return cdbFetchAWKIPList
	case "keylist":
		return cdbFetchAWKKeyList
	default:
		return cdbFetchAWKCDB
	}
}

// shellSingleQuote wraps s in single quotes safe for POSIX sh, escaping embedded quotes.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// cdbFetchConfigDir is where the cdb-download init container mounts the CDBFetchSecretName
// Secret, and cdbFetchRawDir the emptyDir where it hands the downloads to cdb-fetch.
const (
	cdbFetchConfigDir    = "/cdb-fetch-config"
	cdbFetchRawDir       = "/cdb-fetch-raw"
	cdbFetchConfigVolume = "cdb-fetch-config"
	cdbFetchRawVolume    = "cdb-fetch-raw"
)

// buildCDBFetchInitContainers builds the init containers that deliver the large CDB lists
// (over the ConfigMap size limit) at pod startup, or nil when there is none:
//
//   - cdb-download (the manager image) fetches each list with curl from the config the
//     operator wrote to the CDBFetchSecretName Secret: the resolved URL and headers stay out
//     of the pod spec, and curl verifies TLS certificates (busybox wget does not).
//   - cdb-fetch (busybox) converts each download into the PVC-backed
//     /var/ossec/etc/lists/<listName>, with the awk programs that reproduce the operator's
//     converters byte-for-byte.
//
// A failed download leaves the existing file intact. Refs are sorted by ListName for a
// deterministic script (stable pod hash).
func (b *baseStatefulSetBuilder[T]) buildCDBFetchInitContainers(image string) []corev1.Container {
	if len(b.cdbListInitFetches) == 0 {
		return nil
	}

	refs := make([]CDBListInitFetchRef, len(b.cdbListInitFetches))
	copy(refs, b.cdbListInitFetches)
	sort.Slice(refs, func(i, j int) bool { return refs[i].ListName < refs[j].ListName })

	var download, convert strings.Builder
	download.WriteString("set -u\n")
	download.WriteString("echo 'cdb-download: fetching large CDB lists...' >&2\n")
	convert.WriteString("set -u\n")
	for i, ref := range refs {
		raw := shellSingleQuote(fmt.Sprintf("%s/%d.raw", cdbFetchRawDir, i))
		config := shellSingleQuote(cdbFetchConfigDir + "/" + ref.ConfigKey)
		qName := shellSingleQuote(ref.ListName)
		qURL := shellSingleQuote(ref.URL)

		fmt.Fprintf(&download, "if [ ! -f %s ]; then\n", config)
		fmt.Fprintf(&download, "  printf 'cdb-download: no fetch config for %%s, keeping existing file\\n' %s >&2\n", qName)
		fmt.Fprintf(&download, "elif curl -K %s -o %s; then\n", config, raw)
		fmt.Fprintf(&download, "  printf 'cdb-download: fetched %%s\\n' %s >&2\n", qName)
		download.WriteString("else\n")
		fmt.Fprintf(&download, "  rm -f %s\n", raw)
		fmt.Fprintf(&download, "  printf 'cdb-download: failed to fetch %%s (%%s), keeping existing file\\n' %s %s >&2\n", qName, qURL)
		download.WriteString("fi\n")

		dest := "/var/ossec/etc/lists/" + ref.ListName
		qDest := shellSingleQuote(dest)
		qTmp := shellSingleQuote(dest + ".tmp")
		fmt.Fprintf(&convert, "if [ -f %s ]; then\n", raw)
		fmt.Fprintf(&convert, "  mkdir -p \"$(dirname %s)\"\n", qDest)
		fmt.Fprintf(&convert, "  tail -n +%d %s | awk '%s' > %s && mv %s %s\n",
			ref.SkipLines+1, raw, cdbFetchAWKProgram(ref.Format), qTmp, qTmp, qDest)
		fmt.Fprintf(&convert, "  printf 'cdb-fetch: wrote %%s\\n' %s >&2\n", qDest)
		convert.WriteString("fi\n")
	}
	download.WriteString("exit 0")

	rawMount := corev1.VolumeMount{Name: cdbFetchRawVolume, MountPath: cdbFetchRawDir}
	return []corev1.Container{
		{
			Name:    constants.InitContainerNameCDBDownload,
			Image:   image,
			Command: []string{"/bin/sh", "-c", download.String()},
			VolumeMounts: []corev1.VolumeMount{
				{Name: cdbFetchConfigVolume, MountPath: cdbFetchConfigDir, ReadOnly: true},
				rawMount,
			},
		},
		{
			Name:    constants.InitContainerNameCDBFetch,
			Image:   constants.ImageBusyboxInit,
			Command: []string{"/bin/sh", "-c", convert.String()},
			VolumeMounts: []corev1.VolumeMount{
				rawMount,
				// PVC-backed /var/ossec/etc (writable) so the list files land under etc/lists
				// and are chowned to 999 by the following fix-ownership init container.
				{
					Name:      constants.VolumeNameWazuhData,
					MountPath: constants.PathWazuhConfig,
					SubPath:   constants.SubPathWazuhEtc,
				},
			},
		},
	}
}

// cdbFetchVolumes returns the volumes of the CDB fetch init containers, or nil when there
// is no init-fetch list. The Secret is optional so a pod still starts if the operator has
// not written it yet; cdb-download then keeps the existing files.
func (b *baseStatefulSetBuilder[T]) cdbFetchVolumes() []corev1.Volume {
	if len(b.cdbListInitFetches) == 0 {
		return nil
	}
	mode := int32(0o400)
	optional := true
	return []corev1.Volume{
		{
			Name: cdbFetchConfigVolume,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName:  constants.CDBFetchSecretName(b.clusterName),
				DefaultMode: &mode,
				Optional:    &optional,
			}},
		},
		{Name: cdbFetchRawVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
	}
}

// wazuhDataBaseMounts returns the main-container volume mounts common to the master and
// worker: the PVC subPath mounts plus the writable ossec.conf and certificate dirs.
func wazuhDataBaseMounts() []corev1.VolumeMount {
	return []corev1.VolumeMount{
		// PVC subPath mounts - each subdirectory is persisted on the same PVC
		{Name: constants.VolumeNameWazuhData, MountPath: constants.PathWazuhAPIConfig, SubPath: constants.SubPathWazuhAPIConfig},
		{Name: constants.VolumeNameWazuhData, MountPath: constants.PathWazuhConfig, SubPath: constants.SubPathWazuhEtc},
		{Name: constants.VolumeNameWazuhData, MountPath: constants.PathWazuhLogs, SubPath: constants.SubPathWazuhLogs},
		{Name: constants.VolumeNameWazuhData, MountPath: constants.PathWazuhQueue, SubPath: constants.SubPathWazuhQueue},
		{Name: constants.VolumeNameWazuhData, MountPath: constants.PathWazuhVarMultigroups, SubPath: constants.SubPathWazuhVarMultigroups},
		{Name: constants.VolumeNameWazuhData, MountPath: constants.PathWazuhIntegrations, SubPath: constants.SubPathWazuhIntegrations},
		{Name: constants.VolumeNameWazuhData, MountPath: constants.PathWazuhActiveResponse, SubPath: constants.SubPathWazuhActiveResponse},
		{Name: constants.VolumeNameWazuhData, MountPath: constants.PathWazuhAgentless, SubPath: constants.SubPathWazuhAgentless},
		{Name: constants.VolumeNameWazuhData, MountPath: constants.PathWazuhWodles, SubPath: constants.SubPathWazuhWodles},
		{Name: constants.VolumeNameWazuhData, MountPath: constants.PathFilebeatConfig, SubPath: constants.SubPathFilebeatConfig},
		{Name: constants.VolumeNameWazuhData, MountPath: constants.PathFilebeatData, SubPath: constants.SubPathFilebeatData},
		// Mount writable ossec.conf directory (populated by init container)
		// The Wazuh entrypoint expects configs at /wazuh-config-mount/etc/
		{
			Name:      constants.VolumeNameWazuhConfigMount,
			MountPath: constants.PathMountWazuhConfig,
		},
		// Mount certificates as directory for filebeat SSL
		{
			Name:      constants.VolumeNameWazuhCerts,
			MountPath: constants.PathMountSSLCertsWazuh,
			ReadOnly:  true,
		},
		{
			Name:      constants.VolumeNameIndexerCerts,
			MountPath: constants.PathMountSSLCertsIndexer,
			ReadOnly:  true,
		},
	}
}

// initBaseVolumeMounts returns the init-container volume mounts common to the master and
// worker. The master additionally mounts the operator cert dir (see manager buildInitContainerVolumeMounts).
func initBaseVolumeMounts() []corev1.VolumeMount {
	return []corev1.VolumeMount{
		// Source: ConfigMap (read-only)
		{
			Name:      constants.VolumeNameWazuhConfigSource,
			MountPath: constants.PathMountConfigSource,
			ReadOnly:  true,
		},
		// Destination: writable ossec.conf directory (emptyDir - fresh every start)
		{
			Name:      constants.VolumeNameWazuhConfigMount,
			MountPath: constants.PathMountWazuhConfig,
		},
		// Destination: PVC-backed filebeat config
		{
			Name:      constants.VolumeNameWazuhData,
			MountPath: constants.PathFilebeatConfig,
			SubPath:   constants.SubPathFilebeatConfig,
		},
		// Destination: PVC-backed wazuh etc (includes shared/, rules/, decoders/)
		{
			Name:      constants.VolumeNameWazuhData,
			MountPath: constants.PathWazuhConfig,
			SubPath:   constants.SubPathWazuhEtc,
		},
		// Full PVC volume (no subpath) for chown -R to fix ownership of all PVC data
		{
			Name:      constants.VolumeNameWazuhData,
			MountPath: "/wazuh-data",
		},
	}
}

// buildSeedAPIConfigInitContainer seeds the default Wazuh API configuration
// (api.yaml, the security/ RBAC directory, and ssl/) into the PVC.
//
// /var/ossec/api/configuration is a PVC subPath mount, so a fresh PVC arrives empty and
// hides the image defaults. The Wazuh entrypoint (0-wazuh-init: mount_permanent_data)
// only seeds this directory when it is empty; the fix-permissions init container then
// stages the operator API certificate into ssl/, which makes the directory non-empty and
// causes the entrypoint to SKIP its seed. The result is a missing security/ directory, so
// wazuh-apid fails to create its RBAC database with "unable to open database file".
//
// This init container runs first and restores any missing defaults from the image's
// permanent-data backup using a no-clobber copy: it seeds a fresh PVC in full AND repairs
// a cluster that a pre-fix operator left without security/ - all without ever overwriting
// existing data or the operator-managed API cert in ssl/. A final mkdir guarantees the
// RBAC directory even if the image backup is absent. Shared by the master and worker
// builders (both mount api/configuration as a PVC subPath and run wazuh-apid).
func buildSeedAPIConfigInitContainer(image string, requestTimeout int32) corev1.Container {
	script := seedAPIConfigScript
	if requestTimeout > 0 {
		script += fmt.Sprintf(apiRequestTimeoutScript, requestTimeout, requestTimeout)
	}
	return corev1.Container{
		Name:  constants.InitContainerNameSeedAPIConfig,
		Image: image,
		Command: []string{
			"/bin/bash",
			"-c",
			script,
		},
		VolumeMounts: []corev1.VolumeMount{
			{Name: constants.VolumeNameWazuhData, MountPath: "/wazuh-data"},
		},
	}
}

// seedAPIConfigScript restores the API configuration defaults (see
// buildSeedAPIConfigInitContainer).
const seedAPIConfigScript = `set -e
DEST=/wazuh-data/wazuh/api/configuration
BACKUP=/var/ossec/data_tmp/permanent/var/ossec/api/configuration
mkdir -p "$DEST"
if [ -d "$BACKUP" ]; then
  # No-clobber: copy only files missing from the PVC. Seeds a fresh PVC fully and
  # repairs a broken one (missing security/) without touching existing data or the
  # operator API cert in ssl/.
  cp -an "$BACKUP/." "$DEST/"
  echo "Ensured API configuration defaults from image backup"
else
  echo "WARNING: image backup $BACKUP not found; ensuring security/ and ssl/ exist"
  mkdir -p "$DEST/ssl"
fi
# Guarantee the RBAC directory exists (wazuh-apid creates security/rbac.db inside it).
mkdir -p "$DEST/security"
chown -R 999:999 "$DEST"
`

// apiRequestTimeoutScript sets api.yaml intervals.request_timeout to %d seconds in a block
// the operator owns: it replaces the block it wrote before, and leaves api.yaml untouched
// when an "intervals:" section was written by hand (two would make api.yaml invalid).
// Appended to the seed script only when spec.manager.api.requestTimeoutSeconds is set, so
// clusters that do not use it keep an unchanged pod template.
const apiRequestTimeoutScript = `CONF="$DEST/api.yaml"
touch "$CONF"
awk '/^# BEGIN wazuh-operator intervals$/{skip=1} !skip{print} /^# END wazuh-operator intervals$/{skip=0}' "$CONF" > "$CONF.tmp"
if grep -q '^intervals:' "$CONF.tmp"; then
  rm -f "$CONF.tmp"
  echo "WARNING: api.yaml already has an intervals: section, request_timeout left unmanaged"
else
  printf '# BEGIN wazuh-operator intervals\nintervals:\n  request_timeout: %d\n# END wazuh-operator intervals\n' >> "$CONF.tmp"
  mv "$CONF.tmp" "$CONF"
  chown 999:999 "$CONF"
  echo "Set the Wazuh API request_timeout to %d s"
fi
`

// seedDefaultsPaths are the PVC-backed directories whose image defaults the Wazuh
// entrypoint would seed on an empty volume (mount_permanent_data), excluding the API
// configuration (handled by seed-api-config) and the runtime state dirs (see
// seedStatePaths).
var seedDefaultsPaths = []string{
	constants.PathWazuhConfig,
	constants.PathWazuhIntegrations,
	constants.PathWazuhActiveResponse,
	constants.PathWazuhAgentless,
	constants.PathWazuhWodles,
}

// seedStatePaths are the runtime state directories. The daemons do not recreate their
// subdirectories (wazuh-execd stops when queue/alerts is missing), and the entrypoint only
// seeds an empty directory: a first start interrupted halfway would never be completed.
var seedStatePaths = []string{
	constants.PathWazuhQueue,
	constants.PathWazuhLogs,
}

// buildSeedDefaultsInitContainer restores the image's default files into the PVC-backed
// directories listed in seedDefaultsPaths.
//
// The Wazuh entrypoint (0-wazuh-init: mount_permanent_data) only seeds a permanent
// directory when it is empty. The operator always makes these directories non-empty
// before the entrypoint runs: the authd.pass Secret and the rule/decoder/list/integration/
// active-response ConfigMaps are subPath-mounted into them, and the kubelet creates each
// mount point on the volume. The entrypoint then skips the seed and the manager runs
// without its defaults (lists/audit-keys, rootcheck/, local_rules.xml, the stock
// active-response scripts...), silently ignoring the default rules that reference them.
//
// A no-clobber copy from the image's permanent-data backup seeds a fresh PVC fully and
// repairs a PVC left incomplete by an earlier operator version, without ever overwriting
// existing data or operator-managed files. The mounts mirror the main container's PVC
// mounts (including per-path volume claims) so the files land on the volume the manager
// actually reads. The state directories (seedStatePaths) only get their missing entries:
// the ownership and modes the daemons gave to the existing ones are left alone.
func (b *baseStatefulSetBuilder[T]) buildSeedDefaultsInitContainer(image string) corev1.Container {
	var mounts []corev1.VolumeMount
	for _, m := range wazuhDataBaseMounts() {
		if m.Name == constants.VolumeNameWazuhData && (slices.Contains(seedDefaultsPaths, m.MountPath) || slices.Contains(seedStatePaths, m.MountPath)) {
			mounts = append(mounts, m)
		}
	}
	mounts = b.applyVolumeClaimMounts(mounts)

	return corev1.Container{
		Name:  constants.InitContainerNameSeedDefaults,
		Image: image,
		Command: []string{
			"/bin/bash",
			"-c",
			`set -e
BACKUP=/var/ossec/data_tmp/permanent
for dir in ` + strings.Join(seedDefaultsPaths, " ") + `; do
  if [ -d "$BACKUP$dir" ]; then
    # No-clobber: copy only what is missing, preserving the image ownership and modes.
    cp -an "$BACKUP$dir/." "$dir/"
    echo "Ensured defaults in $dir"
  else
    echo "WARNING: image backup $BACKUP$dir not found; skipping"
  fi
done
for dir in ` + strings.Join(seedStatePaths, " ") + `; do
  [ -d "$BACKUP$dir" ] || continue
  (cd "$BACKUP$dir" && find . -mindepth 1) | while IFS= read -r entry; do
    if [ ! -e "$dir/$entry" ]; then
      cp -a "$BACKUP$dir/$entry" "$dir/$entry"
      echo "Restored $dir/${entry#./}"
    fi
  done
done`,
		},
		VolumeMounts: mounts,
	}
}

// boundedVolumeName builds "<prefix>-<key>" as a Kubernetes volume name, capped at the
// 63-char DNS-1123 limit. When the concatenation is too long (e.g. a long cluster name plus
// a long active-response/agent-group name) it truncates the key and appends a short hash of
// the full key so distinct keys keep distinct, stable names. The same (prefix,key) always
// yields the same name, so a Volume and its VolumeMount stay in sync.
func boundedVolumeName(prefix, key string) string {
	name := prefix + "-" + key
	if len(name) <= 63 {
		return name
	}
	sum := sha256.Sum256([]byte(key))
	suffix := "-" + hex.EncodeToString(sum[:])[:8] // 9 chars, alphanumeric end
	budget := max(63-len(prefix)-1-len(suffix), 1)
	trimmed := key
	if len(trimmed) > budget {
		trimmed = strings.TrimRight(trimmed[:budget], "-")
	}
	return prefix + "-" + trimmed + suffix
}

// SplitVolumeName returns the deterministic VolumeClaimTemplate/volume name for a split
// path, e.g. /var/ossec/queue/db -> "wazuh-data-queue-db". Lowercase DNS-1123.
func SplitVolumeName(path string) string {
	rel := strings.ToLower(strings.TrimPrefix(path, constants.PathWazuhBase+"/"))
	var sb strings.Builder
	prevDash := false
	for _, r := range rel {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			sb.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			sb.WriteByte('-')
			prevDash = true
		}
	}
	slug := strings.Trim(sb.String(), "-")
	if slug == "" {
		slug = "vol"
	}
	return constants.VolumeNameWazuhData + "-" + slug
}

// oldSubPathForPath maps a declared path to the subPath under wazuh-data where its data
// currently lives, so the migration init container knows the source. It uses the base-mount
// table (closest ancestor subPath mount), else the wazuh/<relative> convention.
func oldSubPathForPath(path string) string {
	bestMount, bestSub := "", ""
	for _, m := range wazuhDataBaseMounts() {
		if m.Name != constants.VolumeNameWazuhData || m.SubPath == "" {
			continue
		}
		if path == m.MountPath || strings.HasPrefix(path, m.MountPath+"/") {
			if len(m.MountPath) > len(bestMount) {
				bestMount, bestSub = m.MountPath, m.SubPath
			}
		}
	}
	if bestMount != "" {
		return bestSub + strings.TrimPrefix(path, bestMount) // e.g. wazuh/queue + /db
	}
	return "wazuh/" + strings.TrimPrefix(path, constants.PathWazuhBase+"/")
}

// sortedVolumeClaims returns a copy of the volume claims sorted by path for deterministic
// output (stable VCT order and script, hence stable pod-spec hash).
func sortedVolumeClaims(vcs []ManagerVolumeClaimRef) []ManagerVolumeClaimRef {
	out := make([]ManagerVolumeClaimRef, len(vcs))
	copy(out, vcs)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// buildManagerVolumeClaimTemplates returns the default wazuh-data VCT plus one VCT per
// declared split path. selectorLabels MUST be applied to every VCT so the volume-expansion
// reconciler's label selector matches all of them.
func (b *baseStatefulSetBuilder[T]) buildManagerVolumeClaimTemplates(selectorLabels map[string]string) []corev1.PersistentVolumeClaim {
	vcts := []corev1.PersistentVolumeClaim{
		{
			ObjectMeta: metav1.ObjectMeta{Name: constants.VolumeNameWazuhData, Labels: selectorLabels},
			Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				StorageClassName: b.storageClassName,
				Resources: corev1.VolumeResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse(b.storageSize)},
				},
			},
		},
	}
	for _, vc := range sortedVolumeClaims(b.volumeClaims) {
		accessMode := vc.AccessMode
		if accessMode == "" {
			accessMode = corev1.ReadWriteOnce
		}
		sc := vc.StorageClass
		if sc == nil {
			sc = b.storageClassName
		}
		vcts = append(vcts, corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Name:        SplitVolumeName(vc.Path),
				Labels:      selectorLabels,
				Annotations: map[string]string{constants.AnnotationVolumeSubPath: oldSubPathForPath(vc.Path)},
			},
			Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes:      []corev1.PersistentVolumeAccessMode{accessMode},
				StorageClassName: sc,
				Resources: corev1.VolumeResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse(vc.Size)},
				},
			},
		})
	}
	return vcts
}

// applyVolumeClaimMounts rewrites the wazuh-data subPath mounts against the declared split
// paths: an exact-match base path has its subPath mount replaced by the dedicated PVC (no
// subPath); a nested/independent path gets an appended dedicated mount. Appended mounts are
// ordered by path length ascending so a parent mount always precedes its child.
func (b *baseStatefulSetBuilder[T]) applyVolumeClaimMounts(base []corev1.VolumeMount) []corev1.VolumeMount {
	if len(b.volumeClaims) == 0 {
		return base
	}
	dedicated := make(map[string]string, len(b.volumeClaims))
	for _, vc := range b.volumeClaims {
		dedicated[vc.Path] = SplitVolumeName(vc.Path)
	}
	out := make([]corev1.VolumeMount, 0, len(base)+len(b.volumeClaims))
	replaced := make(map[string]bool)
	for _, m := range base {
		if m.Name == constants.VolumeNameWazuhData {
			if vol, ok := dedicated[m.MountPath]; ok {
				out = append(out, corev1.VolumeMount{Name: vol, MountPath: m.MountPath})
				replaced[m.MountPath] = true
				continue
			}
		}
		out = append(out, m)
	}
	var pending []ManagerVolumeClaimRef
	for _, vc := range b.volumeClaims {
		if !replaced[vc.Path] {
			pending = append(pending, vc)
		}
	}
	sort.Slice(pending, func(i, j int) bool { return len(pending[i].Path) < len(pending[j].Path) })
	for _, vc := range pending {
		out = append(out, corev1.VolumeMount{Name: SplitVolumeName(vc.Path), MountPath: vc.Path})
	}
	return out
}

// buildMigrationInitContainer copies existing data from the old wazuh-data subdirectories
// into freshly-introduced split PVCs, exactly once (idempotent via a .migrated marker and an
// emptiness guard that ignores lost+found). A failed copy fails the init container. The
// source in wazuh-data is never deleted. Returns false when no split volume is declared.
func (b *baseStatefulSetBuilder[T]) buildMigrationInitContainer() (corev1.Container, bool) {
	if len(b.volumeClaims) == 0 {
		return corev1.Container{}, false
	}
	mounts := []corev1.VolumeMount{{Name: constants.VolumeNameWazuhData, MountPath: "/wazuh-data"}}
	var sb strings.Builder
	// dst_empty: a new volume is empty when it holds nothing but lost+found (fresh ext4
	// disk), or when it carries the .migrating marker of an interrupted copy (copied again).
	// A copy failure exits non-zero (set -e) before .migrated is written, so the pod never
	// starts on a partial or empty volume.
	sb.WriteString(`set -eu
dst_empty() {
  if [ -e "$1/.migrating" ]; then
    return 0
  fi
  for f in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    if [ ! -e "$f" ] || [ "$f" = "$1/lost+found" ]; then
      continue
    fi
    return 1
  done
  return 0
}
`)
	for _, vc := range sortedVolumeClaims(b.volumeClaims) {
		vol := SplitVolumeName(vc.Path)
		src := "/wazuh-data/" + oldSubPathForPath(vc.Path)
		dst := "/migrate/" + vol
		mounts = append(mounts, corev1.VolumeMount{Name: vol, MountPath: dst})
		fmt.Fprintf(&sb, `
DST=%q; SRC=%q
if [ ! -f "$DST/.migrated" ]; then
  if [ -d "$SRC" ] && dst_empty "$DST"; then
    echo "migrate-data: copying $SRC -> $DST"
    touch "$DST/.migrating"
    cp -a "$SRC/." "$DST/"
    rm -f "$DST/.migrating"
  fi
  chown -R 999:999 "$DST" || true
  touch "$DST/.migrated"
fi
`, dst, src)
	}
	return corev1.Container{
		Name:         constants.InitContainerNameMigrateData,
		Image:        b.image,
		Command:      []string{"/bin/sh", "-c", sb.String()},
		VolumeMounts: mounts,
	}, true
}
