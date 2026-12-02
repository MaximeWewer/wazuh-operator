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

// Package reconciler provides helper reconcilers for Wazuh components
package reconciler

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"go.opentelemetry.io/otel/attribute"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/certificates"
	wazuhcerts "github.com/MaximeWewer/wazuh-operator/internal/certificates/wazuh"
	"github.com/MaximeWewer/wazuh-operator/internal/metrics"
	"github.com/MaximeWewer/wazuh-operator/internal/monitoring"
	affinityutil "github.com/MaximeWewer/wazuh-operator/internal/shared/affinity"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/patch"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/pdb"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/serviceaccount"
	"github.com/MaximeWewer/wazuh-operator/internal/telemetry"
	"github.com/MaximeWewer/wazuh-operator/internal/utils"
	"github.com/MaximeWewer/wazuh-operator/internal/validation"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/configmaps"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/cronjobs"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/deployments"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/hpa"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/secrets"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/services"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/config"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// ClusterReconciler handles reconciliation of Wazuh cluster components
type ClusterReconciler struct {
	client.Client
	Scheme          *runtime.Scheme
	Recorder        record.EventRecorder
	requeueInterval time.Duration
	// RuleReconciler handles WazuhRule resources for mounting rules to manager pods
	RuleReconciler *RuleReconciler
	// DecoderReconciler handles WazuhDecoder resources for mounting decoders to manager pods
	DecoderReconciler *DecoderReconciler
	// AgentGroupReconciler handles WazuhAgentGroup resources for mounting group files to manager pods
	AgentGroupReconciler *AgentGroupReconciler
	// IntegrationReconciler handles WazuhIntegration resources for mounting integration scripts
	// and injecting <integration> blocks into ossec.conf on manager pods
	IntegrationReconciler *IntegrationReconciler
	// CDBListReconciler handles WazuhCDBList resources for mounting CDB lists to manager pods
	// and injecting <list> entries into ossec.conf
	CDBListReconciler *CDBListReconciler
	// ActiveResponseReconciler handles WazuhActiveResponse resources for mounting AR scripts
	// and injecting <command>/<active-response> blocks into ossec.conf on manager pods
	ActiveResponseReconciler *ActiveResponseReconciler
}

// NewClusterReconciler creates a new ClusterReconciler
func NewClusterReconciler(c client.Client, scheme *runtime.Scheme) *ClusterReconciler {
	return &ClusterReconciler{
		Client:          c,
		Scheme:          scheme,
		requeueInterval: constants.DefaultRequeueAfter,
	}
}

// RequeueInterval returns the requeue interval
func (r *ClusterReconciler) RequeueInterval() time.Duration {
	return r.requeueInterval
}

// WithRuleReconciler sets the rule reconciler for mounting rule ConfigMaps to manager pods
func (r *ClusterReconciler) WithRuleReconciler(rr *RuleReconciler) *ClusterReconciler {
	r.RuleReconciler = rr
	return r
}

// WithDecoderReconciler sets the decoder reconciler for mounting decoder ConfigMaps to manager pods
func (r *ClusterReconciler) WithDecoderReconciler(dr *DecoderReconciler) *ClusterReconciler {
	r.DecoderReconciler = dr
	return r
}

// WithAgentGroupReconciler sets the agent group reconciler for mounting group file ConfigMaps to manager pods
func (r *ClusterReconciler) WithAgentGroupReconciler(agr *AgentGroupReconciler) *ClusterReconciler {
	r.AgentGroupReconciler = agr
	return r
}

// WithIntegrationReconciler sets the integration reconciler for mounting integration scripts
// and injecting <integration> blocks into ossec.conf on manager pods
func (r *ClusterReconciler) WithIntegrationReconciler(ir *IntegrationReconciler) *ClusterReconciler {
	r.IntegrationReconciler = ir
	return r
}

// WithCDBListReconciler sets the CDB list reconciler for mounting CDB list ConfigMaps
// and injecting <list> entries into ossec.conf on manager pods
func (r *ClusterReconciler) WithCDBListReconciler(cr *CDBListReconciler) *ClusterReconciler {
	r.CDBListReconciler = cr
	return r
}

// WithActiveResponseReconciler sets the active response reconciler for mounting AR scripts
// and injecting <command>/<active-response> blocks into ossec.conf on manager pods
func (r *ClusterReconciler) WithActiveResponseReconciler(ar *ActiveResponseReconciler) *ClusterReconciler {
	r.ActiveResponseReconciler = ar
	return r
}

// ReconcileCertificates reconciles TLS certificates for the cluster
func (r *ClusterReconciler) ReconcileCertificates(ctx context.Context, cluster *wazuhv1.WazuhCluster) (err error) {
	ctx, span := telemetry.Tracer().Start(ctx, "ClusterReconciler.ReconcileCertificates",
		telemetry.WithAttributes(
			attribute.String("resource.name", cluster.Name),
			attribute.String("resource.namespace", cluster.Namespace),
		))
	defer span.End()
	defer func() {
		if err != nil {
			telemetry.RecordError(span, err)
		}
	}()

	log := logf.FromContext(ctx)

	// Check if certificates already exist
	certsSecretName := fmt.Sprintf("%s-manager-certs", cluster.Name)
	found := &corev1.Secret{}
	err = r.Get(ctx, types.NamespacedName{Name: certsSecretName, Namespace: cluster.Namespace}, found)

	if err != nil && errors.IsNotFound(err) {
		// Generate new certificates
		certs, err := r.generateManagerCertificates(ctx, cluster)
		if err != nil {
			return fmt.Errorf("failed to generate manager certificates: %w", err)
		}

		certsBuilder := wazuhcerts.NewManagerCertsSecretBuilder(cluster.Name, cluster.Namespace)
		certsBuilder.WithCACert(certs.caCert).
			WithNodeCert(certs.nodeCert).
			WithNodeKey(certs.nodeKey).
			WithFilebeatCert(certs.filebeatCert).
			WithFilebeatKey(certs.filebeatKey)

		certsSecret := certsBuilder.Build()
		if err := controllerutil.SetControllerReference(cluster, certsSecret, r.Scheme); err != nil {
			return fmt.Errorf("failed to set controller reference for certs secret: %w", err)
		}

		log.Info("Creating Manager certificates secret", "name", certsSecret.Name)
		if err := r.Create(ctx, certsSecret); err != nil {
			return fmt.Errorf("failed to create certs secret: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("failed to get certs secret: %w", err)
	}

	// Build cluster key secret
	clusterKeySecretName := fmt.Sprintf("%s-cluster-key", cluster.Name)
	err = r.Get(ctx, types.NamespacedName{Name: clusterKeySecretName, Namespace: cluster.Namespace}, found)
	if err != nil && errors.IsNotFound(err) {
		clusterKeyBuilder := secrets.NewClusterKeySecretBuilder(cluster.Name, cluster.Namespace)
		clusterKey, err := config.GenerateClusterKey()
		if err != nil {
			return fmt.Errorf("failed to generate cluster key: %w", err)
		}
		clusterKeySecret := clusterKeyBuilder.WithClusterKey(clusterKey).Build()

		if err := controllerutil.SetControllerReference(cluster, clusterKeySecret, r.Scheme); err != nil {
			return fmt.Errorf("failed to set controller reference for cluster key secret: %w", err)
		}

		log.Info("Creating cluster key secret", "name", clusterKeySecret.Name)
		if err := r.Create(ctx, clusterKeySecret); err != nil {
			return fmt.Errorf("failed to create cluster key secret: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("failed to get cluster key secret: %w", err)
	}

	return nil
}

// managerCertificates holds all generated certificates for the manager
type managerCertificates struct {
	caCert       []byte
	nodeCert     []byte
	nodeKey      []byte
	filebeatCert []byte
	filebeatKey  []byte
}

// generateManagerCertificates generates all certificates needed for the manager
func (r *ClusterReconciler) generateManagerCertificates(ctx context.Context, cluster *wazuhv1.WazuhCluster) (*managerCertificates, error) {
	log := logf.FromContext(ctx)

	// Generate CA
	caConfig := certificates.DefaultCAConfig(fmt.Sprintf("%s-manager-ca", cluster.Name))
	ca, err := certificates.GenerateCA(caConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to generate CA: %w", err)
	}
	log.V(1).Info("Generated CA certificate for manager")

	// Determine worker replicas for SANs
	var workerReplicas int32
	if cluster.Spec.Manager != nil {
		workerReplicas = cluster.Spec.Manager.Workers.GetReplicas()
	}

	// Generate node certificate with SANs
	nodeConfig := certificates.DefaultNodeCertConfig(fmt.Sprintf("%s-manager", cluster.Name))
	nodeConfig.DNSNames = certificates.GenerateManagerNodeSANs(cluster.Name, cluster.Namespace, workerReplicas)
	nodeConfig.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}

	nodeCert, err := certificates.GenerateNodeCert(nodeConfig, ca)
	if err != nil {
		return nil, fmt.Errorf("failed to generate node certificate: %w", err)
	}
	log.V(1).Info("Generated node certificate", "sans", nodeConfig.DNSNames)

	// Generate filebeat certificate for OpenSearch communication
	filebeatConfig := certificates.DefaultFilebeatCertConfig()
	filebeatConfig.DNSNames = certificates.GenerateFilebeatSANs(cluster.Name, cluster.Namespace, workerReplicas)
	filebeatConfig.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}

	filebeatCert, err := certificates.GenerateFilebeatCert(filebeatConfig, ca)
	if err != nil {
		return nil, fmt.Errorf("failed to generate filebeat certificate: %w", err)
	}
	log.V(1).Info("Generated filebeat certificate", "sans", filebeatConfig.DNSNames)

	return &managerCertificates{
		caCert:       ca.CertificatePEM,
		nodeCert:     nodeCert.CertificatePEM,
		nodeKey:      nodeCert.PrivateKeyPEM,
		filebeatCert: filebeatCert.CertificatePEM,
		filebeatKey:  filebeatCert.PrivateKeyPEM,
	}, nil
}

// ManagerReconcileResult contains the result of manager reconciliation
type ManagerReconcileResult struct {
	// PendingRollouts contains rollouts that were initiated but not yet complete
	PendingRollouts []utils.PendingRollout
	// Error if any occurred during reconciliation
	Error error
}

// ReconcileManager reconciles the Wazuh Manager (master and workers)
func (r *ClusterReconciler) ReconcileManager(ctx context.Context, cluster *wazuhv1.WazuhCluster) (err error) {
	ctx, span := telemetry.Tracer().Start(ctx, "ClusterReconciler.ReconcileManager",
		telemetry.WithAttributes(
			attribute.String("resource.name", cluster.Name),
			attribute.String("resource.namespace", cluster.Namespace),
		))
	defer span.End()
	defer func() {
		if err != nil {
			telemetry.RecordError(span, err)
		}
	}()

	return r.ReconcileManagerWithCertHashes(ctx, cluster, "", "")
}

// ReconcileManagerWithCertHashes reconciles the Wazuh Manager with certificate hashes for pod restart.
//
// Deprecated: Use ReconcileManagerNonBlocking for non-blocking rollouts.
func (r *ClusterReconciler) ReconcileManagerWithCertHashes(ctx context.Context, cluster *wazuhv1.WazuhCluster, masterCertHash, workerCertHash string) error {
	log := logf.FromContext(ctx)

	// Ensure cluster key secret exists (needed for manager cluster communication)
	if err := r.ensureClusterKeySecret(ctx, cluster); err != nil {
		return fmt.Errorf("failed to ensure cluster key secret: %w", err)
	}

	// Ensure API credentials secret exists (needed for Wazuh exporter sidecar)
	if err := r.ensureAPICredentialsSecret(ctx, cluster); err != nil {
		return fmt.Errorf("failed to ensure API credentials secret: %w", err)
	}

	// Reconcile Master
	if err := r.reconcileMasterWithCertHash(ctx, cluster, masterCertHash); err != nil {
		return fmt.Errorf("failed to reconcile master: %w", err)
	}

	// Reconcile Workers
	if err := r.reconcileWorkersWithCertHash(ctx, cluster, workerCertHash); err != nil {
		return fmt.Errorf("failed to reconcile workers: %w", err)
	}

	// Reconcile Manager PDB
	if err := r.reconcileManagerPDB(ctx, cluster); err != nil {
		return fmt.Errorf("failed to reconcile manager PDB: %w", err)
	}

	// Reconcile Worker HPA
	if err := r.reconcileWorkerHPA(ctx, cluster); err != nil {
		return fmt.Errorf("failed to reconcile worker HPA: %w", err)
	}

	log.Info("Manager reconciliation completed")
	return nil
}

// ReconcileManagerNonBlocking reconciles the Wazuh Manager without blocking on rollouts
// Returns pending rollouts that should be tracked and monitored by the caller
func (r *ClusterReconciler) ReconcileManagerNonBlocking(ctx context.Context, cluster *wazuhv1.WazuhCluster, masterCertHash, workerCertHash string) (result ManagerReconcileResult) {
	ctx, span := telemetry.Tracer().Start(ctx, "ClusterReconciler.ReconcileManagerNonBlocking",
		telemetry.WithAttributes(
			attribute.String("resource.name", cluster.Name),
			attribute.String("resource.namespace", cluster.Namespace),
		))
	defer span.End()
	defer func() {
		if result.Error != nil {
			telemetry.RecordError(span, result.Error)
		}
	}()

	log := logf.FromContext(ctx)
	var pendingRollouts []utils.PendingRollout

	// Ensure cluster key secret exists (needed for manager cluster communication)
	if err := r.ensureClusterKeySecret(ctx, cluster); err != nil {
		return ManagerReconcileResult{Error: fmt.Errorf("failed to ensure cluster key secret: %w", err)}
	}

	// Ensure API credentials secret exists (needed for Wazuh exporter sidecar)
	if err := r.ensureAPICredentialsSecret(ctx, cluster); err != nil {
		return ManagerReconcileResult{Error: fmt.Errorf("failed to ensure API credentials secret: %w", err)}
	}

	// Reconcile Master (non-blocking)
	masterRollout, err := r.reconcileMasterNonBlocking(ctx, cluster, masterCertHash)
	if err != nil {
		return ManagerReconcileResult{Error: fmt.Errorf("failed to reconcile master: %w", err)}
	}
	if masterRollout != nil {
		pendingRollouts = append(pendingRollouts, *masterRollout)
	}

	// Reconcile Workers (non-blocking)
	workerRollout, err := r.reconcileWorkersNonBlocking(ctx, cluster, workerCertHash)
	if err != nil {
		return ManagerReconcileResult{Error: fmt.Errorf("failed to reconcile workers: %w", err)}
	}
	if workerRollout != nil {
		pendingRollouts = append(pendingRollouts, *workerRollout)
	}

	// Reconcile Manager PDB
	if err := r.reconcileManagerPDB(ctx, cluster); err != nil {
		return ManagerReconcileResult{Error: fmt.Errorf("failed to reconcile manager PDB: %w", err)}
	}

	// Reconcile manager volume expansion (master + workers)
	if err := r.reconcileMasterVolumeExpansion(ctx, cluster); err != nil {
		log.Error(err, "Failed to reconcile manager master volume expansion")
	}
	if err := r.reconcileWorkerVolumeExpansion(ctx, cluster); err != nil {
		log.Error(err, "Failed to reconcile manager worker volume expansion")
	}

	// Reconcile Worker HPA
	if err := r.reconcileWorkerHPA(ctx, cluster); err != nil {
		log.Error(err, "Failed to reconcile worker HPA")
	}

	log.Info("Manager reconciliation completed (non-blocking)", "pendingRollouts", len(pendingRollouts))
	return ManagerReconcileResult{PendingRollouts: pendingRollouts}
}

// reconcileMasterNonBlocking reconciles the master without blocking on rollout
// Returns a PendingRollout if a rollout was initiated, nil otherwise
// toVolumeClaimRefs converts the CRD per-path volume claims into the builder's ref type.
func toVolumeClaimRefs(vcs []wazuhv1.ManagerVolumeClaim) []deployments.ManagerVolumeClaimRef {
	if len(vcs) == 0 {
		return nil
	}
	refs := make([]deployments.ManagerVolumeClaimRef, 0, len(vcs))
	for _, vc := range vcs {
		refs = append(refs, deployments.ManagerVolumeClaimRef{
			Path:         vc.Path,
			Size:         vc.Size,
			StorageClass: vc.StorageClass,
			AccessMode:   vc.AccessMode,
		})
	}
	return refs
}

func (r *ClusterReconciler) reconcileMasterNonBlocking(ctx context.Context, cluster *wazuhv1.WazuhCluster, certHash string) (*utils.PendingRollout, error) {
	log := logf.FromContext(ctx)

	// Extract master spec fields with defaults
	var (
		version                             = cluster.Spec.Version
		resources                           *corev1.ResourceRequirements
		storageSize                         = constants.DefaultManagerStorageSize
		nodeSelector                        map[string]string
		tolerations                         []corev1.Toleration
		affinity                            *corev1.Affinity
		topologySpreadConstraints           []corev1.TopologySpreadConstraint
		extraVolumes                        []corev1.Volume
		extraVolumeMounts                   []corev1.VolumeMount
		extraInitContainers                 []corev1.Container
		extraContainers                     []corev1.Container
		extraConfig                         string
		annotations                         map[string]string
		podAnnotations                      map[string]string
		masterSecurityContext               *corev1.PodSecurityContext
		masterContainerSecurityContext      *corev1.SecurityContext
		masterTerminationGracePeriodSeconds *int64
		managerImagePullPolicy              corev1.PullPolicy
	)

	var env []corev1.EnvVar
	var envFrom []corev1.EnvFromSource
	imagePullSecrets := cluster.Spec.ImagePullSecrets

	if cluster.Spec.Manager != nil {
		if cluster.Spec.Manager.Master.Resources != nil {
			resources = cluster.Spec.Manager.Master.Resources
		}
		if cluster.Spec.Manager.Master.StorageSize != "" {
			storageSize = cluster.Spec.Manager.Master.StorageSize
		}
		nodeSelector = cluster.Spec.Manager.Master.NodeSelector
		tolerations = cluster.Spec.Manager.Master.Tolerations
		affinity = cluster.Spec.Manager.Master.Affinity
		topologySpreadConstraints = cluster.Spec.Manager.Master.TopologySpreadConstraints
		env = cluster.Spec.Manager.Master.Env
		envFrom = cluster.Spec.Manager.Master.EnvFrom
		extraVolumes = cluster.Spec.Manager.Master.ExtraVolumes
		extraVolumeMounts = cluster.Spec.Manager.Master.ExtraVolumeMounts
		extraInitContainers = cluster.Spec.Manager.Master.ExtraInitContainers
		extraContainers = cluster.Spec.Manager.Master.ExtraContainers
		extraConfig = cluster.Spec.Manager.Master.ExtraConfig
		annotations = cluster.Spec.Manager.Master.Annotations
		podAnnotations = cluster.Spec.Manager.Master.PodAnnotations
		masterSecurityContext = cluster.Spec.Manager.Master.SecurityContext
		masterContainerSecurityContext = cluster.Spec.Manager.Master.ContainerSecurityContext
		masterTerminationGracePeriodSeconds = cluster.Spec.Manager.Master.TerminationGracePeriodSeconds
		if cluster.Spec.Manager.Image != nil {
			if cluster.Spec.Manager.Image.PullPolicy != "" {
				managerImagePullPolicy = cluster.Spec.Manager.Image.PullPolicy
			}
		}

		// Apply cluster-level anti-affinity if enabled
		if affinityutil.ShouldApplyAntiAffinity(cluster) {
			clusterAntiAffinity := affinityutil.BuildManagerAntiAffinity(cluster.Name, cluster.Spec.Manager.AntiAffinity)
			affinity = affinityutil.MergeAntiAffinity(clusterAntiAffinity, affinity)
		}
	}

	extraVolumes, extraVolumeMounts = r.injectAuthdPasswordSecretMount(cluster, extraVolumes, extraVolumeMounts)

	// Build ConfigMap
	configBuilder := configmaps.NewManagerConfigMapBuilder(cluster.Name, cluster.Namespace, "master")

	ossecConf, err := r.buildMasterOSSECConfig(ctx, cluster, extraConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to build ossec.conf: %w", err)
	}
	configBuilder.WithOSSECConfig(ossecConf)

	// Add local_internal_options.conf if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.LocalInternalOptions != "" {
		configBuilder.WithExtraConfig(constants.ConfigMapKeyLocalInternalOptions, cluster.Spec.Manager.Master.LocalInternalOptions)
	}

	indexerService := fmt.Sprintf("%s-indexer", cluster.Name)
	sslVerificationMode := "full"
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.FilebeatSSLVerificationMode != "" {
		sslVerificationMode = cluster.Spec.Manager.FilebeatSSLVerificationMode
	}

	indexerUsername, indexerPassword := r.resolveIndexerCredentials(ctx, cluster)

	filebeatConf, err := config.BuildFilebeatConfigWithCredentials(
		cluster.Name,
		cluster.Namespace,
		indexerService,
		sslVerificationMode,
		indexerUsername,
		indexerPassword,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to build filebeat.yml: %w", err)
	}
	configBuilder.WithFilebeatConfig(filebeatConf)

	// Generate wazuh-template.json for filebeat index template
	templateBuilder := config.NewFilebeatTemplateBuilder()
	filebeatTemplate, err := templateBuilder.Build()
	if err != nil {
		return nil, fmt.Errorf("failed to build wazuh-template.json: %w", err)
	}
	configBuilder.WithFilebeatTemplate(filebeatTemplate)

	configMap := configBuilder.Build()
	if err := controllerutil.SetControllerReference(cluster, configMap, r.Scheme); err != nil {
		return nil, fmt.Errorf("failed to set controller reference for master configmap: %w", err)
	}

	if err := r.createOrUpdate(ctx, configMap); err != nil {
		return nil, fmt.Errorf("failed to reconcile master configmap: %w", err)
	}

	// Compute configHash for change detection (ossec.conf + filebeat.yml + wazuh-template.json)
	configHash := patch.ComputeConfigHash(configMap.Data)

	// Build Services
	serviceBuilder := services.NewManagerServiceBuilder(cluster.Name, cluster.Namespace, "master")
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.Service != nil {
		applyManagerServiceSpec(serviceBuilder, cluster.Spec.Manager.Master.Service)
	}
	// Expose the Wazuh exporter metrics port (named "metrics") so the
	// ManagerServiceMonitor can scrape the sidecar; no-op when disabled.
	serviceBuilder.WithMetricsPort(monitoring.GetExporterMetricsPort(cluster))
	service := serviceBuilder.Build()
	if err := controllerutil.SetControllerReference(cluster, service, r.Scheme); err != nil {
		return nil, fmt.Errorf("failed to set controller reference for master service: %w", err)
	}
	if err := r.createOrUpdate(ctx, service); err != nil {
		return nil, fmt.Errorf("failed to reconcile master service: %w", err)
	}

	headlessService := serviceBuilder.BuildHeadless()
	if err := controllerutil.SetControllerReference(cluster, headlessService, r.Scheme); err != nil {
		return nil, fmt.Errorf("failed to set controller reference for master headless service: %w", err)
	}
	if err := r.createOrUpdate(ctx, headlessService); err != nil {
		return nil, fmt.Errorf("failed to reconcile master headless service: %w", err)
	}

	// Reconcile ServiceAccount for master if configured
	var masterSAName string
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.ServiceAccount != nil {
		saName, err := serviceaccount.ReconcileServiceAccount(ctx, r.Client, r.Scheme, cluster,
			cluster.Spec.Manager.Master.ServiceAccount, cluster.Name, cluster.Namespace, "master")
		if err != nil {
			return nil, fmt.Errorf("failed to reconcile master ServiceAccount: %w", err)
		}
		masterSAName = saName
	}

	// Compute specHash for change detection (version is included in image tag)
	specHash, err := patch.ComputeManagerMasterSpecHashFull(patch.ManagerMasterSpecInput{
		Version:                       version,
		Resources:                     resources,
		StorageSize:                   storageSize,
		NodeSelector:                  nodeSelector,
		Tolerations:                   tolerations,
		Affinity:                      affinity,
		ImagePullSecrets:              imagePullSecrets,
		TopologySpreadConstraints:     topologySpreadConstraints,
		Env:                           env,
		EnvFrom:                       envFrom,
		Annotations:                   annotations,
		PodAnnotations:                podAnnotations,
		ExtraConfig:                   extraConfig,
		ExtraVolumes:                  extraVolumes,
		ExtraVolumeMounts:             extraVolumeMounts,
		ExtraInitContainers:           extraInitContainers,
		ExtraContainers:               extraContainers,
		WazuhExporter:                 toWazuhExporterHashInput(cluster),
		ServiceAccountName:            masterSAName,
		SecurityContext:               masterSecurityContext,
		ContainerSecurityContext:      masterContainerSecurityContext,
		TerminationGracePeriodSeconds: masterTerminationGracePeriodSeconds,
		ImagePullPolicy:               managerImagePullPolicy,
	})
	if err != nil {
		log.Error(err, "Failed to compute master spec hash, continuing without spec hash")
		specHash = ""
	}

	// Build StatefulSet with all fields
	stsBuilder := deployments.NewManagerStatefulSetBuilder(cluster.Name, cluster.Namespace, "master")
	if version != "" {
		stsBuilder.WithVersion(version)
	}
	if resources != nil {
		stsBuilder.WithResources(resources)
	}
	if storageSize != "" {
		stsBuilder.WithStorageSize(storageSize)
	}
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.StorageClass != nil && *cluster.Spec.Manager.Master.StorageClass != "" {
		stsBuilder.WithStorageClassName(*cluster.Spec.Manager.Master.StorageClass)
	} else if cluster.Spec.StorageClassName != nil && *cluster.Spec.StorageClassName != "" {
		stsBuilder.WithStorageClassName(*cluster.Spec.StorageClassName)
	}
	if cluster.Spec.Manager != nil {
		stsBuilder.WithVolumeClaims(toVolumeClaimRefs(cluster.Spec.Manager.Master.VolumeClaims))
	}
	if nodeSelector != nil {
		stsBuilder.WithNodeSelector(nodeSelector)
	}
	if tolerations != nil {
		stsBuilder.WithTolerations(tolerations)
	}
	if affinity != nil {
		stsBuilder.WithAffinity(affinity)
	}
	if len(topologySpreadConstraints) > 0 {
		stsBuilder.WithTopologySpreadConstraints(topologySpreadConstraints)
	}
	if len(imagePullSecrets) > 0 {
		stsBuilder.WithImagePullSecrets(imagePullSecrets)
	}
	stsBuilder.WithAPIRequestTimeout(apiRequestTimeout(cluster))
	if len(env) > 0 {
		stsBuilder.WithEnv(env)
	}
	if len(envFrom) > 0 {
		stsBuilder.WithEnvFrom(envFrom)
	}
	if len(extraVolumes) > 0 {
		stsBuilder.WithVolumes(extraVolumes)
	}
	if len(extraVolumeMounts) > 0 {
		stsBuilder.WithVolumeMounts(extraVolumeMounts)
	}
	if len(extraInitContainers) > 0 {
		stsBuilder.WithExtraInitContainers(extraInitContainers)
	}
	if len(extraContainers) > 0 {
		stsBuilder.WithExtraContainers(extraContainers)
	}
	if len(annotations) > 0 {
		stsBuilder.WithAnnotations(annotations)
	}
	if len(podAnnotations) > 0 {
		stsBuilder.WithPodAnnotations(podAnnotations)
	}
	if certHash != "" {
		stsBuilder.WithCertHash(certHash)
	}
	if configHash != "" {
		stsBuilder.WithConfigHash(configHash)
	}
	if specHash != "" {
		stsBuilder.WithSpecHash(specHash)
	}
	// Set cluster reference for monitoring sidecar
	stsBuilder.WithCluster(cluster)
	// Set custom image if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Image != nil {
		resolved := cluster.Spec.Manager.Image.ResolveImage(constants.DefaultWazuhManagerImage, version)
		if resolved != "" {
			stsBuilder.WithImage(resolved)
		}
	}
	// Set security contexts if configured
	if masterSecurityContext != nil {
		stsBuilder.WithSecurityContext(masterSecurityContext)
	}
	if masterContainerSecurityContext != nil {
		stsBuilder.WithContainerSecurityContext(masterContainerSecurityContext)
	}
	// Set update strategy if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.UpdateStrategy != "" {
		stsBuilder.WithUpdateStrategy(appsv1.StatefulSetUpdateStrategyType(cluster.Spec.Manager.Master.UpdateStrategy))
	}
	// Set termination grace period (default + user override)
	masterTerminationGracePeriod := constants.DefaultManagerTerminationGracePeriod
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.TerminationGracePeriodSeconds != nil {
		masterTerminationGracePeriod = *cluster.Spec.Manager.Master.TerminationGracePeriodSeconds
	}
	stsBuilder.WithTerminationGracePeriodSeconds(&masterTerminationGracePeriod)

	// Set ServiceAccount name if configured
	if masterSAName != "" {
		stsBuilder.WithServiceAccountName(masterSAName)
	}
	// Set image pull policy if configured
	if managerImagePullPolicy != "" {
		stsBuilder.WithImagePullPolicy(managerImagePullPolicy)
	}

	// Mount rule ConfigMaps if RuleReconciler is configured
	var ruleHash string
	var ruleInfos []RuleConfigMapInfo
	rulesResolved := r.RuleReconciler == nil
	if r.RuleReconciler != nil {
		ruleConfigMaps, hash, err := r.RuleReconciler.GetRuleConfigMapsForCluster(ctx, cluster.Name, cluster.Namespace)
		if err != nil {
			log.Error(err, "Failed to get rule ConfigMaps for cluster, continuing without rules")
		} else {
			ruleInfos, rulesResolved = ruleConfigMaps, true
		}
		if err == nil && len(ruleConfigMaps) > 0 {
			stsBuilder.WithRuleConfigMaps(convertRuleConfigMaps(ruleConfigMaps))
			stsBuilder.WithRuleHash(hash)
			ruleHash = hash
			log.V(1).Info("Mounting rule ConfigMaps to master", "count", len(ruleConfigMaps), "hash", utils.ShortHash(hash))
		}
	}

	// Mount decoder ConfigMaps if DecoderReconciler is configured
	var decoderHash string
	var decoderInfos []DecoderConfigMapInfo
	decodersResolved := r.DecoderReconciler == nil
	if r.DecoderReconciler != nil {
		decoderConfigMaps, hash, err := r.DecoderReconciler.GetDecoderConfigMapsForCluster(ctx, cluster.Name, cluster.Namespace)
		if err != nil {
			log.Error(err, "Failed to get decoder ConfigMaps for cluster, continuing without decoders")
		} else {
			decoderInfos, decodersResolved = decoderConfigMaps, true
		}
		if err == nil && len(decoderConfigMaps) > 0 {
			stsBuilder.WithDecoderConfigMaps(convertDecoderConfigMaps(decoderConfigMaps))
			stsBuilder.WithDecoderHash(hash)
			decoderHash = hash
			log.V(1).Info("Mounting decoder ConfigMaps to master", "count", len(decoderConfigMaps), "hash", utils.ShortHash(hash))
		}
	}

	// Mount integration script ConfigMaps if IntegrationReconciler is configured
	var integrationHash string
	if r.IntegrationReconciler != nil {
		integrationConfigMaps, hash, err := r.IntegrationReconciler.GetIntegrationConfigMapsForCluster(ctx, cluster.Name, cluster.Namespace, config.NodeTypeMaster)
		if err != nil {
			log.Error(err, "Failed to get integration ConfigMaps for cluster, continuing without integrations")
		} else if len(integrationConfigMaps) > 0 {
			stsBuilder.WithIntegrationConfigMaps(convertIntegrationConfigMaps(integrationConfigMaps))
			stsBuilder.WithIntegrationHash(hash)
			integrationHash = hash
			log.V(1).Info("Mounting integration ConfigMaps to master", "count", len(integrationConfigMaps), "hash", utils.ShortHash(hash))
		}
	}

	// Mount agent group file ConfigMaps if AgentGroupReconciler is configured
	var agentGroupFilesHash string
	if r.AgentGroupReconciler != nil {
		agentGroupFiles, hash, err := r.AgentGroupReconciler.GetAgentGroupFilesForCluster(ctx, cluster.Name, cluster.Namespace)
		if err != nil {
			log.Error(err, "Failed to get agent group files for cluster, continuing without group files")
		} else if len(agentGroupFiles) > 0 {
			stsBuilder.WithAgentGroupFiles(convertAgentGroupFiles(agentGroupFiles))
			stsBuilder.WithAgentGroupFilesHash(hash)
			agentGroupFilesHash = hash
			log.V(1).Info("Mounting agent group file ConfigMaps to master", "count", len(agentGroupFiles), "hash", utils.ShortHash(hash))
		}
	}

	// Mount CDB list ConfigMaps if CDBListReconciler is configured
	var cdbListHash string
	var cdbListInfos []CDBListConfigMapInfo
	cdbListsResolved := r.CDBListReconciler == nil
	if r.CDBListReconciler != nil {
		infos, hash, err := r.CDBListReconciler.GetCDBListConfigMapsForCluster(ctx, cluster.Name, cluster.Namespace)
		if err != nil {
			log.Error(err, "Failed to get CDB list ConfigMaps for cluster, continuing without CDB lists")
		} else {
			cdbListInfos, cdbListsResolved = infos, true
			// Before the StatefulSet: the cdb-download init container mounts this Secret.
			// It is shared with the workers, which live in the same namespace.
			if err := r.reconcileCDBFetchSecret(ctx, cluster, infos); err != nil {
				log.Error(err, "Failed to reconcile the CDB list fetch secret")
			}
			if len(infos) > 0 {
				stsBuilder.WithCDBListConfigMaps(convertCDBListConfigMaps(infos))
				stsBuilder.WithCDBListInitFetches(convertCDBListInitFetches(infos))
				stsBuilder.WithCDBListHash(hash)
				cdbListHash = hash
				log.V(1).Info("Mounting CDB list content to master", "count", len(infos), "hash", utils.ShortHash(hash))
			}
		}
	}

	// Mount active response script ConfigMaps if ActiveResponseReconciler is configured
	var activeResponseHash string
	if r.ActiveResponseReconciler != nil {
		arConfigMaps, hash, err := r.ActiveResponseReconciler.GetActiveResponseConfigMapsForCluster(ctx, cluster.Name, cluster.Namespace, config.NodeTypeMaster)
		if err != nil {
			log.Error(err, "Failed to get active response ConfigMaps for cluster, continuing without active responses")
		} else if len(arConfigMaps) > 0 {
			stsBuilder.WithActiveResponseConfigMaps(convertActiveResponseConfigMaps(arConfigMaps))
			stsBuilder.WithActiveResponseHash(hash)
			activeResponseHash = hash
			log.V(1).Info("Mounting active response ConfigMaps to master", "count", len(arConfigMaps), "hash", utils.ShortHash(hash))
		}
	}

	sts := stsBuilder.Build()

	// Hash the rendered pod template so non-CR template drift still rolls out.
	tmplHash, hashErr := patch.StampPodTemplateHash(&sts.Spec.Template, constants.AnnotationPodTemplateHash)
	if hashErr != nil {
		return nil, fmt.Errorf("failed to compute master pod template hash: %w", hashErr)
	}

	if err := controllerutil.SetControllerReference(cluster, sts, r.Scheme); err != nil {
		return nil, fmt.Errorf("failed to set controller reference for master statefulset: %w", err)
	}

	found := &appsv1.StatefulSet{}
	err = r.Get(ctx, types.NamespacedName{Name: sts.Name, Namespace: sts.Namespace}, found)
	if err != nil && errors.IsNotFound(err) {
		// Before (re)creating: migrate any orphaned per-path PVC (a path removed from the
		// spec) back into wazuh-data and delete it. Gate creation until that is done so the
		// migration Job can mount the now-detached PVCs.
		if done, merr := r.reconcileReverseMigration(ctx, cluster, sts.Name, vctNameSet(sts)); merr != nil {
			return nil, merr
		} else if !done {
			return &utils.PendingRollout{
				Component: "manager-master",
				Namespace: sts.Namespace,
				Name:      sts.Name,
				Type:      utils.RolloutTypeStatefulSet,
				StartTime: time.Now(),
				Reason:    "reverse-migration",
			}, nil
		}
		log.Info("Creating Master StatefulSet", "name", sts.Name, "certHash", utils.ShortHash(certHash), "configHash", utils.ShortHash(configHash), "specHash", utils.ShortHash(specHash), "ruleHash", utils.ShortHash(ruleHash), "decoderHash", utils.ShortHash(decoderHash), "agentGroupFilesHash", utils.ShortHash(agentGroupFilesHash), "integrationHash", utils.ShortHash(integrationHash))
		// Pods left by an interrupted selector migration keep running without a controller:
		// relabel them so the new StatefulSet adopts them instead of colliding on their names.
		if err := utils.AdoptOrphanedStatefulSetPods(ctx, r.Client, sts, ""); err != nil {
			return nil, err
		}
		if err := r.Create(ctx, sts); err != nil {
			return nil, fmt.Errorf("failed to create master statefulset: %w", err)
		}
		return &utils.PendingRollout{
			Component: "manager-master",
			Namespace: sts.Namespace,
			Name:      sts.Name,
			Type:      utils.RolloutTypeStatefulSet,
			StartTime: time.Now(),
			Reason:    "initial-creation",
		}, nil
	} else if err != nil {
		return nil, fmt.Errorf("failed to get master statefulset: %w", err)
	}

	// The selector is immutable: move the StatefulSet to the new one without stopping its
	// pods (orphan delete + relabel); the next reconcile recreates it from the NotFound path.
	if migrating, merr := utils.MigrateStatefulSetSelector(ctx, r.Client, r.Recorder, sts, found); merr != nil {
		return nil, merr
	} else if migrating {
		return &utils.PendingRollout{
			Component: "manager-master",
			Namespace: sts.Namespace,
			Name:      sts.Name,
			Type:      utils.RolloutTypeStatefulSet,
			StartTime: time.Now(),
			Reason:    "selector-migration",
		}, nil
	}

	// Check if recreation is needed due to immutable field changes (SecurityContext, PodManagementPolicy)
	needsRecreation, recreationReason := patch.NeedsStatefulSetRecreation(found, sts)
	if needsRecreation {
		log.Info("Master StatefulSet requires recreation due to immutable field change",
			"name", sts.Name,
			"reason", recreationReason)

		// Foreground delete, then let the next reconcile's NotFound path recreate it. This
		// avoids an AlreadyExists race with an immediate Create. The wazuh-data PVC (and any
		// per-path PVCs) are NOT owned by the StatefulSet, so they are preserved across the
		// delete and re-adopted by the recreated StatefulSet.
		propagation := metav1.DeletePropagationForeground
		if err := r.Delete(ctx, found, &client.DeleteOptions{PropagationPolicy: &propagation}); err != nil && !errors.IsNotFound(err) {
			return nil, fmt.Errorf("failed to delete master statefulset for recreation: %w", err)
		}
		return &utils.PendingRollout{
			Component: "manager-master",
			Namespace: sts.Namespace,
			Name:      sts.Name,
			Type:      utils.RolloutTypeStatefulSet,
			StartTime: time.Now(),
			Reason:    "recreation-" + recreationReason,
		}, nil
	}

	// Check if update is needed (any hash changed: cert, config, spec, rule, decoder, or agent group files)
	existingCertHash := ""
	existingConfigHash := ""
	existingSpecHash := ""
	existingRuleHash := ""
	existingDecoderHash := ""
	existingAgentGroupFilesHash := ""
	existingIntegrationHash := ""
	existingCDBListHash := ""
	existingActiveResponseHash := ""
	if found.Spec.Template.Annotations != nil {
		existingCertHash = found.Spec.Template.Annotations[constants.AnnotationCertHash]
		existingConfigHash = found.Spec.Template.Annotations[constants.AnnotationConfigHash]
		existingRuleHash = found.Spec.Template.Annotations[constants.AnnotationRuleHash]
		existingDecoderHash = found.Spec.Template.Annotations[constants.AnnotationDecoderHash]
		existingAgentGroupFilesHash = found.Spec.Template.Annotations[constants.AnnotationAgentGroupFilesHash]
		existingIntegrationHash = found.Spec.Template.Annotations[constants.AnnotationIntegrationHash]
		existingCDBListHash = found.Spec.Template.Annotations[constants.AnnotationCDBListHash]
		existingActiveResponseHash = found.Spec.Template.Annotations[constants.AnnotationActiveResponseHash]
	}
	if found.Annotations != nil {
		existingSpecHash = found.Annotations[constants.AnnotationSpecHash]
	}

	needsUpdate := false
	var updateReason string

	if certHash != "" && certHash != existingCertHash {
		needsUpdate = true
		updateReason = "certificate-change"
		log.Info("Master StatefulSet needs update due to certificate hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingCertHash),
			"newHash", utils.ShortHash(certHash))
	}
	if configHash != "" && configHash != existingConfigHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+config-change"
		} else {
			updateReason = "config-change"
		}
		log.Info("Master StatefulSet needs update due to config hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingConfigHash),
			"newHash", utils.ShortHash(configHash))

		// Record config hash change metric
		metrics.RecordConfigHashChange(cluster.Name, cluster.Namespace, "master")
		metrics.RecordPatchDetection(cluster.Name, cluster.Namespace, "master", "config-change")
	}
	if specHash != "" && specHash != existingSpecHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+spec-change"
		} else {
			updateReason = "spec-change"
		}
		log.Info("Master StatefulSet needs update due to spec hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingSpecHash),
			"newHash", utils.ShortHash(specHash))

		// Record spec hash change metric
		metrics.RecordSpecHashChange(cluster.Name, cluster.Namespace, "master")
		metrics.RecordPatchDetection(cluster.Name, cluster.Namespace, "master", "spec-change")
	}
	if patch.PodTemplateHashChanged(&found.Spec.Template, tmplHash, constants.AnnotationPodTemplateHash) {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+pod-template-change"
		} else {
			updateReason = "pod-template-change"
		}
		log.Info("Master StatefulSet needs update due to pod template change", "name", sts.Name)
	}
	if !apiequality.Semantic.DeepEqual(found.Spec.Template.Spec.Tolerations, sts.Spec.Template.Spec.Tolerations) {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+tolerations-change"
		} else {
			updateReason = "tolerations-change"
		}
		log.Info("Master StatefulSet needs update due to tolerations change", "name", sts.Name)
	}
	if !apiequality.Semantic.DeepEqual(found.Spec.Template.Spec.Affinity, sts.Spec.Template.Spec.Affinity) {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+affinity-change"
		} else {
			updateReason = "affinity-change"
		}
		log.Info("Master StatefulSet needs update due to affinity change", "name", sts.Name)
	}
	if ruleHash != existingRuleHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+rule-change"
		} else {
			updateReason = "rule-change"
		}
		log.Info("Master StatefulSet needs update due to rule hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingRuleHash),
			"newHash", utils.ShortHash(ruleHash))
	}
	if decoderHash != existingDecoderHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+decoder-change"
		} else {
			updateReason = "decoder-change"
		}
		log.Info("Master StatefulSet needs update due to decoder hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingDecoderHash),
			"newHash", utils.ShortHash(decoderHash))
	}
	if agentGroupFilesHash != existingAgentGroupFilesHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+agentgroup-files-change"
		} else {
			updateReason = "agentgroup-files-change"
		}
		log.Info("Master StatefulSet needs update due to agent group files hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingAgentGroupFilesHash),
			"newHash", utils.ShortHash(agentGroupFilesHash))
	}
	if integrationHash != existingIntegrationHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+integration-change"
		} else {
			updateReason = "integration-change"
		}
		log.Info("Master StatefulSet needs update due to integration hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingIntegrationHash),
			"newHash", utils.ShortHash(integrationHash))
	}
	if cdbListHash != existingCDBListHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+cdblist-change"
		} else {
			updateReason = "cdblist-change"
		}
		log.Info("Master StatefulSet needs update due to CDB list hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingCDBListHash),
			"newHash", utils.ShortHash(cdbListHash))
	}
	if activeResponseHash != existingActiveResponseHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+activeresponse-change"
		} else {
			updateReason = "activeresponse-change"
		}
		log.Info("Master StatefulSet needs update due to active response hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingActiveResponseHash),
			"newHash", utils.ShortHash(activeResponseHash))
	}

	rulesetResolved := rulesResolved && decodersResolved && cdbListsResolved
	if rulesetResolved && (ruleHash != existingRuleHash || decoderHash != existingDecoderHash || cdbListHash != existingCDBListHash) {
		// A rule, decoder or list was added or removed: the master and the workers roll and
		// load the current content, so no API reload is needed on top of it.
		if sts.Annotations == nil {
			sts.Annotations = map[string]string{}
		}
		sts.Annotations[constants.AnnotationRulesetContentHash] = rulesetContentHash(rulesetFiles(ruleInfos, decoderInfos, cdbListInfos))
	}

	if needsUpdate {
		if err := r.updateStatefulSetWithRetry(ctx, sts); err != nil {
			recreated, recErr := utils.RecreateStatefulSetOnError(ctx, r.Client, r.Recorder, sts, found, err)
			if recErr != nil {
				return nil, fmt.Errorf("failed to update master statefulset: %w", recErr)
			}
			if !recreated {
				return nil, fmt.Errorf("failed to update master statefulset: %w", err)
			}
			// Workload deleted for recreation; emit event and requeue
			if r.Recorder != nil {
				r.Recorder.Event(cluster, corev1.EventTypeWarning, constants.EventReasonWorkloadRecreating,
					fmt.Sprintf("Deleted StatefulSet %s/%s due to immutable field change; re-creation on next reconciliation", sts.Namespace, sts.Name))
			}
			return nil, fmt.Errorf("statefulset %s/%s deleted for immutable field recreation", sts.Namespace, sts.Name)
		}
		return &utils.PendingRollout{
			Component: "manager-master",
			Namespace: sts.Namespace,
			Name:      sts.Name,
			Type:      utils.RolloutTypeStatefulSet,
			StartTime: time.Now(),
			Reason:    updateReason,
		}, nil
	}

	if rulesetResolved {
		// Non-fatal: a failed reload is retried on the next reconcile.
		if err := r.reconcileRulesetReload(ctx, cluster, found, rulesetFiles(ruleInfos, decoderInfos, cdbListInfos)); err != nil {
			if IsAPIUnavailable(err) {
				log.V(1).Info("Wazuh API unavailable, ruleset reload retried on the next reconcile", "error", err.Error())
			} else {
				log.Error(err, "Failed to reload the ruleset content on the manager nodes")
			}
		}
	}

	return nil, nil
}

// reconcileWorkersNonBlocking reconciles the workers without blocking on rollout
// Returns a PendingRollout if a rollout was initiated, nil otherwise
func (r *ClusterReconciler) reconcileWorkersNonBlocking(ctx context.Context, cluster *wazuhv1.WazuhCluster, certHash string) (*utils.PendingRollout, error) {
	log := logf.FromContext(ctx)

	// Extract worker spec fields with defaults
	var (
		replicas                  int32
		version                   = cluster.Spec.Version
		resources                 *corev1.ResourceRequirements
		storageSize               = constants.DefaultManagerStorageSize
		nodeSelector              map[string]string
		tolerations               []corev1.Toleration
		affinity                  *corev1.Affinity
		topologySpreadConstraints []corev1.TopologySpreadConstraint
		extraVolumes              []corev1.Volume
		extraVolumeMounts         []corev1.VolumeMount
		extraConfig               string
		annotations               map[string]string
		podAnnotations            map[string]string
	)
	workerImagePullSecrets := cluster.Spec.ImagePullSecrets

	if cluster.Spec.Manager != nil {
		replicas = cluster.Spec.Manager.Workers.GetReplicas()
		if cluster.Spec.Manager.Workers.Resources != nil {
			resources = cluster.Spec.Manager.Workers.Resources
		}
		if cluster.Spec.Manager.Workers.StorageSize != "" {
			storageSize = cluster.Spec.Manager.Workers.StorageSize
		}
		nodeSelector = cluster.Spec.Manager.Workers.NodeSelector
		tolerations = cluster.Spec.Manager.Workers.Tolerations
		affinity = cluster.Spec.Manager.Workers.Affinity
		topologySpreadConstraints = cluster.Spec.Manager.Workers.TopologySpreadConstraints
		extraVolumes = cluster.Spec.Manager.Workers.ExtraVolumes
		extraVolumeMounts = cluster.Spec.Manager.Workers.ExtraVolumeMounts
		extraConfig = cluster.Spec.Manager.Workers.ExtraConfig
		annotations = cluster.Spec.Manager.Workers.Annotations
		podAnnotations = cluster.Spec.Manager.Workers.PodAnnotations

		// Apply cluster-level anti-affinity if enabled
		if affinityutil.ShouldApplyAntiAffinity(cluster) {
			clusterAntiAffinity := affinityutil.BuildManagerAntiAffinity(cluster.Name, cluster.Spec.Manager.AntiAffinity)
			affinity = affinityutil.MergeAntiAffinity(clusterAntiAffinity, affinity)
		}
	}

	extraVolumes, extraVolumeMounts = r.injectAuthdPasswordSecretMount(cluster, extraVolumes, extraVolumeMounts)

	// Build ConfigMap
	configBuilder := configmaps.NewManagerConfigMapBuilder(cluster.Name, cluster.Namespace, "worker")

	// Build ossec.conf for workers - master service name is computed from cluster name
	ossecConf, err := r.buildWorkerOSSECConfig(ctx, cluster, extraConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to build worker ossec.conf: %w", err)
	}
	configBuilder.WithOSSECConfig(ossecConf)

	// Add local_internal_options.conf if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.LocalInternalOptions != "" {
		configBuilder.WithExtraConfig(constants.ConfigMapKeyLocalInternalOptions, cluster.Spec.Manager.Workers.LocalInternalOptions)
	}

	indexerService := fmt.Sprintf("%s-indexer", cluster.Name)
	sslVerificationMode := "full"
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.FilebeatSSLVerificationMode != "" {
		sslVerificationMode = cluster.Spec.Manager.FilebeatSSLVerificationMode
	}

	indexerUsername, indexerPassword := r.resolveIndexerCredentials(ctx, cluster)

	filebeatConf, err := config.BuildFilebeatConfigWithCredentials(
		cluster.Name,
		cluster.Namespace,
		indexerService,
		sslVerificationMode,
		indexerUsername,
		indexerPassword,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to build filebeat.yml: %w", err)
	}
	configBuilder.WithFilebeatConfig(filebeatConf)

	// Generate wazuh-template.json for filebeat index template
	templateBuilder := config.NewFilebeatTemplateBuilder()
	filebeatTemplate, err := templateBuilder.Build()
	if err != nil {
		return nil, fmt.Errorf("failed to build wazuh-template.json: %w", err)
	}
	configBuilder.WithFilebeatTemplate(filebeatTemplate)

	configMap := configBuilder.Build()
	if err := controllerutil.SetControllerReference(cluster, configMap, r.Scheme); err != nil {
		return nil, fmt.Errorf("failed to set controller reference for worker configmap: %w", err)
	}

	if err := r.createOrUpdate(ctx, configMap); err != nil {
		return nil, fmt.Errorf("failed to reconcile worker configmap: %w", err)
	}

	// Compute configHash for change detection (ossec.conf + filebeat.yml + wazuh-template.json)
	configHash := patch.ComputeConfigHash(configMap.Data)

	// Build Services
	serviceBuilder := services.NewWorkerServiceBuilder(cluster.Name, cluster.Namespace)
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.Service != nil {
		applyWorkerServiceSpec(serviceBuilder, cluster.Spec.Manager.Workers.Service)
	}
	service := serviceBuilder.Build()
	if err := controllerutil.SetControllerReference(cluster, service, r.Scheme); err != nil {
		return nil, fmt.Errorf("failed to set controller reference for worker service: %w", err)
	}
	if err := r.createOrUpdate(ctx, service); err != nil {
		return nil, fmt.Errorf("failed to reconcile worker service: %w", err)
	}

	headlessService := serviceBuilder.BuildHeadless()
	if err := controllerutil.SetControllerReference(cluster, headlessService, r.Scheme); err != nil {
		return nil, fmt.Errorf("failed to set controller reference for worker headless service: %w", err)
	}
	if err := r.createOrUpdate(ctx, headlessService); err != nil {
		return nil, fmt.Errorf("failed to reconcile worker headless service: %w", err)
	}

	// Extract additional fields for hash computation
	var workerPodAnnotations map[string]string
	var workerExtraConfig string
	var workerExtraVolumes []corev1.Volume
	var workerExtraVolumeMounts []corev1.VolumeMount
	var workerExtraInitContainers []corev1.Container
	var workerExtraContainers []corev1.Container
	var workerEnv []corev1.EnvVar
	var workerEnvFrom []corev1.EnvFromSource
	var workerSecurityContext *corev1.PodSecurityContext
	var workerContainerSecurityContext *corev1.SecurityContext
	var workerTerminationGracePeriodSeconds *int64
	var workerImagePullPolicy corev1.PullPolicy
	if cluster.Spec.Manager != nil {
		workerPodAnnotations = cluster.Spec.Manager.Workers.PodAnnotations
		workerExtraConfig = cluster.Spec.Manager.Workers.ExtraConfig
		workerExtraVolumes = cluster.Spec.Manager.Workers.ExtraVolumes
		workerExtraVolumeMounts = cluster.Spec.Manager.Workers.ExtraVolumeMounts
		workerExtraInitContainers = cluster.Spec.Manager.Workers.ExtraInitContainers
		workerExtraContainers = cluster.Spec.Manager.Workers.ExtraContainers
		workerEnv = cluster.Spec.Manager.Workers.Env
		workerEnvFrom = cluster.Spec.Manager.Workers.EnvFrom
		workerSecurityContext = cluster.Spec.Manager.Workers.SecurityContext
		workerContainerSecurityContext = cluster.Spec.Manager.Workers.ContainerSecurityContext
		workerTerminationGracePeriodSeconds = cluster.Spec.Manager.Workers.TerminationGracePeriodSeconds
		if cluster.Spec.Manager.Image != nil {
			if cluster.Spec.Manager.Image.PullPolicy != "" {
				workerImagePullPolicy = cluster.Spec.Manager.Image.PullPolicy
			}
		}
	}

	// Reconcile ServiceAccount for workers if configured
	var workerSAName string
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.ServiceAccount != nil {
		saName, err := serviceaccount.ReconcileServiceAccount(ctx, r.Client, r.Scheme, cluster,
			cluster.Spec.Manager.Workers.ServiceAccount, cluster.Name, cluster.Namespace, "worker")
		if err != nil {
			return nil, fmt.Errorf("failed to reconcile worker ServiceAccount: %w", err)
		}
		workerSAName = saName
	}

	// Compute specHash for change detection (version is included in image tag)
	specHash, err := patch.ComputeManagerWorkersSpecHashFull(patch.ManagerWorkersSpecInput{
		Replicas:                      replicas,
		Version:                       version,
		Resources:                     resources,
		StorageSize:                   storageSize,
		NodeSelector:                  nodeSelector,
		Tolerations:                   tolerations,
		Affinity:                      affinity,
		ImagePullSecrets:              workerImagePullSecrets,
		TopologySpreadConstraints:     topologySpreadConstraints,
		Env:                           workerEnv,
		EnvFrom:                       workerEnvFrom,
		Annotations:                   annotations,
		PodAnnotations:                workerPodAnnotations,
		ExtraConfig:                   workerExtraConfig,
		ExtraVolumes:                  workerExtraVolumes,
		ExtraVolumeMounts:             workerExtraVolumeMounts,
		ExtraInitContainers:           workerExtraInitContainers,
		ExtraContainers:               workerExtraContainers,
		ServiceAccountName:            workerSAName,
		SecurityContext:               workerSecurityContext,
		ContainerSecurityContext:      workerContainerSecurityContext,
		TerminationGracePeriodSeconds: workerTerminationGracePeriodSeconds,
		ImagePullPolicy:               workerImagePullPolicy,
	})
	if err != nil {
		log.Error(err, "Failed to compute worker spec hash, continuing without spec hash")
		specHash = ""
	}

	// Build StatefulSet with all fields
	stsBuilder := deployments.NewWorkerStatefulSetBuilder(cluster.Name, cluster.Namespace)
	stsBuilder.WithReplicas(replicas)
	if version != "" {
		stsBuilder.WithVersion(version)
	}
	if resources != nil {
		stsBuilder.WithResources(resources)
	}
	if storageSize != "" {
		stsBuilder.WithStorageSize(storageSize)
	}
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.StorageClass != nil && *cluster.Spec.Manager.Workers.StorageClass != "" {
		stsBuilder.WithStorageClassName(*cluster.Spec.Manager.Workers.StorageClass)
	} else if cluster.Spec.StorageClassName != nil && *cluster.Spec.StorageClassName != "" {
		stsBuilder.WithStorageClassName(*cluster.Spec.StorageClassName)
	}
	if cluster.Spec.Manager != nil {
		stsBuilder.WithVolumeClaims(toVolumeClaimRefs(cluster.Spec.Manager.Workers.VolumeClaims))
	}
	if nodeSelector != nil {
		stsBuilder.WithNodeSelector(nodeSelector)
	}
	if tolerations != nil {
		stsBuilder.WithTolerations(tolerations)
	}
	if affinity != nil {
		stsBuilder.WithAffinity(affinity)
	}
	if len(topologySpreadConstraints) > 0 {
		stsBuilder.WithTopologySpreadConstraints(topologySpreadConstraints)
	}
	if len(workerImagePullSecrets) > 0 {
		stsBuilder.WithImagePullSecrets(workerImagePullSecrets)
	}
	stsBuilder.WithAPIRequestTimeout(apiRequestTimeout(cluster))
	if len(workerEnv) > 0 {
		stsBuilder.WithEnv(workerEnv)
	}
	if len(workerEnvFrom) > 0 {
		stsBuilder.WithEnvFrom(workerEnvFrom)
	}
	if len(extraVolumes) > 0 {
		stsBuilder.WithVolumes(extraVolumes)
	}
	if len(extraVolumeMounts) > 0 {
		stsBuilder.WithVolumeMounts(extraVolumeMounts)
	}
	if len(workerExtraInitContainers) > 0 {
		stsBuilder.WithExtraInitContainers(workerExtraInitContainers)
	}
	if len(workerExtraContainers) > 0 {
		stsBuilder.WithExtraContainers(workerExtraContainers)
	}
	if len(annotations) > 0 {
		stsBuilder.WithAnnotations(annotations)
	}
	if len(podAnnotations) > 0 {
		stsBuilder.WithPodAnnotations(podAnnotations)
	}
	if certHash != "" {
		stsBuilder.WithCertHash(certHash)
	}
	if configHash != "" {
		stsBuilder.WithConfigHash(configHash)
	}
	if specHash != "" {
		stsBuilder.WithSpecHash(specHash)
	}

	// Set custom image if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Image != nil {
		resolved := cluster.Spec.Manager.Image.ResolveImage(constants.DefaultWazuhManagerImage, version)
		if resolved != "" {
			stsBuilder.WithImage(resolved)
		}
	}
	// Set security contexts if configured
	if workerSecurityContext != nil {
		stsBuilder.WithSecurityContext(workerSecurityContext)
	}
	if workerContainerSecurityContext != nil {
		stsBuilder.WithContainerSecurityContext(workerContainerSecurityContext)
	}
	// Set update strategy if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.UpdateStrategy != "" {
		stsBuilder.WithUpdateStrategy(appsv1.StatefulSetUpdateStrategyType(cluster.Spec.Manager.Workers.UpdateStrategy))
	}
	// Set termination grace period (default + user override)
	workerTerminationGracePeriod := constants.DefaultManagerTerminationGracePeriod
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.TerminationGracePeriodSeconds != nil {
		workerTerminationGracePeriod = *cluster.Spec.Manager.Workers.TerminationGracePeriodSeconds
	}
	stsBuilder.WithTerminationGracePeriodSeconds(&workerTerminationGracePeriod)

	// Set ServiceAccount name if configured
	if workerSAName != "" {
		stsBuilder.WithServiceAccountName(workerSAName)
	}
	// Set image pull policy if configured
	if workerImagePullPolicy != "" {
		stsBuilder.WithImagePullPolicy(workerImagePullPolicy)
	}

	// Mount rule ConfigMaps if RuleReconciler is configured
	var ruleHash string
	if r.RuleReconciler != nil {
		ruleConfigMaps, hash, err := r.RuleReconciler.GetRuleConfigMapsForCluster(ctx, cluster.Name, cluster.Namespace)
		if err != nil {
			log.Error(err, "Failed to get rule ConfigMaps for cluster, continuing without rules")
		} else if len(ruleConfigMaps) > 0 {
			stsBuilder.WithRuleConfigMaps(convertRuleConfigMaps(ruleConfigMaps))
			stsBuilder.WithRuleHash(hash)
			ruleHash = hash
			log.V(1).Info("Mounting rule ConfigMaps to workers", "count", len(ruleConfigMaps), "hash", utils.ShortHash(hash))
		}
	}

	// Mount decoder ConfigMaps if DecoderReconciler is configured
	var decoderHash string
	if r.DecoderReconciler != nil {
		decoderConfigMaps, hash, err := r.DecoderReconciler.GetDecoderConfigMapsForCluster(ctx, cluster.Name, cluster.Namespace)
		if err != nil {
			log.Error(err, "Failed to get decoder ConfigMaps for cluster, continuing without decoders")
		} else if len(decoderConfigMaps) > 0 {
			stsBuilder.WithDecoderConfigMaps(convertDecoderConfigMaps(decoderConfigMaps))
			stsBuilder.WithDecoderHash(hash)
			decoderHash = hash
			log.V(1).Info("Mounting decoder ConfigMaps to workers", "count", len(decoderConfigMaps), "hash", utils.ShortHash(hash))
		}
	}

	// Mount integration script ConfigMaps if IntegrationReconciler is configured
	var integrationHash string
	if r.IntegrationReconciler != nil {
		integrationConfigMaps, hash, err := r.IntegrationReconciler.GetIntegrationConfigMapsForCluster(ctx, cluster.Name, cluster.Namespace, config.NodeTypeWorker)
		if err != nil {
			log.Error(err, "Failed to get integration ConfigMaps for cluster, continuing without integrations")
		} else if len(integrationConfigMaps) > 0 {
			stsBuilder.WithIntegrationConfigMaps(convertIntegrationConfigMaps(integrationConfigMaps))
			stsBuilder.WithIntegrationHash(hash)
			integrationHash = hash
			log.V(1).Info("Mounting integration ConfigMaps to workers", "count", len(integrationConfigMaps), "hash", utils.ShortHash(hash))
		}
	}

	// Mount agent group file ConfigMaps if AgentGroupReconciler is configured
	var agentGroupFilesHash string
	if r.AgentGroupReconciler != nil {
		agentGroupFiles, hash, err := r.AgentGroupReconciler.GetAgentGroupFilesForCluster(ctx, cluster.Name, cluster.Namespace)
		if err != nil {
			log.Error(err, "Failed to get agent group files for cluster, continuing without group files")
		} else if len(agentGroupFiles) > 0 {
			stsBuilder.WithAgentGroupFiles(convertAgentGroupFiles(agentGroupFiles))
			stsBuilder.WithAgentGroupFilesHash(hash)
			agentGroupFilesHash = hash
			log.V(1).Info("Mounting agent group file ConfigMaps to workers", "count", len(agentGroupFiles), "hash", utils.ShortHash(hash))
		}
	}

	// Mount CDB list ConfigMaps if CDBListReconciler is configured
	var cdbListHash string
	if r.CDBListReconciler != nil {
		cdbListInfos, hash, err := r.CDBListReconciler.GetCDBListConfigMapsForCluster(ctx, cluster.Name, cluster.Namespace)
		if err != nil {
			log.Error(err, "Failed to get CDB list ConfigMaps for cluster, continuing without CDB lists")
		} else if len(cdbListInfos) > 0 {
			stsBuilder.WithCDBListConfigMaps(convertCDBListConfigMaps(cdbListInfos))
			stsBuilder.WithCDBListInitFetches(convertCDBListInitFetches(cdbListInfos))
			stsBuilder.WithCDBListHash(hash)
			cdbListHash = hash
			log.V(1).Info("Mounting CDB list content to workers", "count", len(cdbListInfos), "hash", utils.ShortHash(hash))
		}
	}

	// Mount active response script ConfigMaps if ActiveResponseReconciler is configured
	var activeResponseHash string
	if r.ActiveResponseReconciler != nil {
		arConfigMaps, hash, err := r.ActiveResponseReconciler.GetActiveResponseConfigMapsForCluster(ctx, cluster.Name, cluster.Namespace, config.NodeTypeWorker)
		if err != nil {
			log.Error(err, "Failed to get active response ConfigMaps for cluster, continuing without active responses")
		} else if len(arConfigMaps) > 0 {
			stsBuilder.WithActiveResponseConfigMaps(convertActiveResponseConfigMaps(arConfigMaps))
			stsBuilder.WithActiveResponseHash(hash)
			activeResponseHash = hash
			log.V(1).Info("Mounting active response ConfigMaps to workers", "count", len(arConfigMaps), "hash", utils.ShortHash(hash))
		}
	}

	sts := stsBuilder.Build()

	// Hash the rendered pod template so non-CR template drift still rolls out.
	tmplHash, hashErr := patch.StampPodTemplateHash(&sts.Spec.Template, constants.AnnotationPodTemplateHash)
	if hashErr != nil {
		return nil, fmt.Errorf("failed to compute worker pod template hash: %w", hashErr)
	}

	if err := controllerutil.SetControllerReference(cluster, sts, r.Scheme); err != nil {
		return nil, fmt.Errorf("failed to set controller reference for worker statefulset: %w", err)
	}

	found := &appsv1.StatefulSet{}
	err = r.Get(ctx, types.NamespacedName{Name: sts.Name, Namespace: sts.Namespace}, found)
	if err != nil && errors.IsNotFound(err) {
		// Reverse-migrate + delete any orphaned per-path PVCs before (re)creating (see the
		// master branch for details). Runs per worker ordinal.
		if done, merr := r.reconcileReverseMigration(ctx, cluster, sts.Name, vctNameSet(sts)); merr != nil {
			return nil, merr
		} else if !done {
			return &utils.PendingRollout{
				Component: "manager-worker",
				Namespace: sts.Namespace,
				Name:      sts.Name,
				Type:      utils.RolloutTypeStatefulSet,
				StartTime: time.Now(),
				Reason:    "reverse-migration",
			}, nil
		}
		log.Info("Creating Worker StatefulSet", "name", sts.Name, "replicas", replicas, "certHash", utils.ShortHash(certHash), "configHash", utils.ShortHash(configHash), "specHash", utils.ShortHash(specHash), "ruleHash", utils.ShortHash(ruleHash), "decoderHash", utils.ShortHash(decoderHash), "agentGroupFilesHash", utils.ShortHash(agentGroupFilesHash), "integrationHash", utils.ShortHash(integrationHash))
		// Pods left by an interrupted selector migration keep running without a controller:
		// relabel them so the new StatefulSet adopts them instead of colliding on their names.
		if err := utils.AdoptOrphanedStatefulSetPods(ctx, r.Client, sts, ""); err != nil {
			return nil, err
		}
		if err := r.Create(ctx, sts); err != nil {
			return nil, fmt.Errorf("failed to create worker statefulset: %w", err)
		}
		return &utils.PendingRollout{
			Component: "manager-worker",
			Namespace: sts.Namespace,
			Name:      sts.Name,
			Type:      utils.RolloutTypeStatefulSet,
			StartTime: time.Now(),
			Reason:    "initial-creation",
		}, nil
	} else if err != nil {
		return nil, fmt.Errorf("failed to get worker statefulset: %w", err)
	}

	// The selector is immutable: move the StatefulSet to the new one without stopping its
	// pods (orphan delete + relabel); the next reconcile recreates it from the NotFound path.
	if migrating, merr := utils.MigrateStatefulSetSelector(ctx, r.Client, r.Recorder, sts, found); merr != nil {
		return nil, merr
	} else if migrating {
		return &utils.PendingRollout{
			Component: "manager-worker",
			Namespace: sts.Namespace,
			Name:      sts.Name,
			Type:      utils.RolloutTypeStatefulSet,
			StartTime: time.Now(),
			Reason:    "selector-migration",
		}, nil
	}

	// Check if recreation is needed due to immutable field changes (SecurityContext, PodManagementPolicy)
	needsRecreation, recreationReason := patch.NeedsStatefulSetRecreation(found, sts)
	if needsRecreation {
		log.Info("Worker StatefulSet requires recreation due to immutable field change",
			"name", sts.Name,
			"reason", recreationReason)

		// Foreground delete, then let the next reconcile's NotFound path recreate it (avoids
		// an AlreadyExists race). PVCs are not owned by the StatefulSet, so they are preserved
		// and re-adopted by the recreated StatefulSet.
		propagation := metav1.DeletePropagationForeground
		if err := r.Delete(ctx, found, &client.DeleteOptions{PropagationPolicy: &propagation}); err != nil && !errors.IsNotFound(err) {
			return nil, fmt.Errorf("failed to delete worker statefulset for recreation: %w", err)
		}

		return &utils.PendingRollout{
			Component: "manager-worker",
			Namespace: sts.Namespace,
			Name:      sts.Name,
			Type:      utils.RolloutTypeStatefulSet,
			StartTime: time.Now(),
			Reason:    "recreation-" + recreationReason,
		}, nil
	}

	// Check if update is needed (any hash changed: cert, config, spec, rule, or decoder)
	existingCertHash := ""
	existingConfigHash := ""
	existingSpecHash := ""
	existingRuleHash := ""
	existingDecoderHash := ""
	existingAgentGroupFilesHash := ""
	existingIntegrationHash := ""
	existingCDBListHash := ""
	existingActiveResponseHash := ""
	if found.Spec.Template.Annotations != nil {
		existingCertHash = found.Spec.Template.Annotations[constants.AnnotationCertHash]
		existingConfigHash = found.Spec.Template.Annotations[constants.AnnotationConfigHash]
		existingRuleHash = found.Spec.Template.Annotations[constants.AnnotationRuleHash]
		existingDecoderHash = found.Spec.Template.Annotations[constants.AnnotationDecoderHash]
		existingAgentGroupFilesHash = found.Spec.Template.Annotations[constants.AnnotationAgentGroupFilesHash]
		existingIntegrationHash = found.Spec.Template.Annotations[constants.AnnotationIntegrationHash]
		existingCDBListHash = found.Spec.Template.Annotations[constants.AnnotationCDBListHash]
		existingActiveResponseHash = found.Spec.Template.Annotations[constants.AnnotationActiveResponseHash]
	}
	if found.Annotations != nil {
		existingSpecHash = found.Annotations[constants.AnnotationSpecHash]
	}

	needsUpdate := false
	var updateReason string

	if certHash != "" && certHash != existingCertHash {
		needsUpdate = true
		updateReason = "certificate-change"
		log.Info("Worker StatefulSet needs update due to certificate hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingCertHash),
			"newHash", utils.ShortHash(certHash))
	}
	if configHash != "" && configHash != existingConfigHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+config-change"
		} else {
			updateReason = "config-change"
		}
		log.Info("Worker StatefulSet needs update due to config hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingConfigHash),
			"newHash", utils.ShortHash(configHash))

		// Record config hash change metric
		metrics.RecordConfigHashChange(cluster.Name, cluster.Namespace, "worker")
		metrics.RecordPatchDetection(cluster.Name, cluster.Namespace, "worker", "config-change")
	}
	if specHash != "" && specHash != existingSpecHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+spec-change"
		} else {
			updateReason = "spec-change"
		}
		log.Info("Worker StatefulSet needs update due to spec hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingSpecHash),
			"newHash", utils.ShortHash(specHash))

		// Record spec hash change metric
		metrics.RecordSpecHashChange(cluster.Name, cluster.Namespace, "worker")
		metrics.RecordPatchDetection(cluster.Name, cluster.Namespace, "worker", "spec-change")
	}
	if patch.PodTemplateHashChanged(&found.Spec.Template, tmplHash, constants.AnnotationPodTemplateHash) {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+pod-template-change"
		} else {
			updateReason = "pod-template-change"
		}
		log.Info("Worker StatefulSet needs update due to pod template change", "name", sts.Name)
	}
	if !apiequality.Semantic.DeepEqual(found.Spec.Template.Spec.Tolerations, sts.Spec.Template.Spec.Tolerations) {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+tolerations-change"
		} else {
			updateReason = "tolerations-change"
		}
		log.Info("Worker StatefulSet needs update due to tolerations change", "name", sts.Name)
	}
	if !apiequality.Semantic.DeepEqual(found.Spec.Template.Spec.Affinity, sts.Spec.Template.Spec.Affinity) {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+affinity-change"
		} else {
			updateReason = "affinity-change"
		}
		log.Info("Worker StatefulSet needs update due to affinity change", "name", sts.Name)
	}
	if ruleHash != existingRuleHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+rule-change"
		} else {
			updateReason = "rule-change"
		}
		log.Info("Worker StatefulSet needs update due to rule hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingRuleHash),
			"newHash", utils.ShortHash(ruleHash))
	}
	if decoderHash != existingDecoderHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+decoder-change"
		} else {
			updateReason = "decoder-change"
		}
		log.Info("Worker StatefulSet needs update due to decoder hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingDecoderHash),
			"newHash", utils.ShortHash(decoderHash))
	}
	if agentGroupFilesHash != existingAgentGroupFilesHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+agentgroup-files-change"
		} else {
			updateReason = "agentgroup-files-change"
		}
		log.Info("Worker StatefulSet needs update due to agent group files hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingAgentGroupFilesHash),
			"newHash", utils.ShortHash(agentGroupFilesHash))
	}
	if integrationHash != existingIntegrationHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+integration-change"
		} else {
			updateReason = "integration-change"
		}
		log.Info("Worker StatefulSet needs update due to integration hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingIntegrationHash),
			"newHash", utils.ShortHash(integrationHash))
	}
	if cdbListHash != existingCDBListHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+cdblist-change"
		} else {
			updateReason = "cdblist-change"
		}
		log.Info("Worker StatefulSet needs update due to CDB list hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingCDBListHash),
			"newHash", utils.ShortHash(cdbListHash))
	}
	if activeResponseHash != existingActiveResponseHash {
		needsUpdate = true
		if updateReason != "" {
			updateReason += "+activeresponse-change"
		} else {
			updateReason = "activeresponse-change"
		}
		log.Info("Worker StatefulSet needs update due to active response hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingActiveResponseHash),
			"newHash", utils.ShortHash(activeResponseHash))
	}

	if needsUpdate {
		if err := r.updateStatefulSetWithRetry(ctx, sts); err != nil {
			recreated, recErr := utils.RecreateStatefulSetOnError(ctx, r.Client, r.Recorder, sts, found, err)
			if recErr != nil {
				return nil, fmt.Errorf("failed to update worker statefulset: %w", recErr)
			}
			if !recreated {
				return nil, fmt.Errorf("failed to update worker statefulset: %w", err)
			}
			// Workload deleted for recreation; emit event and requeue
			if r.Recorder != nil {
				r.Recorder.Event(cluster, corev1.EventTypeWarning, constants.EventReasonWorkloadRecreating,
					fmt.Sprintf("Deleted StatefulSet %s/%s due to immutable field change; re-creation on next reconciliation", sts.Namespace, sts.Name))
			}
			return nil, fmt.Errorf("statefulset %s/%s deleted for immutable field recreation", sts.Namespace, sts.Name)
		}
		return &utils.PendingRollout{
			Component: "manager-worker",
			Namespace: sts.Namespace,
			Name:      sts.Name,
			Type:      utils.RolloutTypeStatefulSet,
			StartTime: time.Now(),
			Reason:    updateReason,
		}, nil
	}

	return nil, nil
}

// resolveIndexerCredentials resolves indexer credentials from secret
// It first checks for custom credentials in cluster.Spec.Indexer.Credentials
// If not specified, it falls back to the default auto-generated secret: <cluster>-indexer-credentials
func (r *ClusterReconciler) resolveIndexerCredentials(ctx context.Context, cluster *wazuhv1.WazuhCluster) (string, string) {
	log := logf.FromContext(ctx)
	indexerUsername := ""
	indexerPassword := ""

	// Check if custom credentials secret is specified in the CRD
	if cluster.Spec.Indexer != nil && cluster.Spec.Indexer.Credentials != nil && cluster.Spec.Indexer.Credentials.SecretName != "" {
		usernameKey := "username"
		if cluster.Spec.Indexer.Credentials.UsernameKey != "" {
			usernameKey = cluster.Spec.Indexer.Credentials.UsernameKey
		}
		username, err := r.resolveSecretKey(ctx, cluster.Namespace, cluster.Spec.Indexer.Credentials.SecretName, usernameKey)
		if err != nil {
			log.Error(err, "Failed to resolve indexer username from secret", "secret", cluster.Spec.Indexer.Credentials.SecretName)
		} else {
			indexerUsername = username
		}

		passwordKey := "password"
		if cluster.Spec.Indexer.Credentials.PasswordKey != "" {
			passwordKey = cluster.Spec.Indexer.Credentials.PasswordKey
		}
		password, err := r.resolveSecretKey(ctx, cluster.Namespace, cluster.Spec.Indexer.Credentials.SecretName, passwordKey)
		if err != nil {
			log.Error(err, "Failed to resolve indexer password from secret", "secret", cluster.Spec.Indexer.Credentials.SecretName)
		} else {
			indexerPassword = password
		}
	} else {
		// Fall back to the default auto-generated indexer credentials secret
		defaultSecretName := fmt.Sprintf("%s-indexer-credentials", cluster.Name)
		username, err := r.resolveSecretKey(ctx, cluster.Namespace, defaultSecretName, constants.SecretKeyAdminUsername)
		if err != nil {
			log.V(1).Info("Default indexer credentials secret not found, will use defaults", "secret", defaultSecretName)
		} else {
			indexerUsername = username
		}

		password, err := r.resolveSecretKey(ctx, cluster.Namespace, defaultSecretName, constants.SecretKeyAdminPassword)
		if err != nil {
			log.V(1).Info("Default indexer credentials password not found in secret", "secret", defaultSecretName)
		} else {
			indexerPassword = password
		}
	}

	return indexerUsername, indexerPassword
}

// reconcileMasterWithCertHash reconciles the master manager node with certificate hash for pod restart
func (r *ClusterReconciler) reconcileMasterWithCertHash(ctx context.Context, cluster *wazuhv1.WazuhCluster, certHash string) error {
	log := logf.FromContext(ctx)

	extraConfig := ""
	var extraVolumes []corev1.Volume
	var extraVolumeMounts []corev1.VolumeMount
	var extraInitContainers []corev1.Container
	var extraContainers []corev1.Container
	if cluster.Spec.Manager != nil {
		extraConfig = cluster.Spec.Manager.Master.ExtraConfig
		extraVolumes = cluster.Spec.Manager.Master.ExtraVolumes
		extraVolumeMounts = cluster.Spec.Manager.Master.ExtraVolumeMounts
		extraInitContainers = cluster.Spec.Manager.Master.ExtraInitContainers
		extraContainers = cluster.Spec.Manager.Master.ExtraContainers
	}

	extraVolumes, extraVolumeMounts = r.injectAuthdPasswordSecretMount(cluster, extraVolumes, extraVolumeMounts)

	// Build ConfigMap
	configBuilder := configmaps.NewManagerConfigMapBuilder(cluster.Name, cluster.Namespace, "master")

	// Generate ossec.conf
	ossecConf, err := r.buildMasterOSSECConfig(ctx, cluster, extraConfig)
	if err != nil {
		return fmt.Errorf("failed to build ossec.conf: %w", err)
	}
	configBuilder.WithOSSECConfig(ossecConf)

	// Add local_internal_options.conf if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.LocalInternalOptions != "" {
		configBuilder.WithExtraConfig(constants.ConfigMapKeyLocalInternalOptions, cluster.Spec.Manager.Master.LocalInternalOptions)
	}

	// Generate filebeat.yml with correct indexer host and credentials
	indexerService := fmt.Sprintf("%s-indexer", cluster.Name)
	sslVerificationMode := "full"
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.FilebeatSSLVerificationMode != "" {
		sslVerificationMode = cluster.Spec.Manager.FilebeatSSLVerificationMode
	}

	// Resolve indexer credentials from secret
	indexerUsername := ""
	indexerPassword := ""
	if cluster.Spec.Indexer != nil && cluster.Spec.Indexer.Credentials != nil && cluster.Spec.Indexer.Credentials.SecretName != "" {
		// Resolve username
		usernameKey := "username"
		if cluster.Spec.Indexer.Credentials.UsernameKey != "" {
			usernameKey = cluster.Spec.Indexer.Credentials.UsernameKey
		}
		username, err := r.resolveSecretKey(ctx, cluster.Namespace, cluster.Spec.Indexer.Credentials.SecretName, usernameKey)
		if err != nil {
			log.Error(err, "Failed to resolve indexer username from secret", "secret", cluster.Spec.Indexer.Credentials.SecretName)
		} else {
			indexerUsername = username
		}

		// Resolve password
		passwordKey := "password"
		if cluster.Spec.Indexer.Credentials.PasswordKey != "" {
			passwordKey = cluster.Spec.Indexer.Credentials.PasswordKey
		}
		password, err := r.resolveSecretKey(ctx, cluster.Namespace, cluster.Spec.Indexer.Credentials.SecretName, passwordKey)
		if err != nil {
			log.Error(err, "Failed to resolve indexer password from secret", "secret", cluster.Spec.Indexer.Credentials.SecretName)
		} else {
			indexerPassword = password
		}
	}

	filebeatConf, err := config.BuildFilebeatConfigWithCredentials(
		cluster.Name,
		cluster.Namespace,
		indexerService,
		sslVerificationMode,
		indexerUsername,
		indexerPassword,
	)
	if err != nil {
		return fmt.Errorf("failed to build filebeat.yml: %w", err)
	}
	configBuilder.WithFilebeatConfig(filebeatConf)

	// Generate wazuh-template.json for filebeat index template
	templateBuilder := config.NewFilebeatTemplateBuilder()
	filebeatTemplate, err := templateBuilder.Build()
	if err != nil {
		return fmt.Errorf("failed to build wazuh-template.json: %w", err)
	}
	configBuilder.WithFilebeatTemplate(filebeatTemplate)

	configMap := configBuilder.Build()
	if err := controllerutil.SetControllerReference(cluster, configMap, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for master configmap: %w", err)
	}

	if err := r.createOrUpdate(ctx, configMap); err != nil {
		return fmt.Errorf("failed to reconcile master configmap: %w", err)
	}

	configHash := patch.ComputeConfigHash(configMap.Data)

	// Build Service
	serviceBuilder := services.NewManagerServiceBuilder(cluster.Name, cluster.Namespace, "master")
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.Service != nil {
		applyManagerServiceSpec(serviceBuilder, cluster.Spec.Manager.Master.Service)
	}
	// Expose the Wazuh exporter metrics port (named "metrics") so the
	// ManagerServiceMonitor can scrape the sidecar; no-op when disabled.
	serviceBuilder.WithMetricsPort(monitoring.GetExporterMetricsPort(cluster))
	service := serviceBuilder.Build()
	if err := controllerutil.SetControllerReference(cluster, service, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for master service: %w", err)
	}

	if err := r.createOrUpdate(ctx, service); err != nil {
		return fmt.Errorf("failed to reconcile master service: %w", err)
	}

	// Build Headless Service
	headlessService := serviceBuilder.BuildHeadless()
	if err := controllerutil.SetControllerReference(cluster, headlessService, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for master headless service: %w", err)
	}

	if err := r.createOrUpdate(ctx, headlessService); err != nil {
		return fmt.Errorf("failed to reconcile master headless service: %w", err)
	}

	// Build StatefulSet
	stsBuilder := deployments.NewManagerStatefulSetBuilder(cluster.Name, cluster.Namespace, "master")
	if cluster.Spec.Version != "" {
		stsBuilder.WithVersion(cluster.Spec.Version)
	}
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.Resources != nil {
		stsBuilder.WithResources(cluster.Spec.Manager.Master.Resources)
	}
	if len(extraVolumes) > 0 {
		stsBuilder.WithVolumes(extraVolumes)
	}
	if len(extraVolumeMounts) > 0 {
		stsBuilder.WithVolumeMounts(extraVolumeMounts)
	}
	if len(extraInitContainers) > 0 {
		stsBuilder.WithExtraInitContainers(extraInitContainers)
	}
	if len(extraContainers) > 0 {
		stsBuilder.WithExtraContainers(extraContainers)
	}
	if cluster.Spec.Manager != nil {
		if len(cluster.Spec.Manager.Master.Env) > 0 {
			stsBuilder.WithEnv(cluster.Spec.Manager.Master.Env)
		}
		if len(cluster.Spec.Manager.Master.EnvFrom) > 0 {
			stsBuilder.WithEnvFrom(cluster.Spec.Manager.Master.EnvFrom)
		}
		if len(cluster.Spec.Manager.Master.Annotations) > 0 {
			stsBuilder.WithAnnotations(cluster.Spec.Manager.Master.Annotations)
		}
		if len(cluster.Spec.Manager.Master.PodAnnotations) > 0 {
			stsBuilder.WithPodAnnotations(cluster.Spec.Manager.Master.PodAnnotations)
		}
	}
	// Set cert hash for pod restart on cert renewal
	if certHash != "" {
		stsBuilder.WithCertHash(certHash)
	}
	if configHash != "" {
		stsBuilder.WithConfigHash(configHash)
	}
	// Set cluster reference for monitoring sidecar
	stsBuilder.WithCluster(cluster)
	// Set custom image if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Image != nil {
		resolved := cluster.Spec.Manager.Image.ResolveImage(constants.DefaultWazuhManagerImage, cluster.Spec.Version)
		if resolved != "" {
			stsBuilder.WithImage(resolved)
		}
	}
	// Set security contexts if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.SecurityContext != nil {
		stsBuilder.WithSecurityContext(cluster.Spec.Manager.Master.SecurityContext)
	}
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.ContainerSecurityContext != nil {
		stsBuilder.WithContainerSecurityContext(cluster.Spec.Manager.Master.ContainerSecurityContext)
	}
	// Set update strategy if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.UpdateStrategy != "" {
		stsBuilder.WithUpdateStrategy(appsv1.StatefulSetUpdateStrategyType(cluster.Spec.Manager.Master.UpdateStrategy))
	}
	// Set termination grace period (default + user override)
	legacyMasterTerminationGracePeriod := constants.DefaultManagerTerminationGracePeriod
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Master.TerminationGracePeriodSeconds != nil {
		legacyMasterTerminationGracePeriod = *cluster.Spec.Manager.Master.TerminationGracePeriodSeconds
	}
	stsBuilder.WithTerminationGracePeriodSeconds(&legacyMasterTerminationGracePeriod)

	specHash, err := patch.ComputeManagerMasterSpecHashFull(patch.ManagerMasterSpecInput{
		Version:                       cluster.Spec.Version,
		Resources:                     cluster.Spec.Manager.Master.Resources,
		StorageSize:                   cluster.Spec.Manager.Master.StorageSize,
		Image:                         "",
		NodeSelector:                  cluster.Spec.Manager.Master.NodeSelector,
		Tolerations:                   cluster.Spec.Manager.Master.Tolerations,
		Affinity:                      cluster.Spec.Manager.Master.Affinity,
		ExtraVolumes:                  extraVolumes,
		ExtraVolumeMounts:             extraVolumeMounts,
		ExtraInitContainers:           extraInitContainers,
		ExtraContainers:               extraContainers,
		ExtraConfig:                   extraConfig,
		Env:                           cluster.Spec.Manager.Master.Env,
		EnvFrom:                       cluster.Spec.Manager.Master.EnvFrom,
		Annotations:                   cluster.Spec.Manager.Master.Annotations,
		PodAnnotations:                cluster.Spec.Manager.Master.PodAnnotations,
		WazuhExporter:                 toWazuhExporterHashInput(cluster),
		SecurityContext:               cluster.Spec.Manager.Master.SecurityContext,
		ContainerSecurityContext:      cluster.Spec.Manager.Master.ContainerSecurityContext,
		TerminationGracePeriodSeconds: cluster.Spec.Manager.Master.TerminationGracePeriodSeconds,
		ImagePullPolicy:               legacyManagerImagePullPolicy(cluster),
	})
	if err != nil {
		log.Error(err, "Failed to compute master spec hash, continuing without spec hash")
		specHash = ""
	}
	if specHash != "" {
		stsBuilder.WithSpecHash(specHash)
	}
	if policy := legacyManagerImagePullPolicy(cluster); policy != "" {
		stsBuilder.WithImagePullPolicy(policy)
	}

	sts := stsBuilder.Build()

	// Hash the rendered pod template so non-CR template drift still rolls out.
	tmplHash, hashErr := patch.StampPodTemplateHash(&sts.Spec.Template, constants.AnnotationPodTemplateHash)
	if hashErr != nil {
		return fmt.Errorf("failed to compute master pod template hash: %w", hashErr)
	}

	if err := controllerutil.SetControllerReference(cluster, sts, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for master statefulset: %w", err)
	}

	found := &appsv1.StatefulSet{}
	err = r.Get(ctx, types.NamespacedName{Name: sts.Name, Namespace: sts.Namespace}, found)
	if err != nil && errors.IsNotFound(err) {
		log.Info("Creating Master StatefulSet", "name", sts.Name, "certHash", utils.ShortHash(certHash))
		// Pods left by an interrupted selector migration keep running without a controller:
		// relabel them so the new StatefulSet adopts them instead of colliding on their names.
		if err := utils.AdoptOrphanedStatefulSetPods(ctx, r.Client, sts, ""); err != nil {
			return err
		}
		if err := r.Create(ctx, sts); err != nil {
			return fmt.Errorf("failed to create master statefulset: %w", err)
		}
		return nil
	} else if err != nil {
		return fmt.Errorf("failed to get master statefulset: %w", err)
	}

	// The selector is immutable: see reconcileMasterNonBlocking.
	if migrating, merr := utils.MigrateStatefulSetSelector(ctx, r.Client, r.Recorder, sts, found); merr != nil || migrating {
		return merr
	}

	// Check if update is needed (cert hash changed)
	existingCertHash := ""
	existingConfigHash := ""
	existingSpecHash := ""
	if found.Spec.Template.Annotations != nil {
		existingCertHash = found.Spec.Template.Annotations[constants.AnnotationCertHash]
		existingConfigHash = found.Spec.Template.Annotations[constants.AnnotationConfigHash]
	}
	if found.Annotations != nil {
		existingSpecHash = found.Annotations[constants.AnnotationSpecHash]
	}

	// Update if cert hash changed (including from empty to non-empty)
	needsUpdate := false
	if certHash != existingCertHash {
		if certHash != "" {
			log.Info("Updating Master StatefulSet due to certificate hash change",
				"name", sts.Name,
				"oldHash", utils.ShortHash(existingCertHash),
				"newHash", utils.ShortHash(certHash))
			needsUpdate = true
		}
	}
	if configHash != "" && configHash != existingConfigHash {
		log.Info("Updating Master StatefulSet due to config hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingConfigHash),
			"newHash", utils.ShortHash(configHash))
		metrics.RecordConfigHashChange(cluster.Name, cluster.Namespace, "master")
		metrics.RecordPatchDetection(cluster.Name, cluster.Namespace, "master", "config-change")
		needsUpdate = true
	}
	if specHash != "" && specHash != existingSpecHash {
		log.Info("Updating Master StatefulSet due to spec hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingSpecHash),
			"newHash", utils.ShortHash(specHash))
		metrics.RecordSpecHashChange(cluster.Name, cluster.Namespace, "master")
		metrics.RecordPatchDetection(cluster.Name, cluster.Namespace, "master", "spec-change")
		needsUpdate = true
	}
	if patch.PodTemplateHashChanged(&found.Spec.Template, tmplHash, constants.AnnotationPodTemplateHash) {
		log.Info("Updating Master StatefulSet due to pod template change", "name", sts.Name)
		needsUpdate = true
	}
	if utils.HashMap(sts.Annotations) != utils.HashMap(found.Annotations) {
		log.Info("Updating Master StatefulSet due to annotation change", "name", sts.Name)
		needsUpdate = true
	}
	if utils.HashMap(sts.Spec.Template.Annotations) != utils.HashMap(found.Spec.Template.Annotations) {
		log.Info("Updating Master StatefulSet due to pod annotation change", "name", sts.Name)
		needsUpdate = true
	}

	if needsUpdate {
		if err := r.updateStatefulSetWithRetry(ctx, sts); err != nil {
			recreated, recErr := utils.RecreateStatefulSetOnError(ctx, r.Client, r.Recorder, sts, found, err)
			if recErr != nil {
				return fmt.Errorf("failed to update master statefulset: %w", recErr)
			}
			if !recreated {
				return fmt.Errorf("failed to update master statefulset: %w", err)
			}
			// Workload deleted for recreation; emit event and requeue
			if r.Recorder != nil {
				r.Recorder.Event(cluster, corev1.EventTypeWarning, constants.EventReasonWorkloadRecreating,
					fmt.Sprintf("Deleted StatefulSet %s/%s due to immutable field change; re-creation on next reconciliation", sts.Namespace, sts.Name))
			}
			return fmt.Errorf("statefulset %s/%s deleted for immutable field recreation", sts.Namespace, sts.Name)
		}

		// Wait for the StatefulSet to be ready after update (graceful rollout)
		// This ensures new pods are healthy before the reconcile completes
		log.Info("Waiting for Master StatefulSet to be ready after certificate renewal",
			"name", sts.Name,
			"timeout", utils.DefaultRolloutTimeout)

		waiter := utils.NewRolloutWaiter(r.Client)
		result := waiter.WaitForStatefulSetReadyWithResult(ctx, sts.Namespace, sts.Name)
		if result.TimedOut {
			log.Error(result.Error, "Timeout waiting for Master StatefulSet to be ready",
				"name", sts.Name,
				"timeout", utils.DefaultRolloutTimeout)
			// Don't fail the reconcile on timeout - the StatefulSet strategy ensures
			// OrderedReady policy, so old pods are kept until new ones are ready
			return nil
		}
		if result.Error != nil {
			return fmt.Errorf("error waiting for master statefulset to be ready: %w", result.Error)
		}

		log.Info("Master StatefulSet is ready after certificate renewal", "name", sts.Name)
	}

	return nil
}

// reconcileWorkersWithCertHash reconciles the worker manager nodes with certificate hash for pod restart
func (r *ClusterReconciler) reconcileWorkersWithCertHash(ctx context.Context, cluster *wazuhv1.WazuhCluster, certHash string) error {
	log := logf.FromContext(ctx)

	extraConfig := ""
	var extraVolumes []corev1.Volume
	var extraVolumeMounts []corev1.VolumeMount
	var extraInitContainers []corev1.Container
	var extraContainers []corev1.Container
	if cluster.Spec.Manager != nil {
		extraConfig = cluster.Spec.Manager.Workers.ExtraConfig
		extraVolumes = cluster.Spec.Manager.Workers.ExtraVolumes
		extraVolumeMounts = cluster.Spec.Manager.Workers.ExtraVolumeMounts
		extraInitContainers = cluster.Spec.Manager.Workers.ExtraInitContainers
		extraContainers = cluster.Spec.Manager.Workers.ExtraContainers
	}

	extraVolumes, extraVolumeMounts = r.injectAuthdPasswordSecretMount(cluster, extraVolumes, extraVolumeMounts)

	// Build ConfigMap
	configBuilder := configmaps.NewManagerConfigMapBuilder(cluster.Name, cluster.Namespace, "worker")

	// Build ossec.conf for workers - master service name is computed from cluster name
	ossecConf, err := r.buildWorkerOSSECConfig(ctx, cluster, extraConfig)
	if err != nil {
		return fmt.Errorf("failed to build worker ossec.conf: %w", err)
	}
	configBuilder.WithOSSECConfig(ossecConf)

	// Add local_internal_options.conf if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.LocalInternalOptions != "" {
		configBuilder.WithExtraConfig(constants.ConfigMapKeyLocalInternalOptions, cluster.Spec.Manager.Workers.LocalInternalOptions)
	}

	// Generate filebeat.yml with correct indexer host and credentials
	indexerService := fmt.Sprintf("%s-indexer", cluster.Name)
	sslVerificationMode := "full"
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.FilebeatSSLVerificationMode != "" {
		sslVerificationMode = cluster.Spec.Manager.FilebeatSSLVerificationMode
	}

	// Resolve indexer credentials from secret
	indexerUsername := ""
	indexerPassword := ""
	if cluster.Spec.Indexer != nil && cluster.Spec.Indexer.Credentials != nil && cluster.Spec.Indexer.Credentials.SecretName != "" {
		// Resolve username
		usernameKey := "username"
		if cluster.Spec.Indexer.Credentials.UsernameKey != "" {
			usernameKey = cluster.Spec.Indexer.Credentials.UsernameKey
		}
		username, err := r.resolveSecretKey(ctx, cluster.Namespace, cluster.Spec.Indexer.Credentials.SecretName, usernameKey)
		if err != nil {
			log.Error(err, "Failed to resolve indexer username from secret", "secret", cluster.Spec.Indexer.Credentials.SecretName)
		} else {
			indexerUsername = username
		}

		// Resolve password
		passwordKey := "password"
		if cluster.Spec.Indexer.Credentials.PasswordKey != "" {
			passwordKey = cluster.Spec.Indexer.Credentials.PasswordKey
		}
		password, err := r.resolveSecretKey(ctx, cluster.Namespace, cluster.Spec.Indexer.Credentials.SecretName, passwordKey)
		if err != nil {
			log.Error(err, "Failed to resolve indexer password from secret", "secret", cluster.Spec.Indexer.Credentials.SecretName)
		} else {
			indexerPassword = password
		}
	}

	filebeatConf, err := config.BuildFilebeatConfigWithCredentials(
		cluster.Name,
		cluster.Namespace,
		indexerService,
		sslVerificationMode,
		indexerUsername,
		indexerPassword,
	)
	if err != nil {
		return fmt.Errorf("failed to build filebeat.yml: %w", err)
	}
	configBuilder.WithFilebeatConfig(filebeatConf)

	// Generate wazuh-template.json for filebeat index template
	templateBuilder := config.NewFilebeatTemplateBuilder()
	filebeatTemplate, err := templateBuilder.Build()
	if err != nil {
		return fmt.Errorf("failed to build wazuh-template.json: %w", err)
	}
	configBuilder.WithFilebeatTemplate(filebeatTemplate)

	configMap := configBuilder.Build()
	if err := controllerutil.SetControllerReference(cluster, configMap, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for worker configmap: %w", err)
	}

	if err := r.createOrUpdate(ctx, configMap); err != nil {
		return fmt.Errorf("failed to reconcile worker configmap: %w", err)
	}

	configHash := patch.ComputeConfigHash(configMap.Data)

	// Build Service
	serviceBuilder := services.NewWorkerServiceBuilder(cluster.Name, cluster.Namespace)
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.Service != nil {
		applyWorkerServiceSpec(serviceBuilder, cluster.Spec.Manager.Workers.Service)
	}
	service := serviceBuilder.Build()
	if err := controllerutil.SetControllerReference(cluster, service, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for worker service: %w", err)
	}

	if err := r.createOrUpdate(ctx, service); err != nil {
		return fmt.Errorf("failed to reconcile worker service: %w", err)
	}

	// Build Headless Service for StatefulSet
	headlessService := serviceBuilder.BuildHeadless()
	if err := controllerutil.SetControllerReference(cluster, headlessService, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for worker headless service: %w", err)
	}

	if err := r.createOrUpdate(ctx, headlessService); err != nil {
		return fmt.Errorf("failed to reconcile worker headless service: %w", err)
	}

	// Build StatefulSet
	stsBuilder := deployments.NewWorkerStatefulSetBuilder(cluster.Name, cluster.Namespace)
	if cluster.Spec.Version != "" {
		stsBuilder.WithVersion(cluster.Spec.Version)
	}
	// Always set replicas from spec (including 0 for no workers)
	var workerReplicas2 int32
	if cluster.Spec.Manager != nil {
		workerReplicas2 = cluster.Spec.Manager.Workers.GetReplicas()
		if cluster.Spec.Manager.Workers.Resources != nil {
			stsBuilder.WithResources(cluster.Spec.Manager.Workers.Resources)
		}
		if len(extraVolumes) > 0 {
			stsBuilder.WithVolumes(extraVolumes)
		}
		if len(extraVolumeMounts) > 0 {
			stsBuilder.WithVolumeMounts(extraVolumeMounts)
		}
		if len(extraInitContainers) > 0 {
			stsBuilder.WithExtraInitContainers(extraInitContainers)
		}
		if len(extraContainers) > 0 {
			stsBuilder.WithExtraContainers(extraContainers)
		}
		if len(cluster.Spec.Manager.Workers.Env) > 0 {
			stsBuilder.WithEnv(cluster.Spec.Manager.Workers.Env)
		}
		if len(cluster.Spec.Manager.Workers.EnvFrom) > 0 {
			stsBuilder.WithEnvFrom(cluster.Spec.Manager.Workers.EnvFrom)
		}
		if len(cluster.Spec.Manager.Workers.Annotations) > 0 {
			stsBuilder.WithAnnotations(cluster.Spec.Manager.Workers.Annotations)
		}
		if len(cluster.Spec.Manager.Workers.PodAnnotations) > 0 {
			stsBuilder.WithPodAnnotations(cluster.Spec.Manager.Workers.PodAnnotations)
		}
	}
	stsBuilder.WithReplicas(workerReplicas2)
	// Set cert hash for pod restart on cert renewal
	if certHash != "" {
		stsBuilder.WithCertHash(certHash)
	}
	if configHash != "" {
		stsBuilder.WithConfigHash(configHash)
	}
	// Set custom image if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Image != nil {
		resolved := cluster.Spec.Manager.Image.ResolveImage(constants.DefaultWazuhManagerImage, cluster.Spec.Version)
		if resolved != "" {
			stsBuilder.WithImage(resolved)
		}
	}
	// Set security contexts if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.SecurityContext != nil {
		stsBuilder.WithSecurityContext(cluster.Spec.Manager.Workers.SecurityContext)
	}
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.ContainerSecurityContext != nil {
		stsBuilder.WithContainerSecurityContext(cluster.Spec.Manager.Workers.ContainerSecurityContext)
	}
	// Set update strategy if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.UpdateStrategy != "" {
		stsBuilder.WithUpdateStrategy(appsv1.StatefulSetUpdateStrategyType(cluster.Spec.Manager.Workers.UpdateStrategy))
	}
	// Set image pull policy if configured
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Image != nil && cluster.Spec.Manager.Image.PullPolicy != "" {
		stsBuilder.WithImagePullPolicy(cluster.Spec.Manager.Image.PullPolicy)
	}
	// Set termination grace period (default + user override)
	legacyWorkerTerminationGracePeriod := constants.DefaultManagerTerminationGracePeriod
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.TerminationGracePeriodSeconds != nil {
		legacyWorkerTerminationGracePeriod = *cluster.Spec.Manager.Workers.TerminationGracePeriodSeconds
	}
	stsBuilder.WithTerminationGracePeriodSeconds(&legacyWorkerTerminationGracePeriod)

	specHash, err := patch.ComputeManagerWorkersSpecHashFull(patch.ManagerWorkersSpecInput{
		Replicas:                      workerReplicas2,
		Version:                       cluster.Spec.Version,
		Resources:                     cluster.Spec.Manager.Workers.Resources,
		StorageSize:                   cluster.Spec.Manager.Workers.StorageSize,
		Image:                         "",
		NodeSelector:                  cluster.Spec.Manager.Workers.NodeSelector,
		Tolerations:                   cluster.Spec.Manager.Workers.Tolerations,
		Affinity:                      cluster.Spec.Manager.Workers.Affinity,
		ExtraVolumes:                  extraVolumes,
		ExtraVolumeMounts:             extraVolumeMounts,
		ExtraInitContainers:           extraInitContainers,
		ExtraContainers:               extraContainers,
		ExtraConfig:                   extraConfig,
		Env:                           cluster.Spec.Manager.Workers.Env,
		EnvFrom:                       cluster.Spec.Manager.Workers.EnvFrom,
		Annotations:                   cluster.Spec.Manager.Workers.Annotations,
		PodAnnotations:                cluster.Spec.Manager.Workers.PodAnnotations,
		SecurityContext:               cluster.Spec.Manager.Workers.SecurityContext,
		ContainerSecurityContext:      cluster.Spec.Manager.Workers.ContainerSecurityContext,
		TerminationGracePeriodSeconds: cluster.Spec.Manager.Workers.TerminationGracePeriodSeconds,
		ImagePullPolicy:               legacyManagerImagePullPolicy(cluster),
	})
	if err != nil {
		log.Error(err, "Failed to compute worker spec hash, continuing without spec hash")
		specHash = ""
	}
	if specHash != "" {
		stsBuilder.WithSpecHash(specHash)
	}
	if policy := legacyManagerImagePullPolicy(cluster); policy != "" {
		stsBuilder.WithImagePullPolicy(policy)
	}

	sts := stsBuilder.Build()

	// Hash the rendered pod template so non-CR template drift still rolls out.
	tmplHash, hashErr := patch.StampPodTemplateHash(&sts.Spec.Template, constants.AnnotationPodTemplateHash)
	if hashErr != nil {
		return fmt.Errorf("failed to compute worker pod template hash: %w", hashErr)
	}

	if err := controllerutil.SetControllerReference(cluster, sts, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for worker statefulset: %w", err)
	}

	found := &appsv1.StatefulSet{}
	err = r.Get(ctx, types.NamespacedName{Name: sts.Name, Namespace: sts.Namespace}, found)
	if err != nil && errors.IsNotFound(err) {
		log.Info("Creating Worker StatefulSet", "name", sts.Name, "replicas", workerReplicas2, "certHash", utils.ShortHash(certHash))
		// Pods left by an interrupted selector migration keep running without a controller:
		// relabel them so the new StatefulSet adopts them instead of colliding on their names.
		if err := utils.AdoptOrphanedStatefulSetPods(ctx, r.Client, sts, ""); err != nil {
			return err
		}
		if err := r.Create(ctx, sts); err != nil {
			return fmt.Errorf("failed to create worker statefulset: %w", err)
		}
		return nil
	} else if err != nil {
		return fmt.Errorf("failed to get worker statefulset: %w", err)
	}

	// The selector is immutable: see reconcileWorkersNonBlocking.
	if migrating, merr := utils.MigrateStatefulSetSelector(ctx, r.Client, r.Recorder, sts, found); merr != nil || migrating {
		return merr
	}

	// Check if update is needed (cert hash changed or replicas changed)
	existingCertHash := ""
	existingConfigHash := ""
	existingSpecHash := ""
	if found.Spec.Template.Annotations != nil {
		existingCertHash = found.Spec.Template.Annotations[constants.AnnotationCertHash]
		existingConfigHash = found.Spec.Template.Annotations[constants.AnnotationConfigHash]
	}
	if found.Annotations != nil {
		existingSpecHash = found.Annotations[constants.AnnotationSpecHash]
	}

	// Update if cert hash changed (including from empty to non-empty)
	needsUpdate := false
	certHashChanged := false
	if certHash != existingCertHash {
		if certHash != "" {
			log.Info("Updating Worker StatefulSet due to certificate hash change",
				"name", sts.Name,
				"oldHash", utils.ShortHash(existingCertHash),
				"newHash", utils.ShortHash(certHash))
			needsUpdate = true
			certHashChanged = true
		}
	}

	// Check if replicas changed
	if found.Spec.Replicas != nil && *found.Spec.Replicas != workerReplicas2 {
		log.Info("Updating Worker StatefulSet due to replica count change",
			"name", sts.Name,
			"oldReplicas", *found.Spec.Replicas,
			"newReplicas", workerReplicas2)
		direction := "up"
		if workerReplicas2 < *found.Spec.Replicas {
			direction = "down"
		}
		metrics.RecordScaleOperation(cluster.Name, cluster.Namespace, "worker", direction)
		needsUpdate = true
	}
	if configHash != "" && configHash != existingConfigHash {
		log.Info("Updating Worker StatefulSet due to config hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingConfigHash),
			"newHash", utils.ShortHash(configHash))
		metrics.RecordConfigHashChange(cluster.Name, cluster.Namespace, "worker")
		metrics.RecordPatchDetection(cluster.Name, cluster.Namespace, "worker", "config-change")
		needsUpdate = true
	}
	if specHash != "" && specHash != existingSpecHash {
		log.Info("Updating Worker StatefulSet due to spec hash change",
			"name", sts.Name,
			"oldHash", utils.ShortHash(existingSpecHash),
			"newHash", utils.ShortHash(specHash))
		metrics.RecordSpecHashChange(cluster.Name, cluster.Namespace, "worker")
		metrics.RecordPatchDetection(cluster.Name, cluster.Namespace, "worker", "spec-change")
		needsUpdate = true
	}
	if patch.PodTemplateHashChanged(&found.Spec.Template, tmplHash, constants.AnnotationPodTemplateHash) {
		log.Info("Updating Worker StatefulSet due to pod template change", "name", sts.Name)
		needsUpdate = true
	}
	if utils.HashMap(sts.Annotations) != utils.HashMap(found.Annotations) {
		log.Info("Updating Worker StatefulSet due to annotation change", "name", sts.Name)
		needsUpdate = true
	}
	if utils.HashMap(sts.Spec.Template.Annotations) != utils.HashMap(found.Spec.Template.Annotations) {
		log.Info("Updating Worker StatefulSet due to pod annotation change", "name", sts.Name)
		needsUpdate = true
	}

	if needsUpdate {
		if err := r.updateStatefulSetWithRetry(ctx, sts); err != nil {
			recreated, recErr := utils.RecreateStatefulSetOnError(ctx, r.Client, r.Recorder, sts, found, err)
			if recErr != nil {
				return fmt.Errorf("failed to update worker statefulset: %w", recErr)
			}
			if !recreated {
				return fmt.Errorf("failed to update worker statefulset: %w", err)
			}
			// Workload deleted for recreation; emit event and requeue
			if r.Recorder != nil {
				r.Recorder.Event(cluster, corev1.EventTypeWarning, constants.EventReasonWorkloadRecreating,
					fmt.Sprintf("Deleted StatefulSet %s/%s due to immutable field change; re-creation on next reconciliation", sts.Namespace, sts.Name))
			}
			return fmt.Errorf("statefulset %s/%s deleted for immutable field recreation", sts.Namespace, sts.Name)
		}

		// Only wait for rollout on cert hash changes (pod restart required)
		// Replica changes don't need rollout wait - Kubernetes handles scaling
		if certHashChanged {
			log.Info("Waiting for Worker StatefulSet to be ready after certificate renewal",
				"name", sts.Name,
				"timeout", utils.DefaultRolloutTimeout)

			waiter := utils.NewRolloutWaiter(r.Client)
			result := waiter.WaitForStatefulSetReadyWithResult(ctx, sts.Namespace, sts.Name)
			if result.TimedOut {
				log.Error(result.Error, "Timeout waiting for Worker StatefulSet to be ready",
					"name", sts.Name,
					"timeout", utils.DefaultRolloutTimeout)
				// Don't fail the reconcile on timeout - the StatefulSet strategy ensures
				// OrderedReady policy, so old pods are kept until new ones are ready
				return nil
			}
			if result.Error != nil {
				return fmt.Errorf("error waiting for worker statefulset to be ready: %w", result.Error)
			}

			log.Info("Worker StatefulSet is ready after certificate renewal", "name", sts.Name)
		}
	}

	return nil
}

// GetManagerStatus gets the manager status
func (r *ClusterReconciler) GetManagerStatus(ctx context.Context, cluster *wazuhv1.WazuhCluster) (*wazuhv1.ComponentStatus, error) {
	// Get master status
	masterSts := &appsv1.StatefulSet{}
	masterName := fmt.Sprintf("%s-manager-master", cluster.Name)
	if err := r.Get(ctx, types.NamespacedName{Name: masterName, Namespace: cluster.Namespace}, masterSts); err != nil {
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}

	// Get worker status
	workerSts := &appsv1.StatefulSet{}
	workerName := fmt.Sprintf("%s-manager-worker", cluster.Name)
	workerReady := int32(0)
	workerTotal := int32(0)
	if err := r.Get(ctx, types.NamespacedName{Name: workerName, Namespace: cluster.Namespace}, workerSts); err == nil {
		workerReady = workerSts.Status.ReadyReplicas
		workerTotal = workerSts.Status.Replicas
	}

	// Get desired replicas from the spec
	desiredReplicas := int32(0)
	if cluster.Spec.Manager != nil {
		desiredReplicas = cluster.Spec.Manager.GetTotalReplicas()
	}

	return &wazuhv1.ComponentStatus{
		Replicas:        masterSts.Status.Replicas + workerTotal,
		ReadyReplicas:   masterSts.Status.ReadyReplicas + workerReady,
		DesiredReplicas: desiredReplicas,
		Phase:           getStatefulSetPhase(masterSts),
	}, nil
}

// createOrUpdate creates or updates a resource with retry on conflict
func (r *ClusterReconciler) createOrUpdate(ctx context.Context, obj client.Object) error {
	log := logf.FromContext(ctx)

	return utils.RetryOnConflict(ctx, func() error {
		key := types.NamespacedName{
			Name:      obj.GetName(),
			Namespace: obj.GetNamespace(),
		}

		existing, ok := obj.DeepCopyObject().(client.Object)
		if !ok {
			return fmt.Errorf("failed to deep copy object")
		}

		err := r.Get(ctx, key, existing)
		if err != nil && errors.IsNotFound(err) {
			log.Info("Creating resource", "kind", obj.GetObjectKind().GroupVersionKind().Kind, "name", obj.GetName())
			createErr := r.Create(ctx, obj)
			if errors.IsAlreadyExists(createErr) {
				return createErr // Will trigger retry which will find and update
			}
			return createErr
		} else if err != nil {
			return err
		}

		// Preserve immutable/server-assigned fields for Services and skip no-op updates
		if svc, ok := obj.(*corev1.Service); ok {
			if existingSvc, ok := existing.(*corev1.Service); ok {
				preserveServiceDefaults(svc, existingSvc)
				// Skip update if spec, labels, and annotations haven't changed
				if apiequality.Semantic.DeepEqual(svc.Spec, existingSvc.Spec) &&
					mapsEqual(svc.Labels, existingSvc.Labels) &&
					mapsEqual(svc.Annotations, existingSvc.Annotations) {
					return nil
				}
			}
		}

		// Skip no-op updates for ConfigMaps
		if cm, ok := obj.(*corev1.ConfigMap); ok {
			if existingCM, ok := existing.(*corev1.ConfigMap); ok {
				if mapsEqual(cm.Data, existingCM.Data) &&
					mapsEqual(cm.Labels, existingCM.Labels) &&
					mapsEqual(cm.Annotations, existingCM.Annotations) {
					return nil
				}
			}
		}

		// Skip no-op updates for Secrets
		if sec, ok := obj.(*corev1.Secret); ok {
			if existingSec, ok := existing.(*corev1.Secret); ok {
				if mapsEqualBytes(sec.Data, existingSec.Data) &&
					mapsEqual(sec.Labels, existingSec.Labels) &&
					mapsEqual(sec.Annotations, existingSec.Annotations) {
					return nil
				}
			}
		}

		// Skip no-op updates for ServiceAccounts
		if sa, ok := obj.(*corev1.ServiceAccount); ok {
			if existingSA, ok := existing.(*corev1.ServiceAccount); ok {
				if mapsEqual(sa.Labels, existingSA.Labels) &&
					mapsEqual(sa.Annotations, existingSA.Annotations) {
					return nil
				}
			}
		}

		log.V(1).Info("Updating resource", "kind", obj.GetObjectKind().GroupVersionKind().Kind, "name", obj.GetName())
		obj.SetResourceVersion(existing.GetResourceVersion())
		return r.Update(ctx, obj)
	})
}

// updateStatefulSetWithRetry updates a StatefulSet with retry-on-conflict.
// It merges mutable fields from desired into the current server object rather than
// doing a full PUT replacement, which avoids issues with server-defaulted immutable
// fields (e.g. VolumeClaimTemplates) causing silent update failures.
func (r *ClusterReconciler) updateStatefulSetWithRetry(ctx context.Context, desired *appsv1.StatefulSet) error {
	return utils.RetryOnConflict(ctx, func() error {
		current := &appsv1.StatefulSet{}
		if err := r.Get(ctx, types.NamespacedName{Name: desired.Name, Namespace: desired.Namespace}, current); err != nil {
			return err
		}
		patch.MergeStatefulSetUpdate(current, desired)
		return r.Update(ctx, current)
	})
}

// getStatefulSetPhase returns the phase of a StatefulSet
func getStatefulSetPhase(sts *appsv1.StatefulSet) wazuhv1.ComponentStatusPhase {
	if sts.Status.ReadyReplicas == 0 {
		return wazuhv1.ComponentStatusPhaseStarting
	}
	if sts.Status.ReadyReplicas < sts.Status.Replicas {
		return wazuhv1.ComponentStatusPhaseDegraded
	}
	if sts.Status.UpdatedReplicas < sts.Status.Replicas {
		return wazuhv1.ComponentStatusPhaseScaling
	}
	return wazuhv1.ComponentStatusPhaseReady
}

// resolveSecretKey reads a key from a secret
func (r *ClusterReconciler) resolveSecretKey(ctx context.Context, namespace, secretName, key string) (string, error) {
	secret := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{Name: secretName, Namespace: namespace}, secret); err != nil {
		return "", fmt.Errorf("failed to get secret %s: %w", secretName, err)
	}
	value, ok := secret.Data[key]
	if !ok {
		return "", fmt.Errorf("key %s not found in secret %s", key, secretName)
	}
	return string(value), nil
}

// resolveManagerConfig resolves effective manager config from spec, including
// backwards-compatible authd secret resolution.
func (r *ClusterReconciler) resolveManagerConfig(ctx context.Context, cluster *wazuhv1.WazuhCluster) (config.WazuhConfigSections, string) {
	var spec *wazuhv1.WazuhConfigSpec
	if cluster.Spec.Manager != nil {
		spec = cluster.Spec.Manager.Config
	}

	sections := config.WazuhConfigFromSpec(spec)
	if sections.Auth == nil {
		sections.Auth = config.DefaultAuthConfig()
	}

	// Backward-compatibility: honor legacy manager.authdPasswordSecretRef if auth.passwordSecretRef is not set.
	if sections.Auth.PasswordSecretRef == nil && cluster.Spec.Manager != nil && cluster.Spec.Manager.AuthdPasswordSecretRef != nil {
		key := cluster.Spec.Manager.AuthdPasswordSecretRef.Key
		if key == "" {
			key = defaultAuthdSecretKey(cluster.Spec.Manager.AuthdPasswordSecretRef.Name)
		}
		sections.Auth.PasswordSecretRef = &config.SecretKeyReference{
			Name: cluster.Spec.Manager.AuthdPasswordSecretRef.Name,
			Key:  key,
		}
		sections.Auth.UsePassword = true
	}

	authdPassword := r.resolveAuthdPassword(ctx, cluster, sections.Auth)
	return sections, authdPassword
}

// withCDBListEntries injects <list> entries for every WazuhCDBList applied to the
// cluster into the ruleset configuration, so the manager loads the mounted CDB lists.
// User-specified lists (manager.config.ruleset.lists) are preserved and de-duplicated.
func (r *ClusterReconciler) withCDBListEntries(ctx context.Context, cluster *wazuhv1.WazuhCluster, rulesetCfg *config.RulesetConfig) *config.RulesetConfig {
	if r.CDBListReconciler == nil {
		return rulesetCfg
	}
	names, err := r.CDBListReconciler.GetCDBListNamesForCluster(ctx, cluster.Name, cluster.Namespace)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Failed to resolve CDB list entries for ossec.conf, continuing without them")
		return rulesetCfg
	}
	if len(names) == 0 {
		return rulesetCfg
	}
	if rulesetCfg == nil {
		rulesetCfg = config.DefaultRulesetConfig()
	}
	existing := make(map[string]struct{}, len(rulesetCfg.Lists))
	for _, l := range rulesetCfg.Lists {
		existing[l] = struct{}{}
	}
	for _, n := range names {
		if _, ok := existing[n]; !ok {
			rulesetCfg.Lists = append(rulesetCfg.Lists, n)
			existing[n] = struct{}{}
		}
	}
	return rulesetCfg
}

// withStockRulesetLists declares the CDB lists of the stock Wazuh ossec.conf (see
// config.StockRulesetLists) unless manager.config.ruleset.lists is set, which replaces them.
func withStockRulesetLists(wazuhVersion string, rulesetCfg *config.RulesetConfig) *config.RulesetConfig {
	if rulesetCfg == nil {
		rulesetCfg = config.DefaultRulesetConfig()
	}
	if len(rulesetCfg.Lists) == 0 {
		rulesetCfg.Lists = config.StockRulesetLists(wazuhVersion)
	}
	return rulesetCfg
}

// buildMasterOSSECConfig builds ossec.conf for manager master, honoring manager.config and authd secret refs.
func (r *ClusterReconciler) buildMasterOSSECConfig(ctx context.Context, cluster *wazuhv1.WazuhCluster, extraConfig string) (string, error) {
	sections, authdPassword := r.resolveManagerConfig(ctx, cluster)

	extraConfig = r.appendIntegrationBlocks(ctx, cluster, extraConfig, config.NodeTypeMaster)
	extraConfig = r.appendActiveResponseBlocks(ctx, cluster, extraConfig, config.NodeTypeMaster)
	sections.Ruleset = withStockRulesetLists(cluster.Spec.Version, sections.Ruleset)
	sections.Ruleset = r.withCDBListEntries(ctx, cluster, sections.Ruleset)

	ossecConfig := config.DefaultOSSECConfig(cluster.Name, cluster.Name+"-manager-master")
	ossecConfig.Namespace = cluster.Namespace
	ossecConfig.ExtraConfig = extraConfig
	ossecConfig.Global = sections.Global
	ossecConfig.Alerts = sections.Alerts
	ossecConfig.Logging = sections.Logging
	ossecConfig.Remote = sections.Remote
	ossecConfig.Auth = sections.Auth
	ossecConfig.Ruleset = sections.Ruleset
	ossecConfig.AuthdPassword = authdPassword

	return config.NewOSSECConfigBuilder(ossecConfig).Build()
}

// buildWorkerOSSECConfig builds ossec.conf for manager workers, honoring manager.config and authd secret refs.
func (r *ClusterReconciler) buildWorkerOSSECConfig(ctx context.Context, cluster *wazuhv1.WazuhCluster, extraConfig string) (string, error) {
	sections, authdPassword := r.resolveManagerConfig(ctx, cluster)

	extraConfig = r.appendIntegrationBlocks(ctx, cluster, extraConfig, config.NodeTypeWorker)
	extraConfig = r.appendActiveResponseBlocks(ctx, cluster, extraConfig, config.NodeTypeWorker)
	sections.Ruleset = withStockRulesetLists(cluster.Spec.Version, sections.Ruleset)
	sections.Ruleset = r.withCDBListEntries(ctx, cluster, sections.Ruleset)

	ossecConfig := config.DefaultOSSECConfig(cluster.Name, cluster.Name+"-manager-worker")
	ossecConfig.NodeType = config.NodeTypeWorker
	ossecConfig.Namespace = cluster.Namespace
	ossecConfig.MasterAddress = config.GetMasterServiceAddress(cluster.Name, cluster.Namespace)
	ossecConfig.MasterPort = int(constants.PortManagerCluster)
	ossecConfig.ExtraConfig = extraConfig
	ossecConfig.Global = sections.Global
	ossecConfig.Alerts = sections.Alerts
	ossecConfig.Logging = sections.Logging
	ossecConfig.Remote = sections.Remote
	ossecConfig.Auth = sections.Auth
	ossecConfig.Ruleset = sections.Ruleset
	ossecConfig.AuthdPassword = authdPassword

	return config.NewOSSECConfigBuilder(ossecConfig).Build()
}

// resolveAuthdPassword resolves authd password from configured secret.
func (r *ClusterReconciler) resolveAuthdPassword(ctx context.Context, cluster *wazuhv1.WazuhCluster, authCfg *config.AuthConfig) string {
	if authCfg == nil || !authCfg.UsePassword || authCfg.PasswordSecretRef == nil {
		return ""
	}

	log := logf.FromContext(ctx)
	key := authCfg.PasswordSecretRef.Key
	if key == "" {
		key = defaultAuthdSecretKey(authCfg.PasswordSecretRef.Name)
	}

	password, err := r.resolveSecretKey(ctx, cluster.Namespace, authCfg.PasswordSecretRef.Name, key)
	if err != nil {
		// Fallback between common key conventions.
		fallbackKey := "password"
		if key == "password" {
			fallbackKey = "authd.pass"
		}
		if fallbackPassword, fallbackErr := r.resolveSecretKey(ctx, cluster.Namespace, authCfg.PasswordSecretRef.Name, fallbackKey); fallbackErr == nil {
			log.V(1).Info("Resolved authd password with fallback key", "secret", authCfg.PasswordSecretRef.Name, "key", fallbackKey)
			return fallbackPassword
		}
		log.Error(err, "Failed to resolve authd password from secret", "secret", authCfg.PasswordSecretRef.Name, "key", key)
		return ""
	}

	return password
}

func (r *ClusterReconciler) authdPasswordSecretRef(cluster *wazuhv1.WazuhCluster) (string, string, bool) {
	if cluster == nil || cluster.Spec.Manager == nil {
		return "", "", false
	}

	authCfg := config.WazuhConfigFromSpec(cluster.Spec.Manager.Config).Auth
	if authCfg == nil {
		authCfg = config.DefaultAuthConfig()
	}

	// Backward-compatibility: honor legacy manager.authdPasswordSecretRef.
	if authCfg.PasswordSecretRef == nil && cluster.Spec.Manager.AuthdPasswordSecretRef != nil {
		key := cluster.Spec.Manager.AuthdPasswordSecretRef.Key
		if key == "" {
			key = defaultAuthdSecretKey(cluster.Spec.Manager.AuthdPasswordSecretRef.Name)
		}
		authCfg.PasswordSecretRef = &config.SecretKeyReference{
			Name: cluster.Spec.Manager.AuthdPasswordSecretRef.Name,
			Key:  key,
		}
		authCfg.UsePassword = true
	}

	if !authCfg.UsePassword || authCfg.PasswordSecretRef == nil || authCfg.PasswordSecretRef.Name == "" {
		return "", "", false
	}

	key := authCfg.PasswordSecretRef.Key
	if key == "" {
		key = defaultAuthdSecretKey(authCfg.PasswordSecretRef.Name)
	}
	return authCfg.PasswordSecretRef.Name, key, true
}

func defaultAuthdSecretKey(secretName string) string {
	if strings.HasSuffix(secretName, "-authd-pass") {
		return "authd.pass"
	}
	return "password"
}

func (r *ClusterReconciler) injectAuthdPasswordSecretMount(
	cluster *wazuhv1.WazuhCluster,
	volumes []corev1.Volume,
	mounts []corev1.VolumeMount,
) ([]corev1.Volume, []corev1.VolumeMount) {
	secretName, secretKey, ok := r.authdPasswordSecretRef(cluster)
	if !ok {
		return volumes, mounts
	}

	const volumeName = "wazuh-authd-password"
	const keyPath = "authd.pass"
	const mountPath = "/var/ossec/etc/authd.pass"

	// Prevent duplicates if user already provided a custom mount/volume.
	for _, v := range volumes {
		if v.Name == volumeName {
			return volumes, mounts
		}
	}
	for _, m := range mounts {
		if m.MountPath == mountPath || (m.Name == volumeName && m.SubPath == keyPath) {
			return volumes, mounts
		}
	}

	volumes = append(volumes, corev1.Volume{
		Name: volumeName,
		VolumeSource: corev1.VolumeSource{
			Secret: &corev1.SecretVolumeSource{
				SecretName: secretName,
				Items: []corev1.KeyToPath{
					{Key: secretKey, Path: keyPath},
				},
			},
		},
	})

	mounts = append(mounts, corev1.VolumeMount{
		Name:      volumeName,
		MountPath: mountPath,
		SubPath:   keyPath,
		ReadOnly:  true,
	})

	return volumes, mounts
}

// ensureClusterKeySecret ensures the cluster key secret exists
func (r *ClusterReconciler) ensureClusterKeySecret(ctx context.Context, cluster *wazuhv1.WazuhCluster) error {
	log := logf.FromContext(ctx)

	secretName := fmt.Sprintf("%s-cluster-key", cluster.Name)
	found := &corev1.Secret{}
	err := r.Get(ctx, types.NamespacedName{Name: secretName, Namespace: cluster.Namespace}, found)

	if err != nil && errors.IsNotFound(err) {
		// Create cluster key secret
		clusterKeyBuilder := secrets.NewClusterKeySecretBuilder(cluster.Name, cluster.Namespace)
		clusterKey, err := config.GenerateClusterKey()
		if err != nil {
			return fmt.Errorf("failed to generate cluster key: %w", err)
		}
		clusterKeySecret := clusterKeyBuilder.WithClusterKey(clusterKey).Build()

		if err := controllerutil.SetControllerReference(cluster, clusterKeySecret, r.Scheme); err != nil {
			return fmt.Errorf("failed to set controller reference for cluster key secret: %w", err)
		}

		log.Info("Creating cluster key secret", "name", clusterKeySecret.Name)
		if err := r.Create(ctx, clusterKeySecret); err != nil {
			return fmt.Errorf("failed to create cluster key secret: %w", err)
		}
		return nil
	} else if err != nil {
		return fmt.Errorf("failed to get cluster key secret: %w", err)
	}

	return nil
}

// ensureAPICredentialsSecret ensures the API credentials secret exists when monitoring is enabled
// This secret is required by the Wazuh Manager (API_USERNAME/API_PASSWORD env vars)
// and optionally by the Wazuh Prometheus exporter sidecar
// It also validates that the password meets Wazuh's security requirements
func (r *ClusterReconciler) ensureAPICredentialsSecret(ctx context.Context, cluster *wazuhv1.WazuhCluster) error {
	log := logf.FromContext(ctx)

	// Check if user provided a custom API credentials secret
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.APICredentials != nil && cluster.Spec.Manager.APICredentials.GetSecretName() != "" {
		// User-provided secret - validate password meets Wazuh requirements
		userSecretName := cluster.Spec.Manager.APICredentials.GetSecretName()
		passwordKey := cluster.Spec.Manager.APICredentials.PasswordKey
		if passwordKey == "" {
			passwordKey = "password" // default key
		}

		userSecret := &corev1.Secret{}
		err := r.Get(ctx, types.NamespacedName{Name: userSecretName, Namespace: cluster.Namespace}, userSecret)
		if err != nil {
			if errors.IsNotFound(err) {
				return fmt.Errorf("API credentials secret '%s' not found. Please create it with username and password keys", userSecretName)
			}
			return fmt.Errorf("failed to get API credentials secret '%s': %w", userSecretName, err)
		}

		password := string(userSecret.Data[passwordKey])
		if password == "" {
			return fmt.Errorf("API credentials secret '%s' does not contain password key '%s'", userSecretName, passwordKey)
		}

		// Validate password meets Wazuh security requirements
		if err := validation.ValidateWazuhPassword(password); err != nil {
			log.Error(err, "API credentials password does not meet Wazuh security requirements",
				"secret", userSecretName,
				"requirements", validation.FormatPasswordRequirements())
			return fmt.Errorf("API credentials secret '%s' contains an insecure password: %w. %s",
				userSecretName, err, validation.FormatPasswordRequirements())
		}
		log.V(1).Info("User-provided API credentials password validated successfully", "secret", userSecretName)
		return nil
	}

	// No user-provided secret - use auto-generated secret
	secretName := fmt.Sprintf("%s-api-credentials", cluster.Name)
	found := &corev1.Secret{}
	err := r.Get(ctx, types.NamespacedName{Name: secretName, Namespace: cluster.Namespace}, found)
	if errors.IsNotFound(err) {
		// Create API credentials secret with generated password
		// Password is generated with special characters required by Wazuh API
		generatedPassword, err := utils.GenerateWazuhAPIPassword(20)
		if err != nil {
			return fmt.Errorf("failed to generate Wazuh API password: %w", err)
		}
		apiCredentialsBuilder := secrets.NewAPICredentialsSecretBuilder(cluster.Name, cluster.Namespace)
		apiCredentialsBuilder.WithCredentials(constants.DefaultWazuhAPIUsername, generatedPassword)
		if cluster.Spec.Version != "" {
			apiCredentialsBuilder.WithVersion(cluster.Spec.Version)
		}
		apiCredentialsSecret := apiCredentialsBuilder.Build()

		if err := controllerutil.SetControllerReference(cluster, apiCredentialsSecret, r.Scheme); err != nil {
			return fmt.Errorf("failed to set controller reference for API credentials secret: %w", err)
		}

		log.Info("Creating API credentials secret for Wazuh exporter", "name", apiCredentialsSecret.Name)
		if err := r.Create(ctx, apiCredentialsSecret); err != nil {
			return fmt.Errorf("failed to create API credentials secret: %w", err)
		}
		return nil
	} else if err != nil {
		return fmt.Errorf("failed to get API credentials secret: %w", err)
	}

	// Secret exists - validate that the password meets Wazuh security requirements
	// This prevents deployment failures due to Wazuh Error 5007 (Insecure user password)
	password := string(found.Data[constants.SecretKeyAPIPassword])

	if password != "" {
		if err := validation.ValidateWazuhPassword(password); err != nil {
			log.Error(err, "API credentials password does not meet Wazuh security requirements",
				"secret", secretName,
				"requirements", validation.FormatPasswordRequirements())
			return fmt.Errorf("API credentials secret '%s' contains an insecure password: %w. %s",
				secretName, err, validation.FormatPasswordRequirements())
		}
		log.V(1).Info("API credentials password validated successfully", "secret", secretName)
	}

	return nil
}

// ReconcileLogRotation reconciles log rotation CronJob and RBAC resources
// Creates or updates the CronJob, ServiceAccount, Role, and RoleBinding when log rotation is enabled
// Deletes all log rotation resources when disabled
func (r *ClusterReconciler) ReconcileLogRotation(ctx context.Context, cluster *wazuhv1.WazuhCluster) (err error) {
	ctx, span := telemetry.Tracer().Start(ctx, "ClusterReconciler.ReconcileLogRotation",
		telemetry.WithAttributes(
			attribute.String("resource.name", cluster.Name),
			attribute.String("resource.namespace", cluster.Namespace),
		))
	defer span.End()
	defer func() {
		if err != nil {
			telemetry.RecordError(span, err)
		}
	}()

	log := logf.FromContext(ctx)

	// Check if log rotation is enabled
	if cluster.Spec.Manager == nil || cluster.Spec.Manager.LogRotation == nil || !cluster.Spec.Manager.LogRotation.Enabled {
		// Log rotation is disabled - clean up any existing resources
		return r.cleanupLogRotationResources(ctx, cluster)
	}

	log.Info("Reconciling log rotation resources")

	// Build the CronJob builder with configuration from spec
	builder := cronjobs.NewLogRotationCronJobBuilder(cluster.Name, cluster.Namespace)

	// Apply configuration from spec
	logRotation := cluster.Spec.Manager.LogRotation
	builder.WithSchedule(logRotation.Schedule)
	if logRotation.RetentionDays != nil {
		builder.WithRetentionDays(*logRotation.RetentionDays)
	}
	if logRotation.MaxFileSizeMB != nil {
		builder.WithMaxFileSizeMB(*logRotation.MaxFileSizeMB)
	}
	builder.WithCombinationMode(logRotation.CombinationMode)
	builder.WithPaths(logRotation.Paths)
	builder.WithImage(logRotation.Image)
	if cluster.Spec.Version != "" {
		builder.WithVersion(cluster.Spec.Version)
	}

	// Reconcile ServiceAccount
	sa := builder.BuildServiceAccount()
	if err := controllerutil.SetControllerReference(cluster, sa, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for log rotation service account: %w", err)
	}
	if err := r.createOrUpdate(ctx, sa); err != nil {
		return fmt.Errorf("failed to reconcile log rotation service account: %w", err)
	}

	// Reconcile Role
	role := builder.BuildRole()
	if err := controllerutil.SetControllerReference(cluster, role, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for log rotation role: %w", err)
	}
	if err := r.createOrUpdateRole(ctx, role); err != nil {
		return fmt.Errorf("failed to reconcile log rotation role: %w", err)
	}

	// Reconcile RoleBinding
	roleBinding := builder.BuildRoleBinding()
	if err := controllerutil.SetControllerReference(cluster, roleBinding, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for log rotation role binding: %w", err)
	}
	if err := r.createOrUpdateRoleBinding(ctx, roleBinding); err != nil {
		return fmt.Errorf("failed to reconcile log rotation role binding: %w", err)
	}

	// Reconcile CronJob
	cronJob := builder.Build()
	if err := controllerutil.SetControllerReference(cluster, cronJob, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for log rotation cronjob: %w", err)
	}
	if err := r.createOrUpdateCronJob(ctx, cronJob); err != nil {
		return fmt.Errorf("failed to reconcile log rotation cronjob: %w", err)
	}

	log.Info("Log rotation resources reconciled successfully")
	return nil
}

// cleanupLogRotationResources removes all log rotation resources when feature is disabled
func (r *ClusterReconciler) cleanupLogRotationResources(ctx context.Context, cluster *wazuhv1.WazuhCluster) error {
	log := logf.FromContext(ctx)

	builder := cronjobs.NewLogRotationCronJobBuilder(cluster.Name, cluster.Namespace)
	cronJobName, saName, roleName, roleBindingName := builder.GetResourceNames()

	// Delete CronJob if exists
	cronJob := &batchv1.CronJob{}
	if err := r.Get(ctx, types.NamespacedName{Name: cronJobName, Namespace: cluster.Namespace}, cronJob); err == nil {
		log.Info("Deleting log rotation CronJob", "name", cronJobName)
		if err := r.Delete(ctx, cronJob); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("failed to delete log rotation cronjob: %w", err)
		}
	}

	// Delete RoleBinding if exists
	roleBinding := &rbacv1.RoleBinding{}
	if err := r.Get(ctx, types.NamespacedName{Name: roleBindingName, Namespace: cluster.Namespace}, roleBinding); err == nil {
		log.Info("Deleting log rotation RoleBinding", "name", roleBindingName)
		if err := r.Delete(ctx, roleBinding); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("failed to delete log rotation role binding: %w", err)
		}
	}

	// Delete Role if exists
	role := &rbacv1.Role{}
	if err := r.Get(ctx, types.NamespacedName{Name: roleName, Namespace: cluster.Namespace}, role); err == nil {
		log.Info("Deleting log rotation Role", "name", roleName)
		if err := r.Delete(ctx, role); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("failed to delete log rotation role: %w", err)
		}
	}

	// Delete ServiceAccount if exists
	sa := &corev1.ServiceAccount{}
	if err := r.Get(ctx, types.NamespacedName{Name: saName, Namespace: cluster.Namespace}, sa); err == nil {
		log.Info("Deleting log rotation ServiceAccount", "name", saName)
		if err := r.Delete(ctx, sa); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("failed to delete log rotation service account: %w", err)
		}
	}

	return nil
}

// ReconcileAgentPurge reconciles the stale-agent purge CronJob.
// Creates or updates the CronJob when agent purge is enabled; deletes it when disabled.
// The CronJob curls the manager master API directly and reads API credentials from the
// operator-managed secret, so it needs no extra ServiceAccount/Role/RoleBinding.
func (r *ClusterReconciler) ReconcileAgentPurge(ctx context.Context, cluster *wazuhv1.WazuhCluster) (err error) {
	ctx, span := telemetry.Tracer().Start(ctx, "ClusterReconciler.ReconcileAgentPurge",
		telemetry.WithAttributes(
			attribute.String("resource.name", cluster.Name),
			attribute.String("resource.namespace", cluster.Namespace),
		))
	defer span.End()
	defer func() {
		if err != nil {
			telemetry.RecordError(span, err)
		}
	}()

	log := logf.FromContext(ctx)

	// Check if agent purge is enabled
	if cluster.Spec.Manager == nil || cluster.Spec.Manager.AgentPurge == nil || !cluster.Spec.Manager.AgentPurge.Enabled {
		// Agent purge is disabled - clean up any existing resources
		return r.cleanupAgentPurgeResources(ctx, cluster)
	}

	log.Info("Reconciling agent purge resources")

	// Build the CronJob builder with configuration from spec
	builder := cronjobs.NewAgentPurgeCronJobBuilder(cluster.Name, cluster.Namespace)

	// Apply configuration from spec
	agentPurge := cluster.Spec.Manager.AgentPurge
	builder.WithSchedule(agentPurge.Schedule)
	if agentPurge.DisconnectedDays != nil {
		builder.WithDisconnectedDays(*agentPurge.DisconnectedDays)
	}
	builder.WithStatuses(agentPurge.Statuses)
	builder.WithDryRun(agentPurge.DryRun)
	builder.WithImage(agentPurge.Image)

	// Use a custom API-credentials secret when configured
	if cluster.Spec.Manager.APICredentials != nil {
		if customSecret := cluster.Spec.Manager.APICredentials.GetSecretName(); customSecret != "" {
			builder.WithCredentialSecret(customSecret)
		}
	}

	if cluster.Spec.Version != "" {
		builder.WithVersion(cluster.Spec.Version)
	}

	// Reconcile CronJob
	cronJob := builder.Build()
	if err := controllerutil.SetControllerReference(cluster, cronJob, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for agent purge cronjob: %w", err)
	}
	if err := r.createOrUpdateCronJob(ctx, cronJob); err != nil {
		return fmt.Errorf("failed to reconcile agent purge cronjob: %w", err)
	}

	log.Info("Agent purge resources reconciled successfully")
	return nil
}

// cleanupAgentPurgeResources removes the agent purge CronJob when the feature is disabled
func (r *ClusterReconciler) cleanupAgentPurgeResources(ctx context.Context, cluster *wazuhv1.WazuhCluster) error {
	log := logf.FromContext(ctx)

	builder := cronjobs.NewAgentPurgeCronJobBuilder(cluster.Name, cluster.Namespace)
	cronJobName := builder.GetResourceNames()

	// Delete CronJob if exists
	cronJob := &batchv1.CronJob{}
	if err := r.Get(ctx, types.NamespacedName{Name: cronJobName, Namespace: cluster.Namespace}, cronJob); err == nil {
		log.Info("Deleting agent purge CronJob", "name", cronJobName)
		if err := r.Delete(ctx, cronJob); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("failed to delete agent purge cronjob: %w", err)
		}
	}

	return nil
}

// createOrUpdateRole creates or updates a Role resource
func (r *ClusterReconciler) createOrUpdateRole(ctx context.Context, role *rbacv1.Role) error {
	log := logf.FromContext(ctx)

	existing := &rbacv1.Role{}
	err := r.Get(ctx, types.NamespacedName{Name: role.Name, Namespace: role.Namespace}, existing)
	if err != nil && errors.IsNotFound(err) {
		log.Info("Creating Role", "name", role.Name)
		return r.Create(ctx, role)
	} else if err != nil {
		return err
	}

	// Skip update if rules and labels are unchanged
	if apiequality.Semantic.DeepEqual(role.Rules, existing.Rules) &&
		mapsEqual(role.Labels, existing.Labels) {
		return nil
	}
	log.V(1).Info("Updating Role", "name", role.Name)
	role.SetResourceVersion(existing.GetResourceVersion())
	return r.Update(ctx, role)
}

// createOrUpdateRoleBinding creates or updates a RoleBinding resource
func (r *ClusterReconciler) createOrUpdateRoleBinding(ctx context.Context, roleBinding *rbacv1.RoleBinding) error {
	log := logf.FromContext(ctx)

	existing := &rbacv1.RoleBinding{}
	err := r.Get(ctx, types.NamespacedName{Name: roleBinding.Name, Namespace: roleBinding.Namespace}, existing)
	if err != nil && errors.IsNotFound(err) {
		log.Info("Creating RoleBinding", "name", roleBinding.Name)
		return r.Create(ctx, roleBinding)
	} else if err != nil {
		return err
	}

	// Skip update if role ref, subjects and labels are unchanged
	if apiequality.Semantic.DeepEqual(roleBinding.RoleRef, existing.RoleRef) &&
		apiequality.Semantic.DeepEqual(roleBinding.Subjects, existing.Subjects) &&
		mapsEqual(roleBinding.Labels, existing.Labels) {
		return nil
	}
	log.V(1).Info("Updating RoleBinding", "name", roleBinding.Name)
	roleBinding.SetResourceVersion(existing.GetResourceVersion())
	return r.Update(ctx, roleBinding)
}

// createOrUpdateCronJob creates or updates a CronJob resource
func (r *ClusterReconciler) createOrUpdateCronJob(ctx context.Context, cronJob *batchv1.CronJob) error {
	log := logf.FromContext(ctx)

	existing := &batchv1.CronJob{}
	err := r.Get(ctx, types.NamespacedName{Name: cronJob.Name, Namespace: cronJob.Namespace}, existing)
	if err != nil && errors.IsNotFound(err) {
		log.Info("Creating CronJob", "name", cronJob.Name)
		return r.Create(ctx, cronJob)
	} else if err != nil {
		return err
	}

	// Skip update if spec and labels are unchanged
	if apiequality.Semantic.DeepEqual(cronJob.Spec, existing.Spec) &&
		mapsEqual(cronJob.Labels, existing.Labels) {
		return nil
	}
	log.V(1).Info("Updating CronJob", "name", cronJob.Name)
	cronJob.SetResourceVersion(existing.GetResourceVersion())
	return r.Update(ctx, cronJob)
}

// toWazuhExporterHashInput converts the cluster's WazuhExporter config to a hash input struct.
func toWazuhExporterHashInput(cluster *wazuhv1.WazuhCluster) *patch.WazuhExporterHashInput {
	if cluster.Spec.Monitoring == nil || !cluster.Spec.Monitoring.Enabled ||
		cluster.Spec.Monitoring.WazuhExporter == nil {
		return nil
	}
	e := cluster.Spec.Monitoring.WazuhExporter
	h := &patch.WazuhExporterHashInput{
		Enabled:      e.Enabled,
		Image:        e.Image,
		Port:         e.Port,
		Resources:    e.Resources,
		APIProtocol:  e.APIProtocol,
		APIVerifySSL: ptr.Deref(e.APIVerifySSL, true),
		LogLevel:     e.LogLevel,
		CacheTTL:     e.CacheTTL,
		StartupGrace: e.StartupGrace,
	}
	if e.APICASecretRef != nil {
		h.APICASecretName = e.APICASecretRef.Name
		h.APICASecretKey = e.APICASecretRef.Key
	}
	return h
}

// legacyManagerImagePullPolicy extracts the image pull policy from the manager image spec
func legacyManagerImagePullPolicy(cluster *wazuhv1.WazuhCluster) corev1.PullPolicy {
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Image != nil {
		return cluster.Spec.Manager.Image.PullPolicy
	}
	return ""
}

// convertRuleConfigMaps converts RuleConfigMapInfo from the rule reconciler to RuleConfigMapRef for the builder
func convertRuleConfigMaps(infos []RuleConfigMapInfo) []deployments.RuleConfigMapRef {
	refs := make([]deployments.RuleConfigMapRef, len(infos))
	for i, info := range infos {
		refs[i] = deployments.RuleConfigMapRef{
			Name:     info.ConfigMapName,
			FileName: info.FileName,
		}
	}
	return refs
}

// convertCDBListConfigMaps converts the ConfigMap-delivered CDBListConfigMapInfo entries
// from the CDB list reconciler to CDBListConfigMapRef for the builder (init-fetch lists,
// which have no ConfigMap, are skipped).
func convertCDBListConfigMaps(infos []CDBListConfigMapInfo) []deployments.CDBListConfigMapRef {
	var refs []deployments.CDBListConfigMapRef
	for _, info := range infos {
		if info.Mode == cdbDeliveryInitFetch {
			continue
		}
		refs = append(refs, deployments.CDBListConfigMapRef{
			Name:     info.ConfigMapName,
			FileName: info.FileName,
			Key:      info.Key,
		})
	}
	return refs
}

// convertCDBListInitFetches converts the init-fetch CDBListConfigMapInfo entries to
// CDBListInitFetchRef for the builder (ConfigMap-delivered lists are skipped).
func convertCDBListInitFetches(infos []CDBListConfigMapInfo) []deployments.CDBListInitFetchRef {
	var refs []deployments.CDBListInitFetchRef
	for _, info := range infos {
		if info.Mode != cdbDeliveryInitFetch {
			continue
		}
		refs = append(refs, deployments.CDBListInitFetchRef{
			ConfigKey: info.FetchConfigKey,
			ListName:  info.FileName,
			URL:       info.URL,
			Format:    info.Format,
			SkipLines: info.SkipLines,
		})
	}
	return refs
}

// convertActiveResponseConfigMaps converts ActiveResponseConfigMapInfo from the active response reconciler to ActiveResponseConfigMapRef for the builder
func convertActiveResponseConfigMaps(infos []ActiveResponseConfigMapInfo) []deployments.ActiveResponseConfigMapRef {
	refs := make([]deployments.ActiveResponseConfigMapRef, len(infos))
	for i, info := range infos {
		refs[i] = deployments.ActiveResponseConfigMapRef{
			Name:     info.ConfigMapName,
			FileName: info.FileName,
		}
	}
	return refs
}

// convertDecoderConfigMaps converts DecoderConfigMapInfo from the decoder reconciler to DecoderConfigMapRef for the builder
func convertDecoderConfigMaps(infos []DecoderConfigMapInfo) []deployments.DecoderConfigMapRef {
	refs := make([]deployments.DecoderConfigMapRef, len(infos))
	for i, info := range infos {
		refs[i] = deployments.DecoderConfigMapRef{
			Name:     info.ConfigMapName,
			FileName: info.FileName,
		}
	}
	return refs
}

// convertIntegrationConfigMaps converts IntegrationConfigMapInfo from the integration reconciler to IntegrationConfigMapRef for the builder
func convertIntegrationConfigMaps(infos []IntegrationConfigMapInfo) []deployments.IntegrationConfigMapRef {
	refs := make([]deployments.IntegrationConfigMapRef, len(infos))
	for i, info := range infos {
		refs[i] = deployments.IntegrationConfigMapRef{
			Name:     info.ConfigMapName,
			FileName: info.FileName,
		}
	}
	return refs
}

// appendIntegrationBlocks appends the <integration> ossec.conf blocks for the given node
// type to the provided extra configuration. On error it logs and returns extraConfig unchanged.
func (r *ClusterReconciler) appendIntegrationBlocks(ctx context.Context, cluster *wazuhv1.WazuhCluster, extraConfig, nodeType string) string {
	if r.IntegrationReconciler == nil {
		return extraConfig
	}
	blocks, err := r.IntegrationReconciler.GetIntegrationOSSECBlocks(ctx, cluster.Name, cluster.Namespace, nodeType)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Failed to build integration blocks, continuing without them",
			"cluster", cluster.Name, "namespace", cluster.Namespace, "nodeType", nodeType)
		return extraConfig
	}
	if blocks == "" {
		return extraConfig
	}
	if strings.TrimSpace(extraConfig) == "" {
		return blocks
	}
	return extraConfig + "\n" + blocks
}

// appendActiveResponseBlocks appends the <command>/<active-response> blocks for every
// WazuhActiveResponse applied to the cluster (for the given node type) to extraConfig.
func (r *ClusterReconciler) appendActiveResponseBlocks(ctx context.Context, cluster *wazuhv1.WazuhCluster, extraConfig, nodeType string) string {
	if r.ActiveResponseReconciler == nil {
		return extraConfig
	}
	blocks, err := r.ActiveResponseReconciler.GetActiveResponseOSSECBlocks(ctx, cluster.Name, cluster.Namespace, nodeType)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Failed to build active response blocks, continuing without them",
			"cluster", cluster.Name, "namespace", cluster.Namespace, "nodeType", nodeType)
		return extraConfig
	}
	if blocks == "" {
		return extraConfig
	}
	if strings.TrimSpace(extraConfig) == "" {
		return blocks
	}
	return extraConfig + "\n" + blocks
}

// convertAgentGroupFiles converts AgentGroupFileInfo from the agent group reconciler to AgentGroupFileRef for the builder
func convertAgentGroupFiles(infos []AgentGroupFileInfo) []deployments.AgentGroupFileRef {
	refs := make([]deployments.AgentGroupFileRef, len(infos))
	for i, info := range infos {
		refs[i] = deployments.AgentGroupFileRef{
			ConfigMapName: info.ConfigMapName,
			GroupName:     info.GroupName,
			FileNames:     info.FileNames,
		}
	}
	return refs
}

// reconcileManagerPDB reconciles the PodDisruptionBudget for manager pods
func (r *ClusterReconciler) reconcileManagerPDB(ctx context.Context, cluster *wazuhv1.WazuhCluster) error {
	log := logf.FromContext(ctx)

	pdbName := pdb.GetManagerPDBName(cluster.Name)

	// Check if PDB should exist
	if !pdb.ShouldCreateManagerPDB(cluster) {
		// If PDB should not exist, delete it if it does
		existing := &policyv1.PodDisruptionBudget{}
		err := r.Get(ctx, types.NamespacedName{Name: pdbName, Namespace: cluster.Namespace}, existing)
		if err == nil {
			log.Info("Deleting Manager PDB (no longer needed)", "name", pdbName)
			if err := r.Delete(ctx, existing); err != nil && !errors.IsNotFound(err) {
				return fmt.Errorf("failed to delete manager PDB: %w", err)
			}
		} else if !errors.IsNotFound(err) {
			return fmt.Errorf("failed to get manager PDB: %w", err)
		}
		return nil
	}

	// Build the PDB
	builder := pdb.NewManagerPDBBuilder(cluster)
	managerPDB := builder.Build()

	if err := controllerutil.SetControllerReference(cluster, managerPDB, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for manager PDB: %w", err)
	}

	// Check if PDB exists
	existing := &policyv1.PodDisruptionBudget{}
	err := r.Get(ctx, types.NamespacedName{Name: pdbName, Namespace: cluster.Namespace}, existing)
	if err != nil && errors.IsNotFound(err) {
		log.Info("Creating Manager PDB", "name", pdbName)
		if err := r.Create(ctx, managerPDB); err != nil {
			return fmt.Errorf("failed to create manager PDB: %w", err)
		}
		return nil
	} else if err != nil {
		return fmt.Errorf("failed to get manager PDB: %w", err)
	}

	// Update PDB if needed
	if err := utils.RetryOnConflict(ctx, func() error {
		latest := &policyv1.PodDisruptionBudget{}
		if err := r.Get(ctx, types.NamespacedName{Name: pdbName, Namespace: cluster.Namespace}, latest); err != nil {
			return err
		}
		// Skip update if spec and labels are unchanged
		if apiequality.Semantic.DeepEqual(managerPDB.Spec, latest.Spec) &&
			mapsEqual(managerPDB.Labels, latest.Labels) {
			return nil
		}
		managerPDB.SetResourceVersion(latest.GetResourceVersion())
		log.V(1).Info("Updating Manager PDB", "name", pdbName)
		return r.Update(ctx, managerPDB)
	}); err != nil {
		return fmt.Errorf("failed to update manager PDB: %w", err)
	}

	return nil
}

// reconcileWorkerHPA reconciles the HorizontalPodAutoscaler for Wazuh Manager Workers
func (r *ClusterReconciler) reconcileWorkerHPA(ctx context.Context, cluster *wazuhv1.WazuhCluster) error {
	log := logf.FromContext(ctx)

	hpaName := cluster.Name + "-manager-worker"

	// Check if HPA should be enabled
	hpaEnabled := cluster.Spec.Manager != nil &&
		cluster.Spec.Manager.Workers.HPA != nil &&
		cluster.Spec.Manager.Workers.HPA.Enabled

	if !hpaEnabled {
		// If HPA should not exist, delete it if it does
		existing := &autoscalingv2.HorizontalPodAutoscaler{}
		err := r.Get(ctx, types.NamespacedName{Name: hpaName, Namespace: cluster.Namespace}, existing)
		if err == nil {
			log.Info("Deleting Worker HPA (no longer needed)", "name", hpaName)
			if err := r.Delete(ctx, existing); err != nil && !errors.IsNotFound(err) {
				return fmt.Errorf("failed to delete worker HPA: %w", err)
			}
		} else if !errors.IsNotFound(err) {
			return fmt.Errorf("failed to get worker HPA: %w", err)
		}
		return nil
	}

	// Build the HPA
	builder := hpa.NewWorkerHPABuilder(cluster.Name, cluster.Namespace).
		WithSpec(cluster.Spec.Manager.Workers.HPA)

	workerHPA := builder.Build()
	if workerHPA == nil {
		return nil
	}

	if err := controllerutil.SetControllerReference(cluster, workerHPA, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference for worker HPA: %w", err)
	}

	// Check if HPA exists
	existing := &autoscalingv2.HorizontalPodAutoscaler{}
	err := r.Get(ctx, types.NamespacedName{Name: hpaName, Namespace: cluster.Namespace}, existing)
	if err != nil && errors.IsNotFound(err) {
		log.Info("Creating Worker HPA", "name", hpaName)
		if err := r.Create(ctx, workerHPA); err != nil {
			return fmt.Errorf("failed to create worker HPA: %w", err)
		}
		return nil
	} else if err != nil {
		return fmt.Errorf("failed to get worker HPA: %w", err)
	}

	// Skip update if nothing changed
	if apiequality.Semantic.DeepEqual(existing.Spec, workerHPA.Spec) &&
		mapsEqual(existing.Labels, workerHPA.Labels) {
		return nil
	}

	// Update HPA
	workerHPA.SetResourceVersion(existing.GetResourceVersion())
	log.V(1).Info("Updating Worker HPA", "name", hpaName)
	if err := r.Update(ctx, workerHPA); err != nil {
		return fmt.Errorf("failed to update worker HPA: %w", err)
	}

	return nil
}

// apiRequestTimeout returns the Wazuh API request_timeout the manager pods write to
// api.yaml (spec.manager.api.requestTimeoutSeconds), 0 when api.yaml is left as it is.
func apiRequestTimeout(cluster *wazuhv1.WazuhCluster) int32 {
	if cluster.Spec.Manager == nil || cluster.Spec.Manager.API == nil || cluster.Spec.Manager.API.RequestTimeoutSeconds == nil {
		return 0
	}
	return *cluster.Spec.Manager.API.RequestTimeoutSeconds
}
