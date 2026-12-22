/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package reconciler

import (
	"context"
	"fmt"
	"sort"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/configmaps"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/config"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// managerFilebeatFiles is the Filebeat content of a manager ConfigMap.
type managerFilebeatFiles struct {
	yml      string
	template string
	// pipeline is the alerts ingest pipeline; empty when the image's own is kept.
	pipeline string
	// source is the WazuhFilebeat the files come from; nil when they come from the
	// WazuhCluster spec.
	source *wazuhv1.WazuhFilebeat
}

// buildManagerFilebeatFiles renders filebeat.yml, wazuh-template.json and, when a
// WazuhFilebeat targets the cluster, the alerts ingest pipeline for the manager pods.
// Without a WazuhFilebeat (or when it cannot be rendered) the files come from the
// WazuhCluster spec.
func (r *ClusterReconciler) buildManagerFilebeatFiles(ctx context.Context, cluster *wazuhv1.WazuhCluster) (managerFilebeatFiles, error) {
	indexerService := fmt.Sprintf("%s-indexer", cluster.Name)
	sslVerificationMode := "full"
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.FilebeatSSLVerificationMode != "" {
		sslVerificationMode = cluster.Spec.Manager.FilebeatSSLVerificationMode
	}
	indexerUsername, indexerPassword := r.resolveIndexerCredentials(ctx, cluster)

	if fb := r.selectFilebeat(ctx, cluster); fb != nil {
		files, err := r.renderManagerFilebeat(ctx, cluster, fb, sslVerificationMode, indexerUsername, indexerPassword)
		if err == nil {
			return files, nil
		}
		logf.FromContext(ctx).Error(err, "Failed to render WazuhFilebeat, keeping the WazuhCluster filebeat configuration",
			"filebeat", fb.Namespace+"/"+fb.Name)
		if r.Recorder != nil {
			r.Recorder.Event(cluster, corev1.EventTypeWarning, constants.EventReasonFilebeatConfigFailed,
				fmt.Sprintf("WazuhFilebeat %s/%s not applied: %v", fb.Namespace, fb.Name, err))
		}
	}

	yml, err := config.BuildFilebeatConfigWithCredentials(cluster.Name, cluster.Namespace, indexerService,
		sslVerificationMode, indexerUsername, indexerPassword)
	if err != nil {
		return managerFilebeatFiles{}, fmt.Errorf("failed to build filebeat.yml: %w", err)
	}
	template, err := config.NewFilebeatTemplateBuilder().Build()
	if err != nil {
		return managerFilebeatFiles{}, fmt.Errorf("failed to build wazuh-template.json: %w", err)
	}
	return managerFilebeatFiles{yml: yml, template: template}, nil
}

// renderManagerFilebeat renders the manager Filebeat files from a WazuhFilebeat. The
// indexer credentials and, unless the CR sets one, the SSL verification mode come from
// the cluster, as for the spec-derived configuration.
func (r *ClusterReconciler) renderManagerFilebeat(
	ctx context.Context,
	cluster *wazuhv1.WazuhCluster,
	fb *wazuhv1.WazuhFilebeat,
	sslVerificationMode, username, password string,
) (managerFilebeatFiles, error) {
	if username == "" {
		username = constants.DefaultOpenSearchAdminUsername
	}
	builder := config.NewFilebeatConfigBuilderFromSpec(&fb.Spec, cluster.Name, cluster.Namespace,
		fmt.Sprintf("%s-indexer", cluster.Name)).
		SetIndexerCredentials(username, password).
		SetNodeName("manager").
		// The pipeline file is mounted from the ConfigMap; without this Filebeat keeps
		// the pipeline already stored in the indexer.
		SetOverwritePipelines(true)
	if fb.Spec.SSL == nil || fb.Spec.SSL.VerificationMode == "" {
		builder.SetSSLVerificationMode(sslVerificationMode)
	}
	yml, err := builder.Build()
	if err != nil {
		return managerFilebeatFiles{}, fmt.Errorf("failed to build filebeat.yml: %w", err)
	}
	template, _, err := renderFilebeatTemplate(ctx, r.Client, fb)
	if err != nil {
		return managerFilebeatFiles{}, fmt.Errorf("failed to build wazuh-template.json: %w", err)
	}
	pipeline, _, err := renderFilebeatPipeline(ctx, r.Client, fb)
	if err != nil {
		return managerFilebeatFiles{}, fmt.Errorf("failed to build pipeline.json: %w", err)
	}
	return managerFilebeatFiles{yml: yml, template: template, pipeline: pipeline, source: fb}, nil
}

// selectFilebeat returns the WazuhFilebeat that configures the cluster's managers: the
// oldest one targeting it (then by namespace/name). A Warning event names the others.
func (r *ClusterReconciler) selectFilebeat(ctx context.Context, cluster *wazuhv1.WazuhCluster) *wazuhv1.WazuhFilebeat {
	list := &wazuhv1.WazuhFilebeatList{}
	if err := r.List(ctx, list); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list WazuhFilebeats")
		return nil
	}
	var matching []wazuhv1.WazuhFilebeat
	for _, fb := range list.Items {
		if !fb.DeletionTimestamp.IsZero() {
			continue
		}
		for _, ref := range fb.Spec.ClusterRefs {
			if ref.Name == cluster.Name && ref.Namespace == cluster.Namespace {
				matching = append(matching, fb)
				break
			}
		}
	}
	if len(matching) == 0 {
		return nil
	}
	sort.Slice(matching, func(i, j int) bool {
		a, b := matching[i], matching[j]
		if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
			return a.CreationTimestamp.Before(&b.CreationTimestamp)
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	if len(matching) > 1 && r.Recorder != nil {
		ignored := make([]string, 0, len(matching)-1)
		for _, fb := range matching[1:] {
			ignored = append(ignored, fb.Namespace+"/"+fb.Name)
		}
		r.Recorder.Event(cluster, corev1.EventTypeWarning, constants.EventReasonFilebeatConfigFailed,
			fmt.Sprintf("Several WazuhFilebeats target this cluster: using %s/%s, ignoring %v",
				matching[0].Namespace, matching[0].Name, ignored))
	}
	return &matching[0]
}

// addTo puts the files into a manager ConfigMap builder.
func (f managerFilebeatFiles) addTo(b *configmaps.ManagerConfigMapBuilder) {
	b.WithFilebeatConfig(f.yml)
	b.WithFilebeatTemplate(f.template)
	if f.pipeline != "" {
		b.WithExtraConfig(constants.ConfigMapKeyPipeline, f.pipeline)
	}
}

// annotate records on the manager ConfigMap which WazuhFilebeat (and generation) it
// carries, for the WazuhFilebeat status.
func (f managerFilebeatFiles) annotate(cm *corev1.ConfigMap) {
	if f.source == nil {
		return
	}
	if cm.Annotations == nil {
		cm.Annotations = map[string]string{}
	}
	cm.Annotations[constants.AnnotationFilebeatSource] = f.source.Namespace + "/" + f.source.Name
	cm.Annotations[constants.AnnotationFilebeatGeneration] = strconv.FormatInt(f.source.Generation, 10)
}
