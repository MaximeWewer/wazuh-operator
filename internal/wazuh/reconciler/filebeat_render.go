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

	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/config"
)

// renderFilebeatTemplate renders the wazuh-template.json of a WazuhFilebeat and its
// version ("custom" when read from customTemplateRef, in the CR's namespace).
func renderFilebeatTemplate(ctx context.Context, c client.Client, filebeat *wazuhv1.WazuhFilebeat) (string, string, error) {
	spec := filebeat.Spec.Template
	if spec != nil && spec.CustomTemplateRef != nil {
		template, err := config.LoadCustomTemplate(ctx, c, filebeat.Namespace, spec.CustomTemplateRef.Name, spec.CustomTemplateRef.Key)
		if err != nil {
			return "", "", err
		}
		return template, "custom", nil
	}

	builder := config.NewFilebeatTemplateBuilder()
	if spec != nil {
		if spec.Shards != nil {
			builder.WithShards(*spec.Shards)
		}
		if spec.Replicas != nil {
			builder.WithReplicas(*spec.Replicas)
		}
		if spec.RefreshInterval != "" {
			builder.WithRefreshInterval(spec.RefreshInterval)
		}
		if spec.FieldLimit != nil {
			builder.WithFieldLimit(*spec.FieldLimit)
		}
		if spec.AdditionalMappings != nil {
			builder.WithAdditionalMappings(spec.AdditionalMappings.Raw)
		}
	}
	template, err := builder.Build()
	if err != nil {
		return "", "", err
	}
	return template, config.GetDefaultTemplateVersion(), nil
}

// renderFilebeatPipeline renders the alerts ingest pipeline of a WazuhFilebeat and its
// version ("custom" when read from customPipelineRef, in the CR's namespace).
func renderFilebeatPipeline(ctx context.Context, c client.Client, filebeat *wazuhv1.WazuhFilebeat) (string, string, error) {
	spec := filebeat.Spec.Pipeline
	if spec != nil && spec.CustomPipelineRef != nil {
		pipeline, err := config.LoadCustomPipeline(ctx, c, filebeat.Namespace, spec.CustomPipelineRef.Name, spec.CustomPipelineRef.Key)
		if err != nil {
			return "", "", err
		}
		return pipeline, "custom", nil
	}

	builder := config.NewFilebeatPipelineBuilder()
	if spec != nil {
		if spec.GeoIPEnabled != nil {
			builder.WithGeoIPEnabled(*spec.GeoIPEnabled)
		}
		if spec.IndexPrefix != "" {
			builder.WithIndexPrefix(spec.IndexPrefix)
		}
		if len(spec.AdditionalRemoveFields) > 0 {
			builder.WithAdditionalRemoveFields(spec.AdditionalRemoveFields)
		}
		if spec.TimestampFormat != "" {
			builder.WithTimestampFormat(spec.TimestampFormat)
		}
	}
	pipeline, err := builder.Build()
	if err != nil {
		return "", "", err
	}
	return pipeline, config.GetDefaultPipelineVersion(), nil
}
