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
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"

	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

func openSearchContainer(t *testing.T, sts *appsv1.StatefulSet) corev1.Container {
	t.Helper()
	for _, c := range sts.Spec.Template.Spec.Containers {
		if c.Name == constants.ContainerNameOpenSearch {
			return c
		}
	}
	t.Fatalf("container %s not found", constants.ContainerNameOpenSearch)
	return corev1.Container{}
}

func TestNodePoolStatefulSetBuilder_UpdateStrategy(t *testing.T) {
	sts := NewNodePoolStatefulSetBuilder("c", "ns", "data").Build()
	if sts.Spec.UpdateStrategy.Type != appsv1.RollingUpdateStatefulSetStrategyType {
		t.Errorf("default strategy = %s, want RollingUpdate", sts.Spec.UpdateStrategy.Type)
	}

	sts = NewNodePoolStatefulSetBuilder("c", "ns", "data").
		WithUpdateStrategy(appsv1.OnDeleteStatefulSetStrategyType).Build()
	if sts.Spec.UpdateStrategy.Type != appsv1.OnDeleteStatefulSetStrategyType {
		t.Errorf("strategy = %s, want OnDelete", sts.Spec.UpdateStrategy.Type)
	}
	if sts.Spec.UpdateStrategy.RollingUpdate != nil {
		t.Error("OnDelete must not carry rollingUpdate parameters")
	}
}

func TestNodePoolStatefulSetBuilder_ImageAndPullPolicy(t *testing.T) {
	c := openSearchContainer(t, NewNodePoolStatefulSetBuilder("c", "ns", "data").WithVersion("4.14.0").Build())
	if c.Image != constants.DefaultWazuhIndexerImage+":4.14.0" || c.ImagePullPolicy != corev1.PullIfNotPresent {
		t.Errorf("default image/policy = %s/%s", c.Image, c.ImagePullPolicy)
	}

	c = openSearchContainer(t, NewNodePoolStatefulSetBuilder("c", "ns", "data").
		WithImage("registry.local/indexer:custom").
		WithImagePullPolicy(corev1.PullAlways).Build())
	if c.Image != "registry.local/indexer:custom" {
		t.Errorf("image = %s", c.Image)
	}
	if c.ImagePullPolicy != corev1.PullAlways {
		t.Errorf("pull policy = %s", c.ImagePullPolicy)
	}
}

func TestNodePoolStatefulSetBuilder_EnvAndEnvFrom(t *testing.T) {
	env := []corev1.EnvVar{{Name: "EXTRA", Value: "1"}}
	envFrom := []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{
		LocalObjectReference: corev1.LocalObjectReference{Name: "extra-env"},
	}}}
	c := openSearchContainer(t, NewNodePoolStatefulSetBuilder("c", "ns", "data").
		WithEnv(env).WithEnvFrom(envFrom).Build())

	found := false
	for _, e := range c.Env {
		if e.Name == "EXTRA" && e.Value == "1" {
			found = true
		}
		if e.Name == "OPENSEARCH_JAVA_OPTS" && found {
			t.Error("custom env must come after the operator env")
		}
	}
	if !found {
		t.Error("custom env var EXTRA missing")
	}
	if !equality.Semantic.DeepEqual(c.EnvFrom, envFrom) {
		t.Errorf("envFrom = %v", c.EnvFrom)
	}
}

func TestNodePoolStatefulSetBuilder_SecurityContextOverrides(t *testing.T) {
	// No override: same defaults as the simple-mode builder (no rollout on upgrade).
	pool := NewNodePoolStatefulSetBuilder("c", "ns", "data").Build()
	simple := NewIndexerStatefulSetBuilder("c", "ns").Build()
	if !equality.Semantic.DeepEqual(pool.Spec.Template.Spec.SecurityContext, simple.Spec.Template.Spec.SecurityContext) {
		t.Errorf("default pod security context differs from simple mode: %+v", pool.Spec.Template.Spec.SecurityContext)
	}
	if !equality.Semantic.DeepEqual(openSearchContainer(t, pool).SecurityContext, openSearchContainer(t, simple).SecurityContext) {
		t.Error("default container security context differs from simple mode")
	}

	sts := NewNodePoolStatefulSetBuilder("c", "ns", "data").
		WithSecurityContext(&corev1.PodSecurityContext{FSGroup: new(int64(2000)), RunAsNonRoot: new(true)}).
		WithContainerSecurityContext(&corev1.SecurityContext{ReadOnlyRootFilesystem: new(true)}).
		Build()
	psc := sts.Spec.Template.Spec.SecurityContext
	if *psc.FSGroup != 2000 || !*psc.RunAsNonRoot {
		t.Errorf("pod security context overrides not applied: %+v", psc)
	}
	if *psc.RunAsUser != 1000 || psc.SeccompProfile == nil {
		t.Errorf("pod security context defaults lost: %+v", psc)
	}
	csc := openSearchContainer(t, sts).SecurityContext
	if csc.ReadOnlyRootFilesystem == nil || !*csc.ReadOnlyRootFilesystem {
		t.Errorf("container security context override not applied: %+v", csc)
	}
	if csc.AllowPrivilegeEscalation == nil || *csc.AllowPrivilegeEscalation || len(csc.Capabilities.Drop) != 1 {
		t.Errorf("container security context defaults lost: %+v", csc)
	}
}
