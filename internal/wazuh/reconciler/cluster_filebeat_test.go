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
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
	"github.com/MaximeWewer/wazuh-operator/pkg/dns"
)

const fbTestNS = "wazuh"

func newFilebeatTestEnv(t *testing.T, objs ...client.Object) (*ClusterReconciler, client.Client, *wazuhv1.WazuhCluster) {
	t.Helper()
	if !dns.IsInitialized() {
		_ = dns.InitializeWithDomain("cluster.local")
	}
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = wazuhv1.AddToScheme(scheme)

	cluster := &wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "wz", Namespace: fbTestNS, UID: "uid-wz"},
		Spec: wazuhv1.WazuhClusterSpec{
			Version: "4.14.0",
			Manager: &wazuhv1.WazuhManagerClusterSpec{
				Workers: wazuhv1.WazuhWorkerSpec{Replicas: int32Ptr(1)},
			},
		},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(append([]client.Object{cluster}, objs...)...).
		WithStatusSubresource(&wazuhv1.WazuhFilebeat{}).
		Build()
	r := NewClusterReconciler(c, scheme)
	r.Recorder = record.NewFakeRecorder(100)
	return r, c, cluster
}

func newTestFilebeat(name string, created time.Time, shards int32) *wazuhv1.WazuhFilebeat {
	return &wazuhv1.WazuhFilebeat{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: fbTestNS, Generation: 1,
			CreationTimestamp: metav1.NewTime(created),
		},
		Spec: wazuhv1.WazuhFilebeatSpec{
			ClusterRefs: []wazuhv1.WazuhClusterRef{{Name: "wz", Namespace: fbTestNS}},
			Template:    &wazuhv1.FilebeatTemplateConfig{Shards: new(shards)},
			Pipeline:    &wazuhv1.FilebeatPipelineConfig{GeoIPEnabled: new(false)},
		},
	}
}

// managerState reconciles the master and workers and returns their ConfigMaps and
// StatefulSets.
func managerState(t *testing.T, r *ClusterReconciler, c client.Client, cluster *wazuhv1.WazuhCluster) (map[string]*corev1.ConfigMap, map[string]*appsv1.StatefulSet) {
	t.Helper()
	ctx := context.Background()
	if _, err := r.reconcileMasterNonBlocking(ctx, cluster, ""); err != nil {
		t.Fatalf("reconcile master: %v", err)
	}
	if _, err := r.reconcileWorkersNonBlocking(ctx, cluster, ""); err != nil {
		t.Fatalf("reconcile workers: %v", err)
	}
	cms := map[string]*corev1.ConfigMap{}
	stss := map[string]*appsv1.StatefulSet{}
	for _, nodeType := range []string{"master", "worker"} {
		cm := &corev1.ConfigMap{}
		if err := c.Get(ctx, types.NamespacedName{Name: constants.ManagerConfigName(cluster.Name, nodeType), Namespace: fbTestNS}, cm); err != nil {
			t.Fatalf("get %s configmap: %v", nodeType, err)
		}
		cms[nodeType] = cm
		list := &appsv1.StatefulSetList{}
		if err := c.List(ctx, list, client.InNamespace(fbTestNS),
			client.MatchingLabels{constants.LabelManagerNodeType: nodeType}); err != nil || len(list.Items) != 1 {
			t.Fatalf("list %s statefulsets: %v (%d)", nodeType, err, len(list.Items))
		}
		stss[nodeType] = &list.Items[0]
	}
	return cms, stss
}

func hasPipelineMount(sts *appsv1.StatefulSet) bool {
	for _, m := range sts.Spec.Template.Spec.Containers[0].VolumeMounts {
		if m.MountPath == constants.PathFilebeatAlertsPipeline {
			return m.SubPath == constants.ConfigMapKeyPipeline
		}
	}
	return false
}

func TestWazuhFilebeatDrivesManagerConfig(t *testing.T) {
	ctx := context.Background()
	r, c, cluster := newFilebeatTestEnv(t)

	baseCMs, baseSTSs := managerState(t, r, c, cluster)
	for _, nodeType := range []string{"master", "worker"} {
		if _, ok := baseCMs[nodeType].Data[constants.ConfigMapKeyPipeline]; ok {
			t.Fatalf("%s: pipeline.json without a WazuhFilebeat", nodeType)
		}
		if hasPipelineMount(baseSTSs[nodeType]) {
			t.Fatalf("%s: pipeline mount without a WazuhFilebeat", nodeType)
		}
	}

	fb := newTestFilebeat("fb", time.Now(), 5)
	if err := c.Create(ctx, fb); err != nil {
		t.Fatal(err)
	}
	fbCMs, fbSTSs := managerState(t, r, c, cluster)
	wantTemplate, _, _ := renderFilebeatTemplate(ctx, c, fb)
	wantPipeline, _, _ := renderFilebeatPipeline(ctx, c, fb)
	for _, nodeType := range []string{"master", "worker"} {
		cm := fbCMs[nodeType]
		if cm.Data[constants.ConfigMapKeyWazuhTemplate] != wantTemplate {
			t.Errorf("%s: template not taken from the WazuhFilebeat", nodeType)
		}
		if cm.Data[constants.ConfigMapKeyPipeline] != wantPipeline {
			t.Errorf("%s: pipeline not taken from the WazuhFilebeat", nodeType)
		}
		yml := cm.Data[constants.ConfigMapKeyFilebeatYml]
		if !strings.Contains(yml, "filebeat.overwrite_pipelines: true") || !strings.Contains(yml, "username:") {
			t.Errorf("%s: unexpected filebeat.yml:\n%s", nodeType, yml)
		}
		if cm.Annotations[constants.AnnotationFilebeatSource] != fbTestNS+"/fb" ||
			cm.Annotations[constants.AnnotationFilebeatGeneration] != "1" {
			t.Errorf("%s: annotations %v", nodeType, cm.Annotations)
		}
		oldHash := baseSTSs[nodeType].Spec.Template.Annotations[constants.AnnotationConfigHash]
		newHash := fbSTSs[nodeType].Spec.Template.Annotations[constants.AnnotationConfigHash]
		if oldHash == "" || oldHash == newHash {
			t.Errorf("%s: config hash did not change (%q -> %q)", nodeType, oldHash, newHash)
		}
		if !hasPipelineMount(fbSTSs[nodeType]) {
			t.Errorf("%s: pipeline not mounted", nodeType)
		}
	}

	// A spec change rolls the managers again.
	fb.Spec.Template.Shards = new(int32(7))
	fb.Generation = 2
	if err := c.Update(ctx, fb); err != nil {
		t.Fatal(err)
	}
	updCMs, updSTSs := managerState(t, r, c, cluster)
	for _, nodeType := range []string{"master", "worker"} {
		if updSTSs[nodeType].Spec.Template.Annotations[constants.AnnotationConfigHash] ==
			fbSTSs[nodeType].Spec.Template.Annotations[constants.AnnotationConfigHash] {
			t.Errorf("%s: config hash did not change on update", nodeType)
		}
		if !strings.Contains(updCMs[nodeType].Data[constants.ConfigMapKeyWazuhTemplate], `"7"`) &&
			!strings.Contains(updCMs[nodeType].Data[constants.ConfigMapKeyWazuhTemplate], `: 7`) {
			t.Errorf("%s: template does not carry 7 shards", nodeType)
		}
	}

	// Deleting it restores the spec-derived configuration.
	if err := c.Delete(ctx, fb); err != nil {
		t.Fatal(err)
	}
	delCMs, delSTSs := managerState(t, r, c, cluster)
	for _, nodeType := range []string{"master", "worker"} {
		if !mapsEqual(delCMs[nodeType].Data, baseCMs[nodeType].Data) {
			t.Errorf("%s: ConfigMap data not restored", nodeType)
		}
		if len(delCMs[nodeType].Annotations[constants.AnnotationFilebeatSource]) != 0 {
			t.Errorf("%s: source annotation left", nodeType)
		}
		if delSTSs[nodeType].Spec.Template.Annotations[constants.AnnotationConfigHash] !=
			baseSTSs[nodeType].Spec.Template.Annotations[constants.AnnotationConfigHash] {
			t.Errorf("%s: config hash not restored", nodeType)
		}
		if hasPipelineMount(delSTSs[nodeType]) {
			t.Errorf("%s: pipeline mount left", nodeType)
		}
	}
}

func TestSelectFilebeatPicksOldest(t *testing.T) {
	now := time.Now()
	older := newTestFilebeat("zz-older", now.Add(-time.Hour), 5)
	newer := newTestFilebeat("aa-newer", now, 6)
	other := newTestFilebeat("other", now.Add(-2*time.Hour), 4)
	other.Spec.ClusterRefs[0].Name = "another"
	r, _, cluster := newFilebeatTestEnv(t, newer, older, other)

	got := r.selectFilebeat(context.Background(), cluster)
	if got == nil || got.Name != "zz-older" {
		t.Fatalf("selected %v, want zz-older", got)
	}
	events := r.Recorder.(*record.FakeRecorder).Events
	select {
	case e := <-events:
		if !strings.Contains(e, "Warning") || !strings.Contains(e, "aa-newer") {
			t.Errorf("unexpected event %q", e)
		}
	default:
		t.Error("no Warning event for the ignored WazuhFilebeat")
	}
}

func TestFilebeatStatusFollowsManagerConfigMaps(t *testing.T) {
	ctx := context.Background()
	fb := newTestFilebeat("fb", time.Now(), 5)
	r, c, cluster := newFilebeatTestEnv(t, fb)
	fr := NewFilebeatReconciler(c, c.Scheme(), nil)

	template, _, _ := renderFilebeatTemplate(ctx, c, fb)
	pipeline, _, _ := renderFilebeatPipeline(ctx, c, fb)

	msg, err := fr.managersPending(ctx, fb, cluster, template, pipeline)
	if err != nil || msg == "" {
		t.Fatalf("before the managers are reconciled: msg=%q err=%v, want pending", msg, err)
	}

	managerState(t, r, c, cluster)
	msg, err = fr.managersPending(ctx, fb, cluster, template, pipeline)
	if err != nil || msg != "" {
		t.Fatalf("after the managers are reconciled: msg=%q err=%v, want applied", msg, err)
	}

	// A newer generation is pending until the managers pick it up.
	fb.Generation = 2
	if msg, _ := fr.managersPending(ctx, fb, cluster, template, pipeline); msg == "" {
		t.Error("new generation reported as applied")
	}
}
