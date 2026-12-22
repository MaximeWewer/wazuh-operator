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

package reconciler

import (
	"context"
	"maps"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

const expTestNS = "default"

func expansionScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	_ = wazuhv1.AddToScheme(s)
	_ = appsv1.AddToScheme(s)
	_ = corev1.AddToScheme(s)
	_ = storagev1.AddToScheme(s)
	return s
}

func expansionSC(name string, expandable bool) *storagev1.StorageClass {
	return &storagev1.StorageClass{
		ObjectMeta:           metav1.ObjectMeta{Name: name},
		Provisioner:          "test",
		AllowVolumeExpansion: new(expandable),
	}
}

// indexerSts builds an indexer StatefulSet with the selector labels the builders use.
func indexerSts(name string, selector map[string]string) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: expTestNS},
		Spec: appsv1.StatefulSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: selector},
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{
				{ObjectMeta: metav1.ObjectMeta{Name: constants.VolumeNameIndexerData, Labels: selector}},
			},
		},
	}
}

// stsPVC builds a PVC as the StatefulSet controller does: template labels plus selector labels.
func stsPVC(name, size, sc string, labels map[string]string) *corev1.PersistentVolumeClaim {
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: expTestNS, Labels: maps.Clone(labels)},
		Spec: corev1.PersistentVolumeClaimSpec{
			StorageClassName: new(sc),
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse(size)},
			},
		},
	}
}

func pvcSize(t *testing.T, c client.Client, name string) string {
	t.Helper()
	pvc := &corev1.PersistentVolumeClaim{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: name, Namespace: expTestNS}, pvc); err != nil {
		t.Fatalf("get PVC %s: %v", name, err)
	}
	q := pvc.Spec.Resources.Requests[corev1.ResourceStorage]
	return q.String()
}

func drainEvents(rec *record.FakeRecorder) []string {
	var out []string
	for {
		select {
		case e := <-rec.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

func hasEvent(events []string, reason string) bool {
	for _, e := range events {
		if strings.Contains(e, " "+reason+" ") {
			return true
		}
	}
	return false
}

func expansionCluster(size string) *wazuhv1.WazuhCluster {
	return &wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "wz", Namespace: expTestNS},
		Spec: wazuhv1.WazuhClusterSpec{
			Version: "4.14.0",
			Indexer: &wazuhv1.WazuhIndexerClusterSpec{Replicas: 1, StorageSize: size},
		},
	}
}

func TestIndexerVolumeExpansion_SimpleModeFindsStatefulSetPVCs(t *testing.T) {
	cluster := expansionCluster("20Gi")
	sel := constants.SelectorLabels(cluster.Name, constants.ComponentIndexer)
	poolSel := maps.Clone(sel)
	poolSel[constants.LabelNodePool] = "hot"
	stsName := constants.IndexerName(cluster.Name)
	poolSts := constants.IndexerNodePoolName(cluster.Name, "hot")

	c := fake.NewClientBuilder().WithScheme(expansionScheme()).WithObjects(
		expansionSC("exp", true),
		indexerSts(stsName, sel),
		stsPVC(constants.VolumeNameIndexerData+"-"+stsName+"-0", "10Gi", "exp", sel),
		// PVC of a pool StatefulSet: matches the simple-mode selector but not its name.
		stsPVC(constants.VolumeNameIndexerData+"-"+poolSts+"-0", "10Gi", "exp", poolSel),
		// Unrelated PVC with another name.
		stsPVC("other-data-0", "10Gi", "exp", sel),
	).Build()
	rec := record.NewFakeRecorder(20)
	r := &IndexerReconciler{Client: c, Recorder: rec}

	if err := r.reconcileVolumeExpansion(context.Background(), cluster); err != nil {
		t.Fatalf("reconcileVolumeExpansion: %v", err)
	}

	if got := pvcSize(t, c, constants.VolumeNameIndexerData+"-"+stsName+"-0"); got != "20Gi" {
		t.Errorf("indexer PVC size = %s, want 20Gi", got)
	}
	if got := pvcSize(t, c, constants.VolumeNameIndexerData+"-"+poolSts+"-0"); got != "10Gi" {
		t.Errorf("pool PVC must not be touched, size = %s", got)
	}
	if got := pvcSize(t, c, "other-data-0"); got != "10Gi" {
		t.Errorf("unrelated PVC must not be touched, size = %s", got)
	}
	if !hasEvent(drainEvents(rec), constants.EventReasonVolumeExpansionStarted) {
		t.Errorf("expected a %s event", constants.EventReasonVolumeExpansionStarted)
	}
	st := cluster.Status.VolumeExpansion
	if st == nil || st.IndexerExpansion == nil || st.IndexerExpansion.Phase != wazuhv1.ExpansionPhasePending {
		t.Fatalf("expected Pending indexer expansion status, got %+v", st)
	}
	if st.IndexerExpansion.RequestedSize != "20Gi" || st.IndexerExpansion.CurrentSize != "10Gi" {
		t.Errorf("status sizes = %s/%s, want 20Gi/10Gi", st.IndexerExpansion.RequestedSize, st.IndexerExpansion.CurrentSize)
	}
}

func TestIndexerVolumeExpansion_RejectsShrinkAndNonExpandableClass(t *testing.T) {
	cluster := expansionCluster("5Gi")
	sel := constants.SelectorLabels(cluster.Name, constants.ComponentIndexer)
	stsName := constants.IndexerName(cluster.Name)
	pvcName := constants.VolumeNameIndexerData + "-" + stsName + "-0"

	c := fake.NewClientBuilder().WithScheme(expansionScheme()).WithObjects(
		expansionSC("fixed", false),
		indexerSts(stsName, sel),
		stsPVC(pvcName, "10Gi", "fixed", sel),
	).Build()
	rec := record.NewFakeRecorder(20)
	r := &IndexerReconciler{Client: c, Recorder: rec}

	if err := r.reconcileVolumeExpansion(context.Background(), cluster); err != nil {
		t.Fatalf("reconcileVolumeExpansion: %v", err)
	}
	if !hasEvent(drainEvents(rec), constants.EventReasonStorageSizeDecreaseRejected) {
		t.Errorf("expected a %s event", constants.EventReasonStorageSizeDecreaseRejected)
	}
	if got := pvcSize(t, c, pvcName); got != "10Gi" {
		t.Errorf("PVC size = %s, want 10Gi", got)
	}

	cluster.Spec.Indexer.StorageSize = "20Gi"
	if err := r.reconcileVolumeExpansion(context.Background(), cluster); err != nil {
		t.Fatalf("reconcileVolumeExpansion: %v", err)
	}
	if !hasEvent(drainEvents(rec), constants.EventReasonStorageClassNotExpandable) {
		t.Errorf("expected a %s event", constants.EventReasonStorageClassNotExpandable)
	}
	if got := pvcSize(t, c, pvcName); got != "10Gi" {
		t.Errorf("PVC size = %s, want 10Gi", got)
	}
	if st := cluster.Status.VolumeExpansion; st == nil || st.IndexerExpansion == nil || st.IndexerExpansion.Phase != wazuhv1.ExpansionPhaseFailed {
		t.Errorf("expected Failed indexer expansion status, got %+v", st)
	}
}

func TestIndexerVolumeExpansion_NoStatefulSet(t *testing.T) {
	cluster := expansionCluster("20Gi")
	c := fake.NewClientBuilder().WithScheme(expansionScheme()).Build()
	r := &IndexerReconciler{Client: c}
	if err := r.reconcileVolumeExpansion(context.Background(), cluster); err != nil {
		t.Fatalf("reconcileVolumeExpansion: %v", err)
	}
	if cluster.Status.VolumeExpansion != nil {
		t.Errorf("expected no expansion status, got %+v", cluster.Status.VolumeExpansion)
	}
}

func TestIndexerVolumeExpansion_NodePoolsUsePoolStorageSize(t *testing.T) {
	cluster := &wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "wz", Namespace: expTestNS},
		Spec: wazuhv1.WazuhClusterSpec{
			Version: "4.14.0",
			Indexer: &wazuhv1.WazuhIndexerClusterSpec{
				StorageSize: "999Gi", // ignored in nodePool mode
				NodePools: []wazuhv1.IndexerNodePoolSpec{
					{Name: "hot", Replicas: 2, StorageSize: "30Gi"},
					{Name: "warm", Replicas: 1, StorageSize: "10Gi"},
				},
			},
		},
	}
	sel := constants.SelectorLabels(cluster.Name, constants.ComponentIndexer)
	poolLabels := func(pool string) map[string]string {
		l := maps.Clone(sel)
		l[constants.LabelNodePool] = pool
		return l
	}
	hot := constants.IndexerNodePoolName(cluster.Name, "hot")
	warm := constants.IndexerNodePoolName(cluster.Name, "warm")
	pvc := func(sts string, i string) string { return constants.VolumeNameIndexerData + "-" + sts + "-" + i }

	c := fake.NewClientBuilder().WithScheme(expansionScheme()).WithObjects(
		expansionSC("exp", true),
		indexerSts(hot, poolLabels("hot")),
		indexerSts(warm, poolLabels("warm")),
		stsPVC(pvc(hot, "0"), "10Gi", "exp", poolLabels("hot")),
		stsPVC(pvc(hot, "1"), "10Gi", "exp", poolLabels("hot")),
		stsPVC(pvc(warm, "0"), "10Gi", "exp", poolLabels("warm")),
	).Build()
	rec := record.NewFakeRecorder(20)
	r := &IndexerReconciler{Client: c, Recorder: rec}

	if err := r.reconcileVolumeExpansion(context.Background(), cluster); err != nil {
		t.Fatalf("reconcileVolumeExpansion: %v", err)
	}
	for _, name := range []string{pvc(hot, "0"), pvc(hot, "1")} {
		if got := pvcSize(t, c, name); got != "30Gi" {
			t.Errorf("%s size = %s, want 30Gi", name, got)
		}
	}
	if got := pvcSize(t, c, pvc(warm, "0")); got != "10Gi" {
		t.Errorf("warm PVC size = %s, want 10Gi", got)
	}
	st := cluster.Status.VolumeExpansion
	if st == nil || st.IndexerExpansion == nil || st.IndexerExpansion.Phase != wazuhv1.ExpansionPhaseInProgress {
		t.Fatalf("expected InProgress indexer expansion status, got %+v", st)
	}
	if len(st.IndexerExpansion.PVCsPending) != 2 || len(st.IndexerExpansion.PVCsExpanded) != 1 {
		t.Errorf("pending/expanded = %v/%v", st.IndexerExpansion.PVCsPending, st.IndexerExpansion.PVCsExpanded)
	}

	// Shrinking one pool is rejected with an event, the other pool is left alone.
	cluster.Spec.Indexer.NodePools[1].StorageSize = "5Gi"
	_ = drainEvents(rec)
	if err := r.reconcileVolumeExpansion(context.Background(), cluster); err != nil {
		t.Fatalf("reconcileVolumeExpansion: %v", err)
	}
	if !hasEvent(drainEvents(rec), constants.EventReasonStorageSizeDecreaseRejected) {
		t.Errorf("expected a %s event", constants.EventReasonStorageSizeDecreaseRejected)
	}
	if got := pvcSize(t, c, pvc(warm, "0")); got != "10Gi" {
		t.Errorf("warm PVC size = %s, want 10Gi", got)
	}
}
