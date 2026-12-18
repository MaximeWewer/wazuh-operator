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
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

func TestManagersStopToggled(t *testing.T) {
	sts := func(replicas int32) *appsv1.StatefulSet {
		return &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{Replicas: new(replicas)}}
	}
	running := &wazuhv1.WazuhCluster{}
	stopped := &wazuhv1.WazuhCluster{ObjectMeta: metav1.ObjectMeta{
		Annotations: map[string]string{wazuhv1.AnnotationManagersStoppedBy: "move"}}}

	for _, tc := range []struct {
		name             string
		cluster          *wazuhv1.WazuhCluster
		current, desired int32
		want             bool
	}{
		{"stop a running master", stopped, 1, 0, true},
		{"already stopped", stopped, 0, 0, false},
		{"start again", running, 0, 1, true},
		{"workers left to the HPA", running, 3, 1, false},
		{"no workers wanted", running, 0, 0, false},
	} {
		if got := managersStopToggled(tc.cluster, sts(tc.current), sts(tc.desired)); got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
}
