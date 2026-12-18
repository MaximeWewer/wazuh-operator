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

package controllers

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
)

func TestNameConflictOlderWins(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = wazuhv1.AddToScheme(scheme)
	_ = wazuhv1alpha1.AddToScheme(scheme)
	t0 := metav1.NewTime(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	t1 := metav1.NewTime(t0.Add(time.Hour))
	meta := func(ts metav1.Time) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: "w", Namespace: "ns", CreationTimestamp: ts}
	}
	v4 := func(ts metav1.Time) *wazuhv1.WazuhCluster { return &wazuhv1.WazuhCluster{ObjectMeta: meta(ts)} }
	v5 := func(ts metav1.Time) *wazuhv1alpha1.WazuhClusterV5 {
		return &wazuhv1alpha1.WazuhClusterV5{ObjectMeta: meta(ts)}
	}

	for _, tc := range []struct {
		name     string
		self     client.Object
		other    client.Object
		conflict bool
	}{
		{"v4 alone", v4(t0), nil, false},
		{"v4 older than v5", v4(t0), v5(t1), false},
		{"v4 newer than v5", v4(t1), v5(t0), true},
		{"v4 same time as v5", v4(t0), v5(t0), false},
		{"v5 newer than v4", v5(t1), v4(t0), true},
		{"v5 older than v4", v5(t0), v4(t1), false},
		{"v5 same time as v4", v5(t0), v4(t0), true},
	} {
		b := fake.NewClientBuilder().WithScheme(scheme)
		if tc.other != nil {
			b = b.WithObjects(tc.other)
		}
		msg, err := nameConflict(context.Background(), b.Build(), tc.self)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (msg != "") != tc.conflict {
			t.Errorf("%s: conflict=%q, want %v", tc.name, msg, tc.conflict)
		}
	}
}
