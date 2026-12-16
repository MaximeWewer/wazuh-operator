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
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
)

var _ = Describe("WazuhClusterV5 schema", func() {
	var (
		ctx       context.Context
		namespace string
	)

	newCluster := func(name, version string) *wazuhv1alpha1.WazuhClusterV5 {
		return &wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec:       wazuhv1alpha1.WazuhClusterV5Spec{Version: version},
		}
	}

	BeforeEach(func() {
		ctx = context.Background()
		namespace = fmt.Sprintf("v5schema-%d-%s", GinkgoRandomSeed(), randStringRunes(6))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
	})

	It("accepts a Wazuh 5.x version and applies the defaults", func() {
		Expect(k8sClient.Create(ctx, newCluster("v5", "5.0.0"))).To(Succeed())
		got := &wazuhv1alpha1.WazuhClusterV5{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "v5"}, got)).To(Succeed())
		Expect(got.Spec.Indexer.Replicas).To(BeEquivalentTo(1))
		Expect(got.Spec.Indexer.StorageSize).To(Equal("10Gi"))
		Expect(got.Spec.Dashboard.DashboardEnabled()).To(BeTrue())
		Expect(got.Spec.Dashboard.Replicas).To(BeEquivalentTo(1))
		Expect(got.Spec.Manager.Master.StorageSize).To(Equal("5Gi"))
		Expect(got.Spec.Manager.Workers.StorageSize).To(Equal("5Gi"))
		Expect(got.Spec.Manager.Workers.Replicas).To(BeEquivalentTo(0))
		Expect(got.Spec.Manager.LegacyAgentsEnabled()).To(BeTrue())
		Expect(*got.Spec.Manager.LegacyAgents).To(BeTrue())
		Expect(got.Spec.Manager.AgentsDisconnectionTime).To(Equal("15m"))
		Expect(got.Spec.Manager.LogFormat).To(Equal("plain"))
	})

	It("requires a worker when autoscaling is on", func() {
		c := newCluster("as0", "5.0.0")
		c.Spec.Manager.Workers.Autoscaling = &wazuhv1.HPASpec{Enabled: true, MaxReplicas: 3}
		err := k8sClient.Create(ctx, c)
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring("autoscaling needs replicas >= 1"))
		c.Spec.Manager.Workers.Replicas = 1
		Expect(k8sClient.Create(ctx, c)).To(Succeed())
	})

	It("rejects a Wazuh 4.x version and points to WazuhCluster", func() {
		err := k8sClient.Create(ctx, newCluster("v4", "4.14.11"))
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring("use the WazuhCluster kind"))
	})
})
