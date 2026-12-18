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

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

var _ = Describe("WazuhCluster version schema", func() {
	var (
		ctx       context.Context
		namespace string
	)

	newCluster := func(name, version string) *wazuhv1.WazuhCluster {
		return &wazuhv1.WazuhCluster{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec:       wazuhv1.WazuhClusterSpec{Version: version},
		}
	}

	BeforeEach(func() {
		ctx = context.Background()
		namespace = fmt.Sprintf("version-%d-%s", GinkgoRandomSeed(), randStringRunes(6))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
	})

	It("accepts a Wazuh 4.x version", func() {
		Expect(k8sClient.Create(ctx, newCluster("v4", "4.14.11"))).To(Succeed())
	})

	It("rejects a Wazuh 5.x version and points to WazuhClusterV5", func() {
		err := k8sClient.Create(ctx, newCluster("v5", "5.0.0"))
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring("use the WazuhClusterV5 kind"))
	})

	It("rejects moving an existing cluster from 4.x to 5.x", func() {
		cluster := newCluster("upgrade", "4.14.11")
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())

		cluster.Spec.Version = "5.0.0"
		err := k8sClient.Update(ctx, cluster)
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring("use the WazuhClusterV5 kind"))
	})
})

var _ = Describe("isWazuhClusterVersion", func() {
	DescribeTable("checks the Wazuh major only",
		func(version string, want bool) {
			Expect(isWazuhClusterVersion(version)).To(Equal(want))
		},
		Entry("4.14.11", "4.14.11", true),
		Entry("an older 4.x minor", "4.8.0", true),
		Entry("5.0.0", "5.0.0", false),
		Entry("3.13.0", "3.13.0", false),
		Entry("not a version", "latest", false),
	)
})
