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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5/content"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5/content/contenttest"
)

var _ = Describe("WazuhContentV5 controller", func() {
	var (
		ctx       context.Context
		namespace string
		fake      *contenttest.Fake
		r         *WazuhContentV5Reconciler
	)

	reconcile := func() ctrl.Result {
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: "lab"}})
		Expect(err).NotTo(HaveOccurred())
		return res
	}
	get := func(name string, obj client.Object) {
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, obj)).To(Succeed())
	}
	raw := func(s string) runtime.RawExtension { return runtime.RawExtension{Raw: []byte(s)} }
	integration := func(name string) *wazuhv1alpha1.WazuhIntegrationV5 {
		return &wazuhv1alpha1.WazuhIntegrationV5{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhIntegrationV5Spec{ClusterRef: wazuhv1alpha1.ClusterV5Ref{Name: "lab"}}}
	}
	decoder := func(name, integration, decoderName string, root bool) *wazuhv1alpha1.WazuhDecoderV5 {
		return &wazuhv1alpha1.WazuhDecoderV5{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhDecoderV5Spec{IntegrationRef: wazuhv1alpha1.IntegrationV5Ref{Name: integration}, Root: root,
				Decoder: raw(fmt.Sprintf(`{"name":%q,"normalize":[{"map":[{"event.kind":"event"}]}]}`, decoderName))}}
	}
	status := func(name string, obj client.Object) wazuhv1alpha1.ContentV5Status {
		get(name, obj)
		switch o := obj.(type) {
		case *wazuhv1alpha1.WazuhIntegrationV5:
			return o.Status
		case *wazuhv1alpha1.WazuhDecoderV5:
			return o.Status
		case *wazuhv1alpha1.WazuhRuleV5:
			return o.Status
		case *wazuhv1alpha1.WazuhKVDB:
			return o.Status
		}
		return wazuhv1alpha1.ContentV5Status{}
	}

	BeforeEach(func() {
		ctx = context.Background()
		namespace = fmt.Sprintf("v5content-%d-%s", GinkgoRandomSeed(), randStringRunes(6))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
		fake = contenttest.New()
		r = &WazuhContentV5Reconciler{Client: k8sClient, Scheme: scheme.Scheme,
			ContentHTTP: func(context.Context, *wazuhv1alpha1.WazuhClusterV5) (content.HTTP, error) { return fake, nil }}

		c := &wazuhv1alpha1.WazuhClusterV5{ObjectMeta: metav1.ObjectMeta{Name: "lab", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0"}}
		Expect(k8sClient.Create(ctx, c)).To(Succeed())
		c.Status.Phase = PhaseV5Ready
		Expect(k8sClient.Status().Update(ctx, c)).To(Succeed())
	})

	It("writes the content in dependency order, promotes it, and a second pass changes nothing", func() {
		Expect(k8sClient.Create(ctx, integration("custom-core"))).To(Succeed())
		Expect(k8sClient.Create(ctx, integration("apache"))).To(Succeed())
		Expect(k8sClient.Create(ctx, decoder("root", "custom-core", "decoder/core-wazuh-message/0", true))).To(Succeed())
		Expect(k8sClient.Create(ctx, decoder("apache-error", "apache", "decoder/apache-error/0", false))).To(Succeed())
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhKVDB{ObjectMeta: metav1.ObjectMeta{Name: "users", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhKVDBSpec{IntegrationRef: wazuhv1alpha1.IntegrationV5Ref{Name: "apache"},
				Content: raw(`{"alice":{"team":"red"}}`)}})).To(Succeed())
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhRuleV5{ObjectMeta: metav1.ObjectMeta{Name: "apache-crit", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhRuleV5Spec{IntegrationRef: wazuhv1alpha1.IntegrationV5Ref{Name: "apache"},
				Rule: raw(`{"metadata":{"title":"Apache critical"},"level":"high","detection":{"selection":{"log.level":"crit"},"condition":"selection"}}`)}})).To(Succeed())

		Expect(reconcile().RequeueAfter).To(Equal(contentResync))

		rootStatus := status("root", &wazuhv1alpha1.WazuhDecoderV5{})
		Expect(rootStatus.Phase).To(Equal(wazuhv1alpha1.ContentPhaseSynced))
		Expect(fake.RootDecoder).To(Equal(rootStatus.ID))
		rule := fake.ByName("rules", "Apache critical")
		Expect(rule).NotTo(BeNil())
		Expect(rule.Resource["logsource"]).To(HaveKeyWithValue("product", "apache"))
		Expect(rule.Resource["enabled"]).To(BeTrue())
		kvdb := fake.ByName("kvdbs", "users")
		Expect(kvdb.Resource["metadata"]).To(HaveKeyWithValue("author", "wazuh-operator"))
		Expect(fake.Custom).To(HaveLen(6))
		Expect(fake.Promotions).To(Equal(map[string]int{"draft": 1, "test": 1}))
		i := &wazuhv1alpha1.WazuhIntegrationV5{}
		get("apache", i)
		Expect(i.Finalizers).To(ContainElement(contentFinalizer))
		Expect(i.Status.Phase).To(Equal(wazuhv1alpha1.ContentPhaseSynced))

		writes := fake.Writes
		reconcile()
		Expect(fake.Writes).To(Equal(writes))
		Expect(fake.Promotions).To(Equal(map[string]int{"draft": 1, "test": 1}))
	})

	It("reverts changes made outside the operator and applies spec changes", func() {
		Expect(k8sClient.Create(ctx, integration("custom-core"))).To(Succeed())
		Expect(k8sClient.Create(ctx, decoder("root", "custom-core", "decoder/core-wazuh-message/0", true))).To(Succeed())
		reconcile()

		root := fake.ByName("decoders", "decoder/core-wazuh-message/0")
		fake.Edit(root.ID, func(res map[string]any) { res["enabled"] = false })
		reconcile()
		Expect(fake.Docs[root.ID].Resource).NotTo(HaveKey("enabled"))
		Expect(fake.Custom[root.ID].Resource).NotTo(HaveKey("enabled"))

		d := &wazuhv1alpha1.WazuhDecoderV5{}
		get("root", d)
		d.Spec.Decoder = raw(`{"name":"decoder/core-wazuh-message/0","normalize":[{"map":[{"event.kind":"alert"}]}]}`)
		Expect(k8sClient.Update(ctx, d)).To(Succeed())
		reconcile()
		Expect(fake.Docs[root.ID].Resource["normalize"]).To(ContainElement(HaveKey("map")))
		Expect(fmt.Sprint(fake.Custom[root.ID].Resource["normalize"])).To(ContainSubstring("alert"))
		Expect(status("root", &wazuhv1alpha1.WazuhDecoderV5{}).ObservedGeneration).To(Equal(d.Generation))
	})

	It("takes over a resource that already exists under the same name", func() {
		Expect(k8sClient.Create(ctx, integration("custom-core"))).To(Succeed())
		reconcile()
		id := status("custom-core", &wazuhv1alpha1.WazuhIntegrationV5{}).ID

		i := &wazuhv1alpha1.WazuhIntegrationV5{}
		get("custom-core", i)
		i.Status = wazuhv1alpha1.ContentV5Status{}
		Expect(k8sClient.Status().Update(ctx, i)).To(Succeed())
		reconcile()
		Expect(status("custom-core", &wazuhv1alpha1.WazuhIntegrationV5{}).ID).To(Equal(id))
		Expect(fake.Docs).To(HaveLen(1))
	})

	It("refuses two root decoders and reports a failed promotion", func() {
		Expect(k8sClient.Create(ctx, integration("custom-core"))).To(Succeed())
		Expect(k8sClient.Create(ctx, decoder("a", "custom-core", "decoder/a/0", true))).To(Succeed())
		Expect(k8sClient.Create(ctx, decoder("b", "custom-core", "decoder/b/0", true))).To(Succeed())
		Expect(reconcile().RequeueAfter).To(Equal(time.Minute))
		a := status("a", &wazuhv1alpha1.WazuhDecoderV5{})
		Expect(a.Phase).To(Equal(wazuhv1alpha1.ContentPhaseFailed))
		Expect(a.Message).To(ContainSubstring("only one decoder of a cluster can be root"))
		i := status("custom-core", &wazuhv1alpha1.WazuhIntegrationV5{})
		Expect(i.Message).To(ContainSubstring("Missing root decoder"))
	})

	It("removes deleted content children first, then the integration", func() {
		Expect(k8sClient.Create(ctx, integration("custom-core"))).To(Succeed())
		Expect(k8sClient.Create(ctx, decoder("root", "custom-core", "decoder/core-wazuh-message/0", true))).To(Succeed())
		reconcile()
		Expect(fake.Docs).To(HaveLen(2))

		Expect(k8sClient.Delete(ctx, integration("custom-core"))).To(Succeed())
		reconcile()
		i := status("custom-core", &wazuhv1alpha1.WazuhIntegrationV5{})
		Expect(i.Message).To(ContainSubstring("still used by root"))
		Expect(fake.Docs).To(HaveLen(2))

		Expect(k8sClient.Delete(ctx, decoder("root", "custom-core", "", true))).To(Succeed())
		reconcile()
		Expect(fake.Docs).To(BeEmpty())
		Expect(fake.RootDecoder).To(BeEmpty())
		Expect(fake.Custom).To(BeEmpty())
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "root"}, &wazuhv1alpha1.WazuhDecoderV5{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue())
		err = k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "custom-core"}, &wazuhv1alpha1.WazuhIntegrationV5{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue())
	})

	It("waits for the cluster, and lets the content go with it", func() {
		c := &wazuhv1alpha1.WazuhClusterV5{}
		get("lab", c)
		c.Status.Phase = "Progressing"
		Expect(k8sClient.Status().Update(ctx, c)).To(Succeed())
		Expect(k8sClient.Create(ctx, integration("custom-core"))).To(Succeed())
		Expect(reconcile().RequeueAfter).To(Equal(30 * time.Second))
		Expect(status("custom-core", &wazuhv1alpha1.WazuhIntegrationV5{}).Phase).To(Equal(wazuhv1alpha1.ContentPhasePending))
		Expect(fake.Writes).To(BeZero())

		Expect(k8sClient.Delete(ctx, c)).To(Succeed())
		Expect(k8sClient.Delete(ctx, integration("custom-core"))).To(Succeed())
		reconcile()
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "custom-core"}, &wazuhv1alpha1.WazuhIntegrationV5{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue())
	})
})
