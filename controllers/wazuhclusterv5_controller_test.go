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
	"io"
	"net/http"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	dto "github.com/prometheus/client_model/go"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/adapters"
	"github.com/MaximeWewer/wazuh-operator/internal/metrics"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
)

var _ = Describe("WazuhClusterV5 controller", func() {
	var (
		ctx       context.Context
		namespace string
		r         *WazuhClusterV5Reconciler
	)

	reconcile := func(name string) {
		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}})
		Expect(err).NotTo(HaveOccurred())
	}
	get := func(name string, obj client.Object) {
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, obj)).To(Succeed())
	}
	readyCondition := func(name string) *metav1.Condition {
		c := &wazuhv1alpha1.WazuhClusterV5{}
		get(name, c)
		return meta.FindStatusCondition(c.Status.Conditions, ConditionV5Ready)
	}

	BeforeEach(func() {
		ctx = context.Background()
		namespace = fmt.Sprintf("v5ctrl-%d-%s", GinkgoRandomSeed(), randStringRunes(6))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
		r = &WazuhClusterV5Reconciler{Client: k8sClient, Scheme: scheme.Scheme}
	})

	It("creates the indexer, manager and dashboard objects, and a second pass changes nothing", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: "w", Namespace: namespace},
			Spec:       wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0"},
		})).To(Succeed())
		reconcile("w")

		n := wazuh5.NamesFor("w")
		creds := &corev1.Secret{}
		get(n.Credentials(), creds)
		Expect(creds.OwnerReferences).To(BeEmpty(), "the passwords outlive the cluster, like its volumes")
		for _, k := range wazuh5.AllPasswordKeys {
			Expect(wazuh5.ValidatePassword(string(creds.Data[k]))).To(Succeed(), k)
		}
		dashCreds := &corev1.Secret{}
		get(n.DashboardCredentials(), dashCreds)
		Expect(string(dashCreds.Data[wazuh5.CredentialsFileKey])).NotTo(ContainSubstring(wazuh5.KeyIndexerAdmin))

		sts := &appsv1.StatefulSet{}
		get(n.Indexer(), sts)
		dep := &appsv1.Deployment{}
		get(n.Dashboard(), dep)
		for _, name := range []string{n.Indexer(), n.IndexerHeadless(), n.Dashboard(),
			n.ManagerAPI(), n.ManagerAgents(), n.ManagerEnrollment(), n.ManagerCluster()} {
			get(name, &corev1.Service{})
		}
		certs := &corev1.Secret{}
		get(n.IndexerCerts(), certs)

		master, workers := &appsv1.StatefulSet{}, &appsv1.StatefulSet{}
		get(n.ManagerMaster(), master)
		get(n.ManagerWorker(), workers)
		Expect(*master.Spec.Replicas).To(Equal(int32(1)))
		Expect(*workers.Spec.Replicas).To(Equal(int32(0)), "no worker by default")
		key := &corev1.Secret{}
		get(n.ManagerClusterKey(), key)
		Expect(key.Data[wazuh5.KeyClusterKey]).To(HaveLen(32))
		enrollment := &corev1.Secret{}
		get(n.ManagerEnrollmentPassword(), enrollment)
		Expect(enrollment.Data[wazuh5.KeyEnrollmentPassword]).NotTo(BeEmpty())
		managerCreds := &corev1.Secret{}
		get(n.ManagerCredentials(), managerCreds)
		Expect(string(managerCreds.Data[wazuh5.CredentialsFileKey])).To(ContainSubstring(wazuh5.KeyIndexerManager))
		Expect(string(managerCreds.Data[wazuh5.CredentialsFileKey])).NotTo(ContainSubstring(wazuh5.KeyIndexerAdmin))
		managerCerts := &corev1.Secret{}
		get(n.ManagerCerts(), managerCerts)
		Expect(managerCerts.Data).To(HaveKey(wazuh5.KeyAPICert))
		conf := &corev1.ConfigMap{}
		get(n.ManagerConfig(), conf)
		Expect(conf.Data["wazuh-manager.conf"]).To(ContainSubstring("https://w-indexer." + namespace + ".svc:9200"))
		Expect(readyCondition("w").Reason).To(Equal(ReasonV5Progressing))

		reconcile("w")
		again := &corev1.Secret{}
		get(n.IndexerCerts(), again)
		Expect(again.ResourceVersion).To(Equal(certs.ResourceVersion))
		stsAgain := &appsv1.StatefulSet{}
		get(n.Indexer(), stsAgain)
		Expect(stsAgain.Generation).To(Equal(sts.Generation))
		depAgain := &appsv1.Deployment{}
		get(n.Dashboard(), depAgain)
		Expect(depAgain.Generation).To(Equal(dep.Generation))
		masterAgain, keyAgain := &appsv1.StatefulSet{}, &corev1.Secret{}
		get(n.ManagerMaster(), masterAgain)
		Expect(masterAgain.Generation).To(Equal(master.Generation))
		get(n.ManagerClusterKey(), keyAgain)
		Expect(keyAgain.Data).To(Equal(key.Data), "the cluster key is generated once")
		enrollmentAgain := &corev1.Secret{}
		get(n.ManagerEnrollmentPassword(), enrollmentAgain)
		Expect(enrollmentAgain.Data).To(Equal(enrollment.Data), "the enrollment password is generated once")
	})

	It("scales the indexer down one emptied node at a time", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: "sd", Namespace: namespace},
			Spec:       wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0", Indexer: wazuhv1alpha1.IndexerV5Spec{Replicas: 3}},
		})).To(Succeed())
		reconcile("sd")
		n := wazuh5.NamesFor("sd")
		replicas := func() int32 {
			sts := &appsv1.StatefulSet{}
			get(n.Indexer(), sts)
			return *sts.Spec.Replicas
		}
		Expect(replicas()).To(Equal(int32(3)))

		os := &scaleDownIndexer{busy: map[string]bool{"sd-indexer-2": true}}
		r.IndexerClient = func(context.Context, *wazuhv1alpha1.WazuhClusterV5) (wazuh5.IndexerHTTP, error) { return os, nil }
		c := &wazuhv1alpha1.WazuhClusterV5{}
		get("sd", c)
		c.Spec.Indexer.Replicas = 1
		Expect(k8sClient.Update(ctx, c)).To(Succeed())

		reconcile("sd")
		Expect(replicas()).To(Equal(int32(3)), "a node holding shards stays")
		get("sd", c)
		Expect(c.Status.Indexer.RemovingNode).To(Equal("sd-indexer-2"))
		Expect(c.Status.Indexer.Message).To(ContainSubstring("moving 1 shard"))

		os.busy = map[string]bool{}
		reconcile("sd")
		Expect(replicas()).To(Equal(int32(2)), "an empty node is removed")

		// envtest runs no pods: the removed node is gone at once, the next one follows.
		reconcile("sd")
		Expect(replicas()).To(Equal(int32(1)))
		get("sd", c)
		Expect(c.Status.Indexer.RemovingNode).To(Equal("sd-indexer-1"))

		reconcile("sd")
		get("sd", c)
		Expect(c.Status.Indexer.RemovingNode).To(BeEmpty(), "exclusions are lifted once the node is gone")
		Expect(os.cleared).To(BeNumerically(">=", 1))
	})

	It("drains manager workers one at a time before removing them", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: "wd", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0",
				Manager: wazuhv1alpha1.ManagerV5Spec{Workers: wazuhv1alpha1.ManagerWorkersV5Spec{Replicas: 2}}},
		})).To(Succeed())
		reconcile("wd")
		n := wazuh5.NamesFor("wd")
		replicas := func() int32 {
			sts := &appsv1.StatefulSet{}
			get(n.ManagerWorker(), sts)
			return *sts.Spec.Replicas
		}
		Expect(replicas()).To(Equal(int32(2)))

		queued := map[string]int64{"wd-manager-worker-1": 7, "wd-manager-worker-0": 3}
		now := time.Now()
		r.Now = func() time.Time { return now }
		r.WorkerQueues = func(_ context.Context, _ *wazuhv1alpha1.WazuhClusterV5, node string) (int64, error) {
			return queued[node], nil
		}
		DeferCleanup(func() { r.Now, r.WorkerQueues = nil, nil })
		c := &wazuhv1alpha1.WazuhClusterV5{}
		get("wd", c)
		c.Spec.Manager.Workers.Replicas = 0
		Expect(k8sClient.Update(ctx, c)).To(Succeed())

		reconcile("wd")
		Expect(replicas()).To(Equal(int32(2)), "a worker with queued events stays")
		get("wd", c)
		Expect(c.Status.Manager.Workers.RemovingNode).To(Equal("wd-manager-worker-1"))
		Expect(c.Status.Manager.Workers.Message).To(ContainSubstring("draining 7"))
		Expect(c.Status.Phase).NotTo(Equal(PhaseV5Ready))

		queued["wd-manager-worker-1"] = 0
		reconcile("wd")
		Expect(replicas()).To(Equal(int32(1)), "a drained worker is removed")

		reconcile("wd")
		Expect(replicas()).To(Equal(int32(1)), "the next worker drains first")
		get("wd", c)
		Expect(c.Status.Manager.Workers.RemovingNode).To(Equal("wd-manager-worker-0"))

		now = now.Add(11 * time.Minute)
		reconcile("wd")
		Expect(replicas()).To(Equal(int32(0)), "removed past the drain timeout")
		reconcile("wd")
		get("wd", c)
		Expect(c.Status.Manager.Workers.RemovingNode).To(BeEmpty())
	})

	It("manages the agent purge CronJob", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: "ap", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0",
				Manager: wazuhv1alpha1.ManagerV5Spec{AgentPurge: &wazuhv1.AgentPurgeSpec{Enabled: true, Schedule: "0 4 * * *"}}},
		})).To(Succeed())
		reconcile("ap")
		cj := &batchv1.CronJob{}
		get("ap-agent-purge", cj)
		Expect(cj.Spec.Schedule).To(Equal("0 4 * * *"))
		Expect(cj.OwnerReferences).To(HaveLen(1))

		c := &wazuhv1alpha1.WazuhClusterV5{}
		get("ap", c)
		c.Spec.Manager.AgentPurge.Enabled = false
		Expect(k8sClient.Update(ctx, c)).To(Succeed())
		reconcile("ap")
		err := k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: "ap-agent-purge"}, &batchv1.CronJob{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the CronJob is deleted with the purge disabled")
	})

	It("exports the agent metrics and drops them with the cluster", func() {
		r.AgentsSummary = func(context.Context, *wazuhv1alpha1.WazuhClusterV5) (*adapters.AgentsSummary, error) {
			return &adapters.AgentsSummary{Active: 4, Disconnected: 1, Total: 5}, nil
		}
		DeferCleanup(func() { r.AgentsSummary = nil })
		c := &wazuhv1alpha1.WazuhClusterV5{ObjectMeta: metav1.ObjectMeta{Name: "mx", Namespace: namespace}}
		c.Status.Manager.Master.ReadyReplicas = 1
		r.recordMetrics(ctx, c, true)
		gauge := func(g interface{ Write(*dto.Metric) error }) float64 {
			m := &dto.Metric{}
			Expect(g.Write(m)).To(Succeed())
			return m.GetGauge().GetValue()
		}
		Expect(gauge(metrics.WazuhAgentsConnected.WithLabelValues("mx", namespace))).To(Equal(4.0))
		Expect(gauge(metrics.WazuhAPIReachable.WithLabelValues("mx", namespace))).To(Equal(1.0))

		reconcile("mx") // the cluster does not exist
		Expect(metrics.WazuhAgentsConnected.DeleteLabelValues("mx", namespace)).To(BeFalse(), "already removed")
	})

	It("autoscales the workers through the scale subresource", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: "as", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0", Manager: wazuhv1alpha1.ManagerV5Spec{
				Workers: wazuhv1alpha1.ManagerWorkersV5Spec{Replicas: 1,
					Autoscaling: &wazuhv1.HPASpec{Enabled: true, MinReplicas: new(int32(1)), MaxReplicas: 4}}}},
		})).To(Succeed())
		reconcile("as")
		h := &autoscalingv2.HorizontalPodAutoscaler{}
		get("as-manager-worker", h)
		Expect(h.Spec.ScaleTargetRef.Kind).To(Equal("WazuhClusterV5"))
		Expect(h.Spec.ScaleTargetRef.Name).To(Equal("as"))
		Expect(h.Spec.MaxReplicas).To(Equal(int32(4)))

		c := &wazuhv1alpha1.WazuhClusterV5{}
		get("as", c)
		Expect(c.Status.Manager.Workers.Selector).To(ContainSubstring("wazuh.com/manager-node-type=worker"))

		// What the HPA controller does.
		scale := &autoscalingv1.Scale{}
		Expect(k8sClient.SubResource("scale").Get(ctx, c, scale)).To(Succeed())
		Expect(scale.Status.Selector).To(Equal(c.Status.Manager.Workers.Selector))
		scale.Spec.Replicas = 3
		Expect(k8sClient.SubResource("scale").Update(ctx, c, client.WithSubResourceBody(scale))).To(Succeed())
		get("as", c)
		Expect(c.Spec.Manager.Workers.Replicas).To(Equal(int32(3)))
		reconcile("as")
		sts := &appsv1.StatefulSet{}
		get("as-manager-worker", sts)
		Expect(*sts.Spec.Replicas).To(Equal(int32(3)))

		get("as", c)
		c.Spec.Manager.Workers.Autoscaling.Enabled = false
		Expect(k8sClient.Update(ctx, c)).To(Succeed())
		reconcile("as")
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: "as-manager-worker"},
			&autoscalingv2.HorizontalPodAutoscaler{}))).To(BeTrue())
	})

	It("rotates the passwords changed in the credentials Secret", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: "rot", Namespace: namespace},
			Spec:       wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0"},
		})).To(Succeed())
		reconcile("rot")
		desired, applied := &corev1.Secret{}, &corev1.Secret{}
		get("rot-credentials", desired)
		get("rot-credentials-applied", applied)
		Expect(applied.Data).To(Equal(desired.Data), "a new cluster applies its desired passwords")

		readyPod := func(name string, labels map[string]string) {
			p := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: labels},
				Spec:       corev1.PodSpec{NodeName: "node", Containers: []corev1.Container{{Name: "c", Image: "i"}}},
			}
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
			Expect(k8sClient.Status().Update(ctx, p)).To(Succeed())
		}
		readyPod("rot-indexer-0", wazuh5.SelectorLabels("rot", wazuh5.ComponentIndexer))
		readyPod("rot-manager-master-0", wazuh5.ManagerSelectorLabels("rot", wazuh5.NodeTypeMaster))

		desired.Data[wazuh5.KeyIndexerAdmin] = []byte("NewAdmin.Pass1")
		desired.Data[wazuh5.KeyIndexerManager] = []byte("NewManager.Pass1")
		desired.Data[wazuh5.KeyManagerAPI] = []byte("NewApi.Pass1")
		Expect(k8sClient.Update(ctx, desired)).To(Succeed())

		fx := &fakeExec{stdin: map[string]string{}}
		r.Exec = fx
		DeferCleanup(func() { r.Exec = nil })
		c := &wazuhv1alpha1.WazuhClusterV5{}
		get("rot", c)
		rotated, err := r.rotateCredentials(ctx, c, desired.Data, applied)
		Expect(err).NotTo(HaveOccurred())
		Expect(rotated).To(BeTrue())

		Expect(fx.ran("rot-indexer-0/wazuh-indexer: /bin/sh -c curl")).To(Equal(1))
		patchBody := fx.stdin[strings.Join(wazuh5.IndexerPasswordsCommand(), " ")]
		Expect(patchBody).To(ContainSubstring(`"path":"/admin/password","value":"NewAdmin.Pass1"`))
		Expect(patchBody).To(ContainSubstring(`"path":"/wazuh-manager/password"`))
		Expect(patchBody).NotTo(ContainSubstring("kibanaserver"))
		Expect(fx.stdin[strings.Join(wazuh5.ManagerKeystoreCommand(), " ")]).To(Equal("NewManager.Pass1\n"))
		Expect(fx.stdin[strings.Join(wazuh5.APIPasswordCommand("wazuh"), " ")]).To(Equal("NewApi.Pass1"))
		Expect(fx.ran("wazuh-internal-client")).To(BeZero())

		get("rot-credentials-applied", applied)
		Expect(applied.Data).To(Equal(desired.Data))
		Expect(applied.Annotations).To(HaveKey(wazuh5.AnnotationCredentialsHash + "-manager"))
		Expect(applied.Annotations).NotTo(HaveKey(wazuh5.AnnotationCredentialsHash + "-dashboard"))

		reconcile("rot")
		master, dash := &appsv1.StatefulSet{}, &appsv1.Deployment{}
		get("rot-manager-master", master)
		get("rot-dashboard", dash)
		Expect(master.Spec.Template.Annotations).To(HaveKey(wazuh5.AnnotationCredentialsHash), "the master restarts")
		Expect(dash.Spec.Template.Annotations).NotTo(HaveKey(wazuh5.AnnotationCredentialsHash))
		files := &corev1.Secret{}
		get("rot-manager-credentials", files)
		Expect(string(files.Data[wazuh5.CredentialsFileKey])).To(ContainSubstring("NewManager.Pass1"))

		rotated, err = r.rotateCredentials(ctx, c, desired.Data, applied)
		Expect(err).NotTo(HaveOccurred())
		Expect(rotated).To(BeFalse(), "nothing left to rotate")
	})

	It("refuses a name already used by a WazuhCluster", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1.WazuhCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "same", Namespace: namespace},
			Spec:       wazuhv1.WazuhClusterSpec{Version: "4.14.11"},
		})).To(Succeed())
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: "same", Namespace: namespace},
			Spec:       wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0"},
		})).To(Succeed())
		reconcile("same")
		Expect(readyCondition("same").Reason).To(Equal(ReasonNameConflict))
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: wazuh5.NamesFor("same").Indexer()}, &appsv1.StatefulSet{})).NotTo(Succeed())
	})

	It("reports user credentials that break the password policy", func() {
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: namespace},
			StringData: map[string]string{wazuh5.KeyIndexerAdmin: "short"},
		})).To(Succeed())
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: "byo", Namespace: namespace},
			Spec:       wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0", CredentialsSecretName: "mine"},
		})).To(Succeed())
		reconcile("byo")
		cond := readyCondition("byo")
		Expect(cond.Reason).To(Equal(ReasonV5CredentialsInvalid))
		Expect(cond.Message).To(ContainSubstring(wazuh5.KeyIndexerAdmin))
	})

	It("reports a Wazuh 5 version without a matrix entry", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
			ObjectMeta: metav1.ObjectMeta{Name: "future", Namespace: namespace},
			Spec:       wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.9.0"},
		})).To(Succeed())
		reconcile("future")
		Expect(readyCondition("future").Reason).To(Equal(ReasonUnsupportedVersion))
	})
})

// scaleDownIndexer is a fake OpenSearch that puts one primary on each busy node.
type scaleDownIndexer struct {
	busy    map[string]bool
	cleared int
}

func (f *scaleDownIndexer) Request(_ context.Context, method, path string, _ any) (*http.Response, error) {
	out := "{}"
	switch {
	case strings.HasPrefix(path, "/_cat/shards"):
		var shards []string
		for node := range f.busy {
			shards = append(shards, fmt.Sprintf(`{"index":"i","shard":"0","prirep":"p","state":"STARTED","node":%q}`, node))
		}
		out = "[" + strings.Join(shards, ",") + "]"
	case method == http.MethodDelete && strings.HasPrefix(path, "/_cluster/voting_config_exclusions"):
		f.cleared++
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(out))}, nil
}
