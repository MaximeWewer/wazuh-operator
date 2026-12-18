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
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/adapters"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/clustertarget"
)

// fakeTokenAPI mints tokens with a 30-day lifetime from a fixed clock.
type fakeTokenAPI struct {
	now     *time.Time
	n       int
	tokens  map[string]*adapters.EnrollmentTokenInfo
	revoked []string
	last    adapters.EnrollmentTokenRequest
}

func (f *fakeTokenAPI) IsHealthy(context.Context) bool { return true }

func (f *fakeTokenAPI) CreateEnrollmentToken(_ context.Context, req adapters.EnrollmentTokenRequest) (*adapters.EnrollmentToken, error) {
	f.n++
	f.last = req
	id := fmt.Sprintf("id%d", f.n)
	exp := f.now.Add(30 * 24 * time.Hour)
	f.tokens[id] = &adapters.EnrollmentTokenInfo{ID: id, Address: req.Address, Expires: exp, MaxUses: req.MaxUses}
	return &adapters.EnrollmentToken{Token: "secret-" + id, ID: id, Address: req.Address, Expires: exp}, nil
}

func (f *fakeTokenAPI) GetEnrollmentToken(_ context.Context, id string) (*adapters.EnrollmentTokenInfo, error) {
	return f.tokens[id], nil
}

func (f *fakeTokenAPI) RevokeEnrollmentToken(_ context.Context, id string) error {
	f.revoked = append(f.revoked, id)
	if t := f.tokens[id]; t != nil {
		t.Revoked = true
	}
	return nil
}

var _ = Describe("WazuhEnrollmentToken controller", func() {
	var (
		ctx       context.Context
		namespace string
		now       time.Time
		api       *fakeTokenAPI
		r         *WazuhEnrollmentTokenReconciler
	)
	reconcile := func() ctrl.Result {
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: "agents"}})
		Expect(err).NotTo(HaveOccurred())
		return res
	}
	token := func() *wazuhv1alpha1.WazuhEnrollmentToken {
		t := &wazuhv1alpha1.WazuhEnrollmentToken{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "agents"}, t)).To(Succeed())
		return t
	}
	secretToken := func() string {
		s := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "agents"}, s)).To(Succeed())
		return string(s.Data[EnrollmentTokenSecretKey])
	}

	BeforeEach(func() {
		ctx = context.Background()
		namespace = fmt.Sprintf("wet-%d-%s", GinkgoRandomSeed(), randStringRunes(6))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
		now = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		api = &fakeTokenAPI{now: &now, tokens: map[string]*adapters.EnrollmentTokenInfo{}}
		r = &WazuhEnrollmentTokenReconciler{
			Client:   k8sClient,
			Recorder: record.NewFakeRecorder(100),
			NewAPI: func(context.Context, client.Client, *clustertarget.Target) (EnrollmentTokenAPI, error) {
				return api, nil
			},
			Now: func() time.Time { return now },
		}
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhEnrollmentToken{
			ObjectMeta: metav1.ObjectMeta{Name: "agents", Namespace: namespace},
			Spec:       wazuhv1alpha1.WazuhEnrollmentTokenSpec{ClusterRef: wazuhv1alpha1.ClusterV5Ref{Name: "lab"}},
		})).To(Succeed())
	})

	It("waits for its cluster", func() {
		reconcile()
		Expect(token().Status.Phase).To(Equal(enrollmentTokenPending))
		Expect(api.n).To(BeZero())
	})

	Context("with a cluster", func() {
		BeforeEach(func() {
			Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
				ObjectMeta: metav1.ObjectMeta{Name: "lab", Namespace: namespace},
				Spec:       wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0"},
			})).To(Succeed())
		})

		It("mints once, renews before expiry and revokes the previous token", func() {
			res := reconcile()
			Expect(api.n).To(Equal(1))
			Expect(api.last.Address).To(Equal("lab-manager-agents." + namespace + ".svc"))
			Expect(api.last.TTL).To(Equal("30d"))
			Expect(secretToken()).To(Equal("secret-id1"))
			Expect(token().Status.Phase).To(Equal(enrollmentTokenReady))
			Expect(res.RequeueAfter).To(Equal(enrollmentTokenRecheck))

			reconcile()
			Expect(api.n).To(Equal(1), "a valid token is kept")

			now = now.Add(25 * 24 * time.Hour) // past four fifths of 30 days
			reconcile()
			Expect(api.n).To(Equal(2))
			Expect(secretToken()).To(Equal("secret-id2"))
			Expect(api.revoked).To(Equal([]string{"id1"}))
		})

		It("mints again when the token is revoked on the manager or the spec changes", func() {
			reconcile()
			api.tokens["id1"].Revoked = true
			reconcile()
			Expect(api.n).To(Equal(2))

			t := token()
			t.Spec.MaxUses = 5
			Expect(k8sClient.Update(ctx, t)).To(Succeed())
			reconcile()
			Expect(api.n).To(Equal(3))
			Expect(api.last.MaxUses).To(Equal(int64(5)))
			Expect(api.revoked).To(ContainElement("id2"))
		})

		It("revokes the token when deleted", func() {
			reconcile()
			Expect(k8sClient.Delete(ctx, token())).To(Succeed())
			reconcile()
			Expect(api.revoked).To(Equal([]string{"id1"}))
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "agents"}, &wazuhv1alpha1.WazuhEnrollmentToken{}))).To(BeTrue())
		})
	})
})
