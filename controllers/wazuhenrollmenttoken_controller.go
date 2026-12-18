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

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/adapters"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/clustertarget"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/patch"
	wazuhreconciler "github.com/MaximeWewer/wazuh-operator/internal/wazuh/reconciler"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
)

const (
	enrollmentTokenFinalizer = "resources.wazuh.com/enrollment-token"
	// EnrollmentTokenSecretKey is the key of the token in the output Secret.
	EnrollmentTokenSecretKey = "token"

	enrollmentTokenPending = "Pending"
	enrollmentTokenReady   = "Ready"
	enrollmentTokenFailed  = "Failed"

	// enrollmentTokenRecheck bounds the time between two checks that the token is still
	// valid on the manager (not revoked by hand, uses left).
	enrollmentTokenRecheck = 6 * time.Hour
)

// EnrollmentTokenAPI is the part of the Server API the controller uses.
type EnrollmentTokenAPI interface {
	IsHealthy(ctx context.Context) bool
	CreateEnrollmentToken(ctx context.Context, req adapters.EnrollmentTokenRequest) (*adapters.EnrollmentToken, error)
	GetEnrollmentToken(ctx context.Context, id string) (*adapters.EnrollmentTokenInfo, error)
	RevokeEnrollmentToken(ctx context.Context, id string) error
}

// WazuhEnrollmentTokenReconciler keeps a Wazuh 5 enrollment token in a Secret.
type WazuhEnrollmentTokenReconciler struct {
	client.Client
	Recorder record.EventRecorder
	// NewAPI builds the Server API client of a cluster; tests replace it.
	NewAPI func(ctx context.Context, c client.Client, t *clustertarget.Target) (EnrollmentTokenAPI, error)
	// Now returns the current time; tests replace it.
	Now func() time.Time
}

// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhenrollmenttokens,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhenrollmenttokens/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhenrollmenttokens/finalizers,verbs=update

// Reconcile mints, renews and revokes the token.
func (r *WazuhEnrollmentTokenReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	tok := &wazuhv1alpha1.WazuhEnrollmentToken{}
	if err := r.Get(ctx, req.NamespacedName, tok); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !tok.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(tok, enrollmentTokenFinalizer) {
			if err := r.revokeOnDelete(ctx, tok); err != nil {
				return ctrl.Result{}, err
			}
			controllerutil.RemoveFinalizer(tok, enrollmentTokenFinalizer)
			return ctrl.Result{}, r.Update(ctx, tok)
		}
		return ctrl.Result{}, nil
	}
	if controllerutil.AddFinalizer(tok, enrollmentTokenFinalizer) {
		if err := r.Update(ctx, tok); err != nil {
			return ctrl.Result{}, err
		}
	}

	target, err := r.resolve(ctx, tok)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return r.setStatus(ctx, tok, enrollmentTokenPending, "ClusterNotFound",
				fmt.Sprintf("WazuhClusterV5 %s not found", r.clusterKey(tok)), time.Minute)
		}
		return ctrl.Result{}, err
	}
	api, err := r.NewAPI(ctx, r.Client, target)
	if err != nil || !api.IsHealthy(ctx) {
		msg := "the Server API is not reachable yet"
		if err != nil {
			msg = err.Error()
		}
		return r.setStatus(ctx, tok, enrollmentTokenPending, "APIUnavailable", msg, 30*time.Second)
	}

	address := tok.Spec.Address
	if address == "" {
		address = wazuh5.NamesFor(target.Name).ManagerAgents() + "." + target.Namespace + ".svc"
	}
	ttl := tok.Spec.TTL
	if ttl == "" {
		ttl = "30d"
	}
	specHash, err := patch.ComputeSpecHash(struct {
		Address, TTL, Description, Cluster string
		MaxUses                            int64
	}{address, ttl, tok.Spec.Description, r.clusterKey(tok).String(), tok.Spec.MaxUses})
	if err != nil {
		return ctrl.Result{}, err
	}

	secretName := tok.Spec.SecretName
	if secretName == "" {
		secretName = tok.Name
	}
	secret := &corev1.Secret{}
	secretErr := r.Get(ctx, client.ObjectKey{Namespace: tok.Namespace, Name: secretName}, secret)
	if secretErr != nil && !apierrors.IsNotFound(secretErr) {
		return ctrl.Result{}, secretErr
	}

	now := r.Now()
	reason, err := r.renewalReason(ctx, api, tok, specHash, secretErr == nil && len(secret.Data[EnrollmentTokenSecretKey]) > 0, now)
	if err != nil {
		return r.setStatus(ctx, tok, enrollmentTokenPending, "APIUnavailable", err.Error(), 30*time.Second)
	}
	if reason != "" {
		minted, err := api.CreateEnrollmentToken(ctx, adapters.EnrollmentTokenRequest{
			Address: address, TTL: ttl, MaxUses: tok.Spec.MaxUses, Description: tok.Spec.Description,
		})
		if err != nil {
			r.Recorder.Event(tok, corev1.EventTypeWarning, "MintFailed", err.Error())
			return r.setStatus(ctx, tok, enrollmentTokenFailed, "MintFailed", err.Error(), 5*time.Minute)
		}
		if err := r.writeSecret(ctx, tok, secretName, minted.Token); err != nil {
			// The new token is not stored anywhere: revoke it rather than leave it valid.
			_ = api.RevokeEnrollmentToken(ctx, minted.ID)
			return ctrl.Result{}, err
		}
		previous := tok.Status.TokenID
		tok.Status.TokenID, tok.Status.Address, tok.Status.SpecHash = minted.ID, address, specHash
		tok.Status.IssuedAt, tok.Status.ExpiresAt = &metav1.Time{Time: now}, &metav1.Time{Time: minted.Expires}
		if previous != "" {
			if err := api.RevokeEnrollmentToken(ctx, previous); err != nil {
				log.FromContext(ctx).Error(err, "revoke the previous enrollment token", "id", previous)
			}
		}
		r.Recorder.Event(tok, corev1.EventTypeNormal, "Minted", "enrollment token minted: "+reason)
	}

	return r.setStatus(ctx, tok, enrollmentTokenReady, "Minted",
		fmt.Sprintf("token for %s in Secret %s", tok.Status.Address, secretName), r.nextCheck(tok, now))
}

// renewalReason tells why a new token is needed, or "" when the current one is good.
func (r *WazuhEnrollmentTokenReconciler) renewalReason(ctx context.Context, api EnrollmentTokenAPI,
	tok *wazuhv1alpha1.WazuhEnrollmentToken, specHash string, stored bool, now time.Time) (string, error) {
	st := tok.Status
	switch {
	case st.TokenID == "" || st.IssuedAt == nil || st.ExpiresAt == nil:
		return "no token yet", nil
	case !stored:
		return "the Secret holds no token", nil
	case st.SpecHash != specHash:
		return "the spec changed", nil
	case !now.Before(renewAt(st.IssuedAt.Time, st.ExpiresAt.Time)):
		return "the token expires soon", nil
	}
	info, err := api.GetEnrollmentToken(ctx, st.TokenID)
	if err != nil {
		return "", err
	}
	switch {
	case info == nil:
		return "the manager does not know the token", nil
	case info.Revoked:
		return "the token was revoked", nil
	case info.MaxUses > 0 && info.Uses >= info.MaxUses:
		return "the token has no use left", nil
	}
	return "", nil
}

// renewAt is when a fifth of the token lifetime is left.
func renewAt(issued, expires time.Time) time.Time {
	return expires.Add(-expires.Sub(issued) / 5)
}

func (r *WazuhEnrollmentTokenReconciler) nextCheck(tok *wazuhv1alpha1.WazuhEnrollmentToken, now time.Time) time.Duration {
	next := enrollmentTokenRecheck
	if tok.Status.IssuedAt != nil && tok.Status.ExpiresAt != nil {
		if d := renewAt(tok.Status.IssuedAt.Time, tok.Status.ExpiresAt.Time).Sub(now); d < next {
			next = max(d, time.Minute)
		}
	}
	return next
}

func (r *WazuhEnrollmentTokenReconciler) writeSecret(ctx context.Context, tok *wazuhv1alpha1.WazuhEnrollmentToken, name, token string) error {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: tok.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, s, func() error {
		if !metav1.IsControlledBy(s, tok) && s.ResourceVersion != "" {
			return fmt.Errorf("secret %s exists and is not owned by this WazuhEnrollmentToken", name)
		}
		s.Type = corev1.SecretTypeOpaque
		s.Data = map[string][]byte{EnrollmentTokenSecretKey: []byte(token)}
		return controllerutil.SetControllerReference(tok, s, r.Scheme())
	})
	return err
}

// revokeOnDelete revokes the current token. A cluster that is gone or unreachable does
// not block the deletion: its tokens are gone with it, or expire.
func (r *WazuhEnrollmentTokenReconciler) revokeOnDelete(ctx context.Context, tok *wazuhv1alpha1.WazuhEnrollmentToken) error {
	if tok.Status.TokenID == "" {
		return nil
	}
	target, err := r.resolve(ctx, tok)
	if err != nil {
		return client.IgnoreNotFound(err)
	}
	api, err := r.NewAPI(ctx, r.Client, target)
	if err == nil && api.IsHealthy(ctx) {
		return api.RevokeEnrollmentToken(ctx, tok.Status.TokenID)
	}
	log.FromContext(ctx).Info("Server API unreachable: the enrollment token is left to expire", "id", tok.Status.TokenID)
	return nil
}

func (r *WazuhEnrollmentTokenReconciler) clusterKey(tok *wazuhv1alpha1.WazuhEnrollmentToken) client.ObjectKey {
	ns := tok.Spec.ClusterRef.Namespace
	if ns == "" {
		ns = tok.Namespace
	}
	return client.ObjectKey{Namespace: ns, Name: tok.Spec.ClusterRef.Name}
}

func (r *WazuhEnrollmentTokenReconciler) resolve(ctx context.Context, tok *wazuhv1alpha1.WazuhEnrollmentToken) (*clustertarget.Target, error) {
	key := r.clusterKey(tok)
	return clustertarget.Resolve(ctx, r.Client, wazuhv1.ClusterTargetRef{
		WazuhClusterRef: wazuhv1.WazuhClusterRef{Name: key.Name, Namespace: key.Namespace},
		Kind:            wazuhv1.ClusterKindWazuhClusterV5,
	})
}

func (r *WazuhEnrollmentTokenReconciler) setStatus(ctx context.Context, tok *wazuhv1alpha1.WazuhEnrollmentToken,
	phase, reason, msg string, requeue time.Duration) (ctrl.Result, error) {
	tok.Status.ObservedGeneration = tok.Generation
	tok.Status.Phase, tok.Status.Message = phase, msg
	status := metav1.ConditionFalse
	if phase == enrollmentTokenReady {
		status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&tok.Status.Conditions, metav1.Condition{
		Type: "Ready", Status: status, Reason: reason, Message: msg, ObservedGeneration: tok.Generation,
	})
	if err := r.Status().Update(ctx, tok); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{Requeue: true}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// SetupWithManager registers the controller.
func (r *WazuhEnrollmentTokenReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.NewAPI == nil {
		r.NewAPI = func(ctx context.Context, c client.Client, t *clustertarget.Target) (EnrollmentTokenAPI, error) {
			return wazuhreconciler.NewWazuhAPIClient(ctx, c, t)
		}
	}
	if r.Now == nil {
		r.Now = time.Now
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&wazuhv1alpha1.WazuhEnrollmentToken{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&corev1.Secret{}).
		Named("wazuhenrollmenttoken").
		Complete(r)
}
