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
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/opensearch/security"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5/content"
)

// contentFinalizer keeps a content object until it is gone from the indexer.
const contentFinalizer = "resources.wazuh.com/content-v5"

// contentResync is how often the content is checked for changes made outside
// the operator, such as in the Wazuh dashboard.
const contentResync = 5 * time.Minute

// WazuhContentV5Reconciler writes the detection content of a WazuhClusterV5
// (WazuhIntegrationV5, WazuhKVDB, WazuhDecoderV5, WazuhRuleV5) to the Content
// Manager of its indexer and promotes it to the custom space. Requests name
// the cluster: all its content is handled in one pass, in dependency order,
// with one promotion.
type WazuhContentV5Reconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder
	// ContentHTTP returns an indexer client of the cluster; tests replace it.
	ContentHTTP func(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) (content.HTTP, error)
}

// contentEntry is one content object of the cluster.
type contentEntry struct {
	obj    client.Object
	status *wazuhv1alpha1.ContentV5Status
	before wazuhv1alpha1.ContentV5Status
	kind   content.Kind
	// name is unique per kind in a space: the Content Manager refuses a second one.
	name string
	// integration is the WazuhIntegrationV5 of a decoder, rule or KVDB.
	integration *contentEntry
	// body returns the create body, or the update body when current is set.
	body func(integrationID string, current *content.Document) (any, error)
	err  error
	// released is set once the object is gone from the indexer.
	released bool
}

func (e *contentEntry) deleting() bool { return !e.obj.GetDeletionTimestamp().IsZero() }

func (e *contentEntry) fail(format string, args ...any) {
	if e.err == nil {
		e.err = fmt.Errorf(format, args...)
	}
}

// contentSet is the content of one cluster.
type contentSet struct {
	integrations []*contentEntry
	kvdbs        []*contentEntry
	decoders     []*contentEntry
	rules        []*contentEntry
}

func (s *contentSet) children() []*contentEntry {
	return append(append(append([]*contentEntry{}, s.kvdbs...), s.decoders...), s.rules...)
}

func (s *contentSet) all() []*contentEntry {
	return append(append([]*contentEntry{}, s.integrations...), s.children()...)
}

// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhintegrationsv5;wazuhdecodersv5;wazuhrulesv5;wazuhkvdbs,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhintegrationsv5/status;wazuhdecodersv5/status;wazuhrulesv5/status;wazuhkvdbs/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=resources.wazuh.com,resources=wazuhintegrationsv5/finalizers;wazuhdecodersv5/finalizers;wazuhrulesv5/finalizers;wazuhkvdbs/finalizers,verbs=update

// Reconcile syncs the content of one WazuhClusterV5.
func (r *WazuhContentV5Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	set, err := r.collect(ctx, req.NamespacedName)
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(set.all()) == 0 {
		return ctrl.Result{}, nil
	}

	cluster := &wazuhv1alpha1.WazuhClusterV5{}
	if err := r.Get(ctx, req.NamespacedName, cluster); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		cluster = nil
	}
	if cluster == nil || !cluster.DeletionTimestamp.IsZero() {
		// The content lives in the cluster's indexer and goes with it.
		return ctrl.Result{}, r.releaseAll(ctx, set)
	}

	for _, e := range set.all() {
		if !e.deleting() && controllerutil.AddFinalizer(e.obj, contentFinalizer) {
			if err := r.Update(ctx, e.obj); err != nil {
				return ctrl.Result{}, err
			}
		}
	}

	if cluster.Status.Phase != PhaseV5Ready {
		for _, e := range set.all() {
			e.status.Phase, e.status.Message = wazuhv1alpha1.ContentPhasePending, "waiting for the cluster to be ready"
		}
		return ctrl.Result{RequeueAfter: 30 * time.Second}, r.writeStatuses(ctx, set)
	}

	httpClient, err := r.contentHTTP(ctx, cluster)
	if err != nil {
		return ctrl.Result{}, err
	}
	api := &content.Client{HTTP: httpClient}

	changed, err := r.sync(ctx, api, set)
	if err != nil {
		return ctrl.Result{}, err
	}
	promoted, promoteErr := promoteContent(ctx, api)
	if errors.Is(promoteErr, content.ErrStalePromotion) {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, r.writeStatuses(ctx, set)
	}
	for _, e := range set.all() {
		switch {
		case e.released:
		case e.err != nil:
			e.status.Phase, e.status.Message = wazuhv1alpha1.ContentPhaseFailed, e.err.Error()
		case promoteErr != nil:
			e.status.Phase, e.status.Message = wazuhv1alpha1.ContentPhaseFailed, "promotion failed: "+promoteErr.Error()
		case e.deleting():
			e.status.Phase, e.status.Message = wazuhv1alpha1.ContentPhasePending, "being removed"
		default:
			e.status.Phase, e.status.Message = wazuhv1alpha1.ContentPhaseSynced, ""
		}
	}
	if err := r.writeStatuses(ctx, set); err != nil {
		return ctrl.Result{}, err
	}
	if promoteErr != nil {
		r.event(cluster, corev1.EventTypeWarning, "ContentPromotionFailed", promoteErr.Error())
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}
	if promoted {
		r.event(cluster, corev1.EventTypeNormal, "ContentPromoted", "custom content promoted to the custom space")
	} else if changed {
		log.FromContext(ctx).Info("content written but nothing to promote")
	}
	return ctrl.Result{RequeueAfter: contentResync}, nil
}

// promoteContent promotes draft to test, then test to custom.
func promoteContent(ctx context.Context, api *content.Client) (bool, error) {
	toTest, err := api.Promote(ctx, content.SpaceDraft)
	if err != nil {
		return false, err
	}
	toCustom, err := api.Promote(ctx, content.SpaceTest)
	return toTest || toCustom, err
}

// sync writes and deletes the content in the draft space. It returns true
// when it changed anything there.
func (r *WazuhContentV5Reconciler) sync(ctx context.Context, api *content.Client, set *contentSet) (bool, error) {
	changed := false
	ensure := func(entries []*contentEntry) {
		for _, e := range entries {
			if e.deleting() {
				continue
			}
			wrote, err := ensureContent(ctx, api, e)
			if err != nil {
				e.fail("%v", err)
			}
			changed = changed || wrote
		}
	}
	ensure(set.integrations)
	ensure(set.kvdbs)
	ensure(set.decoders)
	ensure(set.rules)

	rootChanged, err := syncRootDecoder(ctx, api, set)
	if err != nil {
		return changed, err
	}
	changed = changed || rootChanged

	// Children first: an integration cannot go while it holds content.
	for _, entries := range [][]*contentEntry{set.rules, set.decoders, set.kvdbs} {
		for _, e := range entries {
			if !e.deleting() {
				continue
			}
			if e.status.ID != "" {
				if err := api.Delete(ctx, e.kind, e.status.ID); err != nil {
					e.fail("delete: %v", err)
					continue
				}
				changed = true
			}
			if err := r.release(ctx, e); err != nil {
				return changed, err
			}
		}
	}
	for _, e := range set.integrations {
		if !e.deleting() {
			continue
		}
		var left []string
		for _, child := range set.children() {
			if child.integration == e && !child.released {
				left = append(left, child.obj.GetName())
			}
		}
		if len(left) > 0 {
			e.fail("still used by %s", strings.Join(left, ", "))
			continue
		}
		if e.status.ID != "" {
			if err := api.Delete(ctx, e.kind, e.status.ID); err != nil {
				e.fail("delete: %v", err)
				continue
			}
			changed = true
		}
		if err := r.release(ctx, e); err != nil {
			return changed, err
		}
	}

	// Writing children changes the hash of their integration.
	if changed {
		if err := api.Refresh(ctx, content.Integrations); err != nil {
			return changed, err
		}
		for _, e := range set.integrations {
			if e.deleting() || e.status.ID == "" {
				continue
			}
			doc, err := api.Get(ctx, e.kind, e.status.ID)
			if err != nil {
				return changed, err
			}
			if doc != nil {
				e.status.Hash = doc.Hash
			}
		}
	}
	return changed, nil
}

// ensureContent creates the resource, or rewrites it when the spec changed or
// someone else changed it. It returns true when it wrote to the draft space.
func ensureContent(ctx context.Context, api *content.Client, e *contentEntry) (bool, error) {
	integrationID := ""
	if e.integration != nil {
		if e.integration.deleting() {
			return false, fmt.Errorf("integration %s is being deleted", e.integration.obj.GetName())
		}
		if e.integration.status.ID == "" {
			return false, fmt.Errorf("waiting for integration %s", e.integration.obj.GetName())
		}
		integrationID = e.integration.status.ID
	}

	var current *content.Document
	if e.status.ID != "" {
		doc, err := api.Get(ctx, e.kind, e.status.ID)
		if err != nil {
			return false, err
		}
		current = doc
	}
	if current == nil {
		body, err := e.body(integrationID, nil)
		if err != nil {
			return false, err
		}
		id, err := api.Create(ctx, e.kind, body)
		switch {
		case errors.Is(err, content.ErrExists):
			// Created by an earlier pass whose status was lost, or by hand:
			// take it over.
			doc, findErr := api.FindByName(ctx, e.kind, e.name)
			if findErr != nil || doc == nil {
				return false, err
			}
			current = doc
			e.status.ID = doc.ID
		case err != nil:
			return false, err
		default:
			e.status.ID = id
			return true, recordHash(ctx, api, e)
		}
	}
	if current.Hash == e.status.Hash && e.status.ObservedGeneration == e.obj.GetGeneration() {
		return false, nil
	}
	body, err := e.body(integrationID, current)
	if err != nil {
		return false, err
	}
	if err := api.Update(ctx, e.kind, e.status.ID, body); err != nil {
		return false, err
	}
	return true, recordHash(ctx, api, e)
}

func recordHash(ctx context.Context, api *content.Client, e *contentEntry) error {
	e.status.ObservedGeneration = e.obj.GetGeneration()
	if err := api.Refresh(ctx, e.kind); err != nil {
		return err
	}
	doc, err := api.Get(ctx, e.kind, e.status.ID)
	if err != nil {
		return err
	}
	if doc != nil {
		e.status.Hash = doc.Hash
	}
	return nil
}

// syncRootDecoder points the draft policy at the decoder marked root, or
// unsets it when that decoder is being deleted.
func syncRootDecoder(ctx context.Context, api *content.Client, set *contentSet) (bool, error) {
	var roots []*contentEntry
	for _, d := range set.decoders {
		if obj, ok := d.obj.(*wazuhv1alpha1.WazuhDecoderV5); ok && !d.deleting() && obj.Spec.Root {
			roots = append(roots, d)
		}
	}
	if len(roots) > 1 {
		names := make([]string, 0, len(roots))
		for _, d := range roots {
			names = append(names, d.obj.GetName())
		}
		for _, d := range roots {
			d.fail("only one decoder of a cluster can be root: %s", strings.Join(names, ", "))
		}
		return false, nil
	}
	current, err := api.RootDecoder(ctx)
	if err != nil {
		return false, err
	}
	want := ""
	if len(roots) == 1 {
		if roots[0].status.ID == "" {
			return false, nil
		}
		want = roots[0].status.ID
	} else {
		// Leave a root decoder that is not ours alone.
		ours := false
		for _, d := range set.decoders {
			if d.deleting() && d.status.ID != "" && d.status.ID == current {
				ours = true
			}
		}
		if !ours {
			return false, nil
		}
	}
	if current == want {
		return false, nil
	}
	return true, api.SetRootDecoder(ctx, want)
}

// release removes the finalizer of an object gone from the indexer.
func (r *WazuhContentV5Reconciler) release(ctx context.Context, e *contentEntry) error {
	e.released = true
	if controllerutil.RemoveFinalizer(e.obj, contentFinalizer) {
		return client.IgnoreNotFound(r.Update(ctx, e.obj))
	}
	return nil
}

func (r *WazuhContentV5Reconciler) releaseAll(ctx context.Context, set *contentSet) error {
	for _, e := range set.all() {
		if e.deleting() {
			if err := r.release(ctx, e); err != nil {
				return err
			}
			continue
		}
		e.status.Phase, e.status.Message = wazuhv1alpha1.ContentPhasePending, "cluster not found"
	}
	return r.writeStatuses(ctx, set)
}

func (r *WazuhContentV5Reconciler) writeStatuses(ctx context.Context, set *contentSet) error {
	for _, e := range set.all() {
		if e.released || *e.status == e.before {
			continue
		}
		if err := client.IgnoreNotFound(r.Status().Update(ctx, e.obj)); err != nil {
			return err
		}
	}
	return nil
}

func (r *WazuhContentV5Reconciler) event(c *wazuhv1alpha1.WazuhClusterV5, kind, reason, msg string) {
	if r.Recorder != nil {
		r.Recorder.Event(c, kind, reason, msg)
	}
}

func (r *WazuhContentV5Reconciler) contentHTTP(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) (content.HTTP, error) {
	if r.ContentHTTP != nil {
		return r.ContentHTTP(ctx, c)
	}
	return security.NewOpenSearchClientFactory(r.Client).GetClientForClusterRef(ctx, wazuhv1.ClusterTargetRef{
		WazuhClusterRef: wazuhv1.WazuhClusterRef{Name: c.Name, Namespace: c.Namespace},
		Kind:            wazuhv1.ClusterKindWazuhClusterV5,
	})
}

// integrationCluster is the cluster an integration belongs to.
func integrationCluster(i *wazuhv1alpha1.WazuhIntegrationV5) types.NamespacedName {
	ns := i.Spec.ClusterRef.Namespace
	if ns == "" {
		ns = i.Namespace
	}
	return types.NamespacedName{Namespace: ns, Name: i.Spec.ClusterRef.Name}
}

// collect gathers the content of a cluster: its integrations, and the KVDBs,
// decoders and rules that name one of them.
func (r *WazuhContentV5Reconciler) collect(ctx context.Context, cluster types.NamespacedName) (*contentSet, error) {
	set := &contentSet{}
	integrations := &wazuhv1alpha1.WazuhIntegrationV5List{}
	if err := r.List(ctx, integrations); err != nil {
		return nil, err
	}
	byName := map[types.NamespacedName]*contentEntry{}
	titles := map[*contentEntry]string{}
	for i := range integrations.Items {
		obj := &integrations.Items[i]
		if integrationCluster(obj) != cluster {
			continue
		}
		e := &contentEntry{obj: obj, status: &obj.Status, before: obj.Status, kind: content.Integrations,
			name: content.IntegrationTitle(obj)}
		e.body = func(_ string, current *content.Document) (any, error) {
			return map[string]any{"resource": content.IntegrationResource(obj, current)}, nil
		}
		set.integrations = append(set.integrations, e)
		byName[client.ObjectKeyFromObject(obj)] = e
		titles[e] = e.name
	}
	if len(set.integrations) == 0 {
		return set, nil
	}
	parent := func(namespace, name string) *contentEntry {
		return byName[types.NamespacedName{Namespace: namespace, Name: name}]
	}
	child := func(integrationID string, current *content.Document, res map[string]any, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		if current != nil {
			return map[string]any{"resource": res}, nil
		}
		return map[string]any{"integration": integrationID, "resource": res}, nil
	}

	kvdbs := &wazuhv1alpha1.WazuhKVDBList{}
	if err := r.List(ctx, kvdbs); err != nil {
		return nil, err
	}
	for i := range kvdbs.Items {
		obj := &kvdbs.Items[i]
		p := parent(obj.Namespace, obj.Spec.IntegrationRef.Name)
		if p == nil {
			continue
		}
		e := &contentEntry{obj: obj, status: &obj.Status, before: obj.Status, kind: content.KVDBs,
			name: content.KVDBTitle(obj), integration: p}
		e.body = func(id string, current *content.Document) (any, error) {
			res, err := content.KVDBResource(obj)
			return child(id, current, res, err)
		}
		set.kvdbs = append(set.kvdbs, e)
	}

	decoders := &wazuhv1alpha1.WazuhDecoderV5List{}
	if err := r.List(ctx, decoders); err != nil {
		return nil, err
	}
	for i := range decoders.Items {
		obj := &decoders.Items[i]
		p := parent(obj.Namespace, obj.Spec.IntegrationRef.Name)
		if p == nil {
			continue
		}
		e := &contentEntry{obj: obj, status: &obj.Status, before: obj.Status, kind: content.Decoders,
			name: content.DecoderName(obj), integration: p}
		e.body = func(id string, current *content.Document) (any, error) {
			res, err := content.DecoderResource(obj)
			return child(id, current, res, err)
		}
		set.decoders = append(set.decoders, e)
	}

	rules := &wazuhv1alpha1.WazuhRuleV5List{}
	if err := r.List(ctx, rules); err != nil {
		return nil, err
	}
	for i := range rules.Items {
		obj := &rules.Items[i]
		p := parent(obj.Namespace, obj.Spec.IntegrationRef.Name)
		if p == nil {
			continue
		}
		title := titles[p]
		e := &contentEntry{obj: obj, status: &obj.Status, before: obj.Status, kind: content.Rules,
			name: content.RuleTitle(obj), integration: p}
		e.body = func(id string, current *content.Document) (any, error) {
			res, err := content.RuleResource(obj, title)
			return child(id, current, res, err)
		}
		set.rules = append(set.rules, e)
	}

	// A stable order keeps the writes, and so the promotions, reproducible.
	for _, entries := range [][]*contentEntry{set.integrations, set.kvdbs, set.decoders, set.rules} {
		sort.Slice(entries, func(a, b int) bool {
			return client.ObjectKeyFromObject(entries[a].obj).String() < client.ObjectKeyFromObject(entries[b].obj).String()
		})
	}
	return set, nil
}

// clusterOfIntegration maps an integration to its cluster.
func clusterOfIntegration(_ context.Context, obj client.Object) []reconcile.Request {
	i, ok := obj.(*wazuhv1alpha1.WazuhIntegrationV5)
	if !ok {
		return nil
	}
	return []reconcile.Request{{NamespacedName: integrationCluster(i)}}
}

// clusterOfChild maps a KVDB, decoder or rule to the cluster of its integration.
func (r *WazuhContentV5Reconciler) clusterOfChild(ctx context.Context, obj client.Object) []reconcile.Request {
	var ref string
	switch o := obj.(type) {
	case *wazuhv1alpha1.WazuhKVDB:
		ref = o.Spec.IntegrationRef.Name
	case *wazuhv1alpha1.WazuhDecoderV5:
		ref = o.Spec.IntegrationRef.Name
	case *wazuhv1alpha1.WazuhRuleV5:
		ref = o.Spec.IntegrationRef.Name
	default:
		return nil
	}
	i := &wazuhv1alpha1.WazuhIntegrationV5{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: obj.GetNamespace(), Name: ref}, i); err != nil {
		return nil
	}
	return []reconcile.Request{{NamespacedName: integrationCluster(i)}}
}

// contentChanged passes spec changes and deletions, not status writes.
var contentChanged = predicate.Or(predicate.GenerationChangedPredicate{}, predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		return e.ObjectOld.GetDeletionTimestamp().IsZero() && !e.ObjectNew.GetDeletionTimestamp().IsZero()
	},
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
})

// clusterPhaseChanged passes a cluster that appears, goes, or changes phase.
var clusterPhaseChanged = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		oldC, okOld := e.ObjectOld.(*wazuhv1alpha1.WazuhClusterV5)
		newC, okNew := e.ObjectNew.(*wazuhv1alpha1.WazuhClusterV5)
		return okOld && okNew && (oldC.Status.Phase != newC.Status.Phase ||
			oldC.DeletionTimestamp.IsZero() != newC.DeletionTimestamp.IsZero())
	},
}

// SetupWithManager registers the controller.
func (r *WazuhContentV5Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("wazuhcontentv5").
		For(&wazuhv1alpha1.WazuhClusterV5{}, builder.WithPredicates(clusterPhaseChanged)).
		Watches(&wazuhv1alpha1.WazuhIntegrationV5{}, handler.EnqueueRequestsFromMapFunc(clusterOfIntegration),
			builder.WithPredicates(contentChanged)).
		Watches(&wazuhv1alpha1.WazuhKVDB{}, handler.EnqueueRequestsFromMapFunc(r.clusterOfChild),
			builder.WithPredicates(contentChanged)).
		Watches(&wazuhv1alpha1.WazuhDecoderV5{}, handler.EnqueueRequestsFromMapFunc(r.clusterOfChild),
			builder.WithPredicates(contentChanged)).
		Watches(&wazuhv1alpha1.WazuhRuleV5{}, handler.EnqueueRequestsFromMapFunc(r.clusterOfChild),
			builder.WithPredicates(contentChanged)).
		Complete(r)
}
