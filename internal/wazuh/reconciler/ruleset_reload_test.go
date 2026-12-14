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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/adapters"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

type fakeReloadAPI struct {
	files           map[string]string // "<kind>/<file>" -> content the master serves
	synced          bool
	clusterRestarts int
	managerRestarts int
	clusterErr      error
	reloads         int
	reloadErr       error
	uploads         []string
}

func (f *fakeReloadAPI) UploadRulesetFile(_ context.Context, kind adapters.RulesetKind, name, content string) error {
	f.uploads = append(f.uploads, string(kind)+"/"+name)
	f.files[string(kind)+"/"+name] = content
	return nil
}

func (f *fakeReloadAPI) GetRulesetFile(_ context.Context, kind adapters.RulesetKind, name string) (string, error) {
	content, ok := f.files[string(kind)+"/"+name]
	if !ok {
		return "", fmt.Errorf("x: %w", adapters.ErrRulesetFileNotFound)
	}
	return content, nil
}

func (f *fakeReloadAPI) RulesetSynchronized(context.Context) (bool, error) { return f.synced, nil }

func (f *fakeReloadAPI) RestartCluster(context.Context) (*adapters.RestartResponse, error) {
	f.clusterRestarts++
	return &adapters.RestartResponse{}, f.clusterErr
}

func (f *fakeReloadAPI) RestartManager(context.Context) (*adapters.RestartResponse, error) {
	f.managerRestarts++
	return &adapters.RestartResponse{}, nil
}

func (f *fakeReloadAPI) ReloadAnalysisd(context.Context) error {
	f.reloads++
	return f.reloadErr
}

func cdbInfo(name, content string) CDBListConfigMapInfo {
	return CDBListConfigMapInfo{ConfigMapName: "cm-" + name, FileName: name, Key: name, Mode: cdbDeliveryConfigMap, ContentHash: computeCDBListHash(content)}
}

// newReloadFixture returns a reconciler whose client holds the master StatefulSet and, for
// each list in configMaps, its content ConfigMap "cm-<list>".
func newReloadFixture(t *testing.T, annotations map[string]string, configMaps map[string]string) (*ClusterReconciler, *appsv1.StatefulSet) {
	t.Helper()
	scheme := runtime.NewScheme()
	_ = appsv1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "c-manager-master", Namespace: "ns", Annotations: annotations}}
	b := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sts)
	for list, content := range configMaps {
		b = b.WithObjects(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cm-" + list, Namespace: "ns"}, Data: map[string]string{list: content}})
	}
	c := b.Build()
	got := &appsv1.StatefulSet{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: sts.Name, Namespace: sts.Namespace}, got); err != nil {
		t.Fatal(err)
	}
	return &ClusterReconciler{Client: c}, got
}

func reloadAnnotations(t *testing.T, r *ClusterReconciler, sts *appsv1.StatefulSet) map[string]string {
	t.Helper()
	got := &appsv1.StatefulSet{}
	if err := r.Get(context.Background(), types.NamespacedName{Name: sts.Name, Namespace: sts.Namespace}, got); err != nil {
		t.Fatal(err)
	}
	return got.Annotations
}

func TestRulesetContentHash(t *testing.T) {
	a, b := cdbInfo("a", "1:x\n"), cdbInfo("b", "2:y\n")
	fetched := CDBListConfigMapInfo{FileName: "big", Mode: cdbDeliveryInitFetch, ContentHash: computeCDBListHash("k:\n"), ListCRName: "big", ListCRNamespace: "ns"}
	fetchedSub := CDBListConfigMapInfo{FileName: "dir/big", Mode: cdbDeliveryInitFetch, ContentHash: computeCDBListHash("k:\n")}
	rule := RuleConfigMapInfo{ConfigMapName: "cm-r", FileName: "r.xml", ContentHash: computeContentHash("<group/>")}
	decoder := DecoderConfigMapInfo{ConfigMapName: "cm-d", FileName: "d.xml", ContentHash: computeContentHash("<decoder/>")}
	hash := func(rules []RuleConfigMapInfo, decoders []DecoderConfigMapInfo, lists ...CDBListConfigMapInfo) string {
		return rulesetContentHash(rulesetFiles(rules, decoders, lists))
	}
	if hash(nil, nil, a, b, fetched) != hash(nil, nil, fetched, b, a) {
		t.Error("hash depends on the order")
	}
	changedFetch := fetched
	changedFetch.ContentHash = computeCDBListHash("k2:\n")
	if hash(nil, nil, a, fetched) == hash(nil, nil, a, changedFetch) {
		t.Error("hash ignores an init-fetch list content change")
	}
	if hash(nil, nil, a, b) == hash(nil, nil, a, cdbInfo("b", "2:z\n")) {
		t.Error("hash ignores a list content change")
	}
	changedRule := rule
	changedRule.ContentHash = computeContentHash("<group name=\"x\"/>")
	if hash([]RuleConfigMapInfo{rule}, []DecoderConfigMapInfo{decoder}) == hash([]RuleConfigMapInfo{changedRule}, []DecoderConfigMapInfo{decoder}) {
		t.Error("hash ignores a rule content change")
	}
	if hash(nil, nil, fetchedSub, cdbInfo("dir/c", "3:z\n")) != "" {
		t.Error("hash of lists the API cannot update should be empty")
	}
}

// TestReconcileRulesetReloadAdoptsUnknownState asserts a StatefulSet without the content
// annotation (new, or created by an older operator) records the current content without
// restarting anything: its pods loaded that content at start.
func TestSupportsAnalysisdReload(t *testing.T) {
	for v, want := range map[string]bool{"4.9.0": false, "4.12.1": false, "4.13.0": true, "4.14.8": true, "5.0.0": true, "": false} {
		if got := supportsAnalysisdReload(v); got != want {
			t.Errorf("supportsAnalysisdReload(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestReconcileRulesetReloadAdoptsUnknownState(t *testing.T) {
	r, sts := newReloadFixture(t, nil, nil)
	infos := []CDBListConfigMapInfo{cdbInfo("a", "1:x\n")}
	if err := r.reconcileRulesetReload(context.Background(), &wazuhv1.WazuhCluster{}, sts, rulesetFiles(nil, nil, infos)); err != nil {
		t.Fatal(err)
	}
	if got := reloadAnnotations(t, r, sts)[constants.AnnotationRulesetContentHash]; got != rulesetContentHash(rulesetFiles(nil, nil, infos)) {
		t.Errorf("content hash annotation = %q, want %q", got, rulesetContentHash(rulesetFiles(nil, nil, infos)))
	}
}

func TestReloadRuleset(t *testing.T) {
	now := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	// "dir/c" sits in a subdirectory: the API cannot update it, a change rolls the pods.
	infos := []CDBListConfigMapInfo{cdbInfo("a", "1:new\n"), cdbInfo("b", "2:y\n"), cdbInfo("dir/c", "3:z\n")}
	want := rulesetContentHash(rulesetFiles(nil, nil, infos))
	current := map[string]string{"a": "1:new\n", "b": "2:y\n"}
	lagging := map[string]string{"a": "1:old\n", "b": "2:y\n"}

	for _, tc := range []struct {
		name            string
		version         string
		configMaps      map[string]string // ConfigMap content per list
		files           map[string]string // content the master serves
		synced          bool
		pendingSince    string
		clusterErr      error
		reloadErr       error
		wantErr         bool
		wantUploads     int
		wantReloads     int
		wantRestarts    int
		wantManager     int
		wantApplied     string
		wantPendingFrom string
	}{
		{name: "master serves the old content: upload it, then wait for the workers",
			configMaps: current, files: map[string]string{"lists/a": "1:old\n", "lists/b": "2:y\n"}, synced: false,
			wantUploads: 1, wantApplied: "old", wantPendingFrom: now.Format(time.RFC3339)},
		{name: "list missing on the master: upload it and restart once the nodes are in sync",
			configMaps: current, files: map[string]string{"lists/b": "2:y\n"}, synced: true,
			wantUploads: 1, wantRestarts: 1, wantApplied: want},
		{name: "ConfigMap not updated yet: wait",
			configMaps: lagging, files: map[string]string{"lists/a": "1:old\n", "lists/b": "2:y\n"}, synced: true, pendingSince: now.Add(-time.Minute).Format(time.RFC3339),
			wantApplied: "old", wantPendingFrom: now.Add(-time.Minute).Format(time.RFC3339)},
		{name: "a worker is not in sync yet: wait",
			configMaps: current, files: map[string]string{"lists/a": "1:new\n", "lists/b": "2:y\n"}, synced: false,
			wantApplied: "old", wantPendingFrom: now.Format(time.RFC3339)},
		{name: "every node holds the new content: one cluster restart",
			configMaps: current, files: map[string]string{"lists/a": "1:new\n", "lists/b": "2:y\n"}, synced: true, pendingSince: now.Add(-time.Minute).Format(time.RFC3339),
			wantRestarts: 1, wantApplied: want},
		{name: "still stale after the max wait: restart anyway",
			configMaps: lagging, files: map[string]string{"lists/a": "1:old\n", "lists/b": "2:y\n"}, synced: true, pendingSince: now.Add(-rulesetReloadMaxWait).Format(time.RFC3339),
			wantRestarts: 1, wantApplied: want},
		{name: "cluster restart rejected: restart the manager",
			configMaps: current, files: map[string]string{"lists/a": "1:new\n", "lists/b": "2:y\n"}, synced: true, clusterErr: errors.New("cluster restart failed with status 400"),
			wantRestarts: 1, wantManager: 1, wantApplied: want},
		{name: "4.13+: ruleset reload, no restart", version: "4.14.8",
			configMaps: current, files: map[string]string{"lists/a": "1:new\n", "lists/b": "2:y\n"}, synced: true,
			wantReloads: 1, wantApplied: want},
		{name: "4.13+ worker not in sync: wait, no reload", version: "4.13.0",
			configMaps: current, files: map[string]string{"lists/a": "1:new\n", "lists/b": "2:y\n"}, synced: false,
			wantApplied: "old", wantPendingFrom: now.Format(time.RFC3339)},
		{name: "reload endpoint missing: restart instead", version: "4.13.0", reloadErr: fmt.Errorf("analysisd reload: %w", adapters.ErrEndpointNotFound),
			configMaps: current, files: map[string]string{"lists/a": "1:new\n", "lists/b": "2:y\n"}, synced: true,
			wantReloads: 1, wantRestarts: 1, wantApplied: want},
		{name: "reload rejected: keep the old state and retry", version: "4.14.8", reloadErr: errors.New("analysisd reload failed on 1 node(s)"),
			configMaps: current, files: map[string]string{"lists/a": "1:new\n", "lists/b": "2:y\n"}, synced: true,
			wantErr: true, wantReloads: 1, wantApplied: "old"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ann := map[string]string{constants.AnnotationRulesetContentHash: "old"}
			if tc.pendingSince != "" {
				ann[constants.AnnotationRulesetReloadPendingSince] = tc.pendingSince
			}
			r, sts := newReloadFixture(t, ann, tc.configMaps)
			api := &fakeReloadAPI{files: tc.files, synced: tc.synced, clusterErr: tc.clusterErr, reloadErr: tc.reloadErr}
			cluster := &wazuhv1.WazuhCluster{ObjectMeta: metav1.ObjectMeta{Namespace: "ns"}, Spec: wazuhv1.WazuhClusterSpec{Version: tc.version}}
			err := r.reloadRuleset(context.Background(), cluster, sts, api, rulesetFiles(nil, nil, infos), want, now)
			if (err != nil) != tc.wantErr {
				t.Fatalf("reloadCDBLists error = %v, want error %v", err, tc.wantErr)
			}
			if len(api.uploads) != tc.wantUploads || api.reloads != tc.wantReloads {
				t.Errorf("uploads %v, reloads %d; want %d uploads, %d reloads", api.uploads, api.reloads, tc.wantUploads, tc.wantReloads)
			}
			if api.clusterRestarts != tc.wantRestarts || api.managerRestarts != tc.wantManager {
				t.Errorf("restarts: cluster %d manager %d, want %d %d", api.clusterRestarts, api.managerRestarts, tc.wantRestarts, tc.wantManager)
			}
			got := reloadAnnotations(t, r, sts)
			if got[constants.AnnotationRulesetContentHash] != tc.wantApplied {
				t.Errorf("applied hash = %q, want %q", got[constants.AnnotationRulesetContentHash], tc.wantApplied)
			}
			if got[constants.AnnotationRulesetReloadPendingSince] != tc.wantPendingFrom {
				t.Errorf("pending since = %q, want %q", got[constants.AnnotationRulesetReloadPendingSince], tc.wantPendingFrom)
			}
		})
	}
}

// TestCDBListRestartHash asserts a content change rolls the manager pods only for a list
// the API cannot update (in a subdirectory of etc/lists).
func TestCDBListRestartHash(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = wazuhv1.AddToScheme(scheme)
	list := func(name, listName, contentHash string) *wazuhv1.WazuhCDBList {
		return &wazuhv1.WazuhCDBList{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns"},
			Spec: wazuhv1.WazuhCDBListSpec{ListName: listName,
				ClusterRefs: []wazuhv1.WazuhClusterRef{{Name: "c", Namespace: "ns"}}},
			Status: wazuhv1.WazuhCDBListStatus{ContentHash: contentHash, ClusterStatuses: []wazuhv1.CDBListClusterStatus{{
				Name: "c", Namespace: "ns", Phase: wazuhv1.CDBListPhaseApplied, DeliveryMode: cdbDeliveryConfigMap,
				ConfigMapRef: &wazuhv1.ConfigMapReference{Name: "cm", Namespace: "ns"},
			}}},
		}
	}
	restartHash := func(lists ...*wazuhv1.WazuhCDBList) string {
		t.Helper()
		b := fake.NewClientBuilder().WithScheme(scheme)
		for _, l := range lists {
			b = b.WithObjects(l)
		}
		r := &CDBListReconciler{Client: b.Build()}
		_, hash, err := r.GetCDBListConfigMapsForCluster(context.Background(), "c", "ns")
		if err != nil {
			t.Fatal(err)
		}
		return hash
	}

	if restartHash(list("top", "ips", "h1")) != restartHash(list("top", "ips", "h2")) {
		t.Error("a content change of a list under etc/lists changes the restart hash")
	}
	if restartHash(list("sub", "ioc/ips", "h1")) == restartHash(list("sub", "ioc/ips", "h2")) {
		t.Error("a content change of a list in a subdirectory does not change the restart hash")
	}
	if restartHash(list("top", "ips", "h1")) == restartHash(list("top", "ips", "h1"), list("other", "users", "h1")) {
		t.Error("adding a list does not change the restart hash")
	}
}

// TestReloadRulesetInitFetchList asserts a list over the ConfigMap size limit is updated in
// place too: its source is fetched again, converted like at pod start, uploaded to the
// master and loaded with one ruleset reload, without restarting the pods.
func TestReloadRulesetInitFetchList(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	feed := "Evil.Example\nbad.test\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(feed))
	}))
	defer srv.Close()

	scheme := runtime.NewScheme()
	_ = appsv1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)
	_ = wazuhv1.AddToScheme(scheme)
	list := &wazuhv1.WazuhCDBList{
		ObjectMeta: metav1.ObjectMeta{Name: "domains", Namespace: "lists"},
		Spec: wazuhv1.WazuhCDBListSpec{ListName: "misp-domains", Format: wazuhv1.CDBListFormatKeyList,
			Source: &wazuhv1.CDBListSource{URL: srv.URL}},
	}
	converted := (&CDBListReconciler{}).formatRaw(feed, wazuhv1.CDBListFormatKeyList, 0)
	info := CDBListConfigMapInfo{FileName: "misp-domains", Mode: cdbDeliveryInitFetch, ContentHash: computeCDBListHash(converted),
		ListCRName: "domains", ListCRNamespace: "lists"}
	files := rulesetFiles(nil, nil, []CDBListConfigMapInfo{info})
	want := rulesetContentHash(files)

	for _, tc := range []struct {
		name        string
		served      map[string]string
		statusHash  string // ContentHash of the list status, if it differs from the feed
		wantUploads int
	}{
		{name: "master serves the content of the last pod start: upload the new one and reload",
			served: map[string]string{"lists/misp-domains": "old.test:\n"}, wantUploads: 1},
		{name: "master already serves it: reload only", served: map[string]string{"lists/misp-domains": converted}},
		{name: "feed moved on since the status hash: serve its newest content",
			served: map[string]string{"lists/misp-domains": "old.test:\n"}, statusHash: computeCDBListHash("older:\n"), wantUploads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "c-manager-master", Namespace: "ns",
				Annotations: map[string]string{constants.AnnotationRulesetContentHash: "old"}}}
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sts, list.DeepCopy()).Build()
			got := &appsv1.StatefulSet{}
			if err := c.Get(context.Background(), types.NamespacedName{Name: sts.Name, Namespace: sts.Namespace}, got); err != nil {
				t.Fatal(err)
			}
			r := &ClusterReconciler{Client: c, CDBListReconciler: &CDBListReconciler{Client: c, HTTPClient: srv.Client()}}
			tcFiles, tcWant := files, want
			if tc.statusHash != "" {
				i := info
				i.ContentHash = tc.statusHash
				tcFiles = rulesetFiles(nil, nil, []CDBListConfigMapInfo{i})
				tcWant = rulesetContentHash(tcFiles)
			}
			api := &fakeReloadAPI{files: tc.served, synced: true}
			cluster := &wazuhv1.WazuhCluster{ObjectMeta: metav1.ObjectMeta{Namespace: "ns"}, Spec: wazuhv1.WazuhClusterSpec{Version: "4.14.7"}}
			if err := r.reloadRuleset(context.Background(), cluster, got, api, tcFiles, tcWant, now); err != nil {
				t.Fatal(err)
			}
			if len(api.uploads) != tc.wantUploads || api.reloads != 1 || api.clusterRestarts != 0 {
				t.Errorf("uploads %v, reloads %d, restarts %d; want %d upload(s), 1 reload, no restart",
					api.uploads, api.reloads, api.clusterRestarts, tc.wantUploads)
			}
			if api.files["lists/misp-domains"] != converted {
				t.Errorf("master serves %q, want the converted feed %q", api.files["lists/misp-domains"], converted)
			}
			if a := reloadAnnotations(t, r, got)[constants.AnnotationRulesetContentHash]; a != tcWant {
				t.Errorf("applied hash = %q, want %q", a, tcWant)
			}
		})
	}
}

// TestReloadRulesetInitFetchUnreachable asserts an unreachable source leaves the list as
// the pods fetched it and waits, like a lagging ConfigMap.
func TestReloadRulesetInitFetchUnreachable(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	scheme := runtime.NewScheme()
	_ = appsv1.AddToScheme(scheme)
	_ = wazuhv1.AddToScheme(scheme)
	list := &wazuhv1.WazuhCDBList{
		ObjectMeta: metav1.ObjectMeta{Name: "domains", Namespace: "lists"},
		Spec:       wazuhv1.WazuhCDBListSpec{ListName: "misp-domains", Source: &wazuhv1.CDBListSource{URL: srv.URL}},
	}
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "c-manager-master", Namespace: "ns",
		Annotations: map[string]string{constants.AnnotationRulesetContentHash: "old"}}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sts, list).Build()
	got := &appsv1.StatefulSet{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: sts.Name, Namespace: sts.Namespace}, got); err != nil {
		t.Fatal(err)
	}
	r := &ClusterReconciler{Client: c, CDBListReconciler: &CDBListReconciler{Client: c, HTTPClient: srv.Client()}}
	files := rulesetFiles(nil, nil, []CDBListConfigMapInfo{{FileName: "misp-domains", Mode: cdbDeliveryInitFetch,
		ContentHash: computeCDBListHash("new:\n"), ListCRName: "domains", ListCRNamespace: "lists"}})
	api := &fakeReloadAPI{files: map[string]string{"lists/misp-domains": "old:\n"}, synced: true}
	cluster := &wazuhv1.WazuhCluster{ObjectMeta: metav1.ObjectMeta{Namespace: "ns"}, Spec: wazuhv1.WazuhClusterSpec{Version: "4.14.7"}}
	if err := r.reloadRuleset(context.Background(), cluster, got, api, files, rulesetContentHash(files), now); err != nil {
		t.Fatal(err)
	}
	if len(api.uploads) != 0 || api.reloads != 0 || api.files["lists/misp-domains"] != "old:\n" {
		t.Errorf("uploads %v, reloads %d: want the list left as is", api.uploads, api.reloads)
	}
	if a := reloadAnnotations(t, r, got); a[constants.AnnotationRulesetContentHash] != "old" || a[constants.AnnotationRulesetReloadPendingSince] == "" {
		t.Errorf("annotations %v: want the old state, pending", a)
	}
}

// TestFetchListContentReusesTheReconcileFetch asserts the in-place update serves the
// content the reconcile fetched (its status hash) without fetching the source again, and
// fetches again only when the status hash describes other content.
func TestFetchListContentReusesTheReconcileFetch(t *testing.T) {
	hits := 0
	feed := "a.example\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_, _ = w.Write([]byte(feed))
	}))
	defer srv.Close()
	scheme := runtime.NewScheme()
	_ = wazuhv1.AddToScheme(scheme)
	list := &wazuhv1.WazuhCDBList{ObjectMeta: metav1.ObjectMeta{Name: "d", Namespace: "lists"},
		Spec: wazuhv1.WazuhCDBListSpec{ListName: "d", Format: wazuhv1.CDBListFormatKeyList, Source: &wazuhv1.CDBListSource{URL: srv.URL}}}
	r := &CDBListReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(list).Build(), HTTPClient: srv.Client()}
	converted := r.formatRaw(feed, wazuhv1.CDBListFormatKeyList, 0)
	r.fetched.Store("lists/d", &fetchedList{hash: computeCDBListHash(converted), content: converted})

	got, err := r.FetchListContent(context.Background(), "lists", "d", computeCDBListHash(converted))
	if err != nil || got != converted || hits != 0 {
		t.Fatalf("got %q, %v after %d fetch(es); want the kept content, no fetch", got, err, hits)
	}
	feed = "b.example\n"
	newer := r.formatRaw(feed, wazuhv1.CDBListFormatKeyList, 0)
	got, err = r.FetchListContent(context.Background(), "lists", "d", computeCDBListHash(newer))
	if err != nil || got != newer || hits != 1 {
		t.Fatalf("got %q, %v after %d fetch(es); want the new content, one fetch", got, err, hits)
	}
}

// TestFetchListContentRefusesTruncatedOrOversized asserts a source over the fetch limit,
// or content over the Wazuh API upload limit, is never uploaded.
func TestFetchListContentRefusesTruncatedOrOversized(t *testing.T) {
	r := &CDBListReconciler{}
	r.fetched.Store("lists/cut", &fetchedList{hash: "h", content: "a:\n", truncated: true})
	r.fetched.Store("lists/big", &fetchedList{hash: "h", content: string(make([]byte, cdbListAPIUploadMaxBytes+1))})
	for _, name := range []string{"cut", "big"} {
		if _, err := r.FetchListContent(context.Background(), "lists", name, "h"); !errors.Is(err, errCDBListTooLargeForAPI) {
			t.Errorf("%s: err = %v, want errCDBListTooLargeForAPI", name, err)
		}
	}
}

// TestFetchReportsTruncation asserts fetch reads at most cdbListFetchMaxBytes and says so.
func TestFetchReportsTruncation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, cdbListFetchMaxBytes+10))
	}))
	defer srv.Close()
	r := &CDBListReconciler{HTTPClient: srv.Client()}
	body, truncated, err := r.fetch(context.Background(), &wazuhv1.WazuhCDBList{Spec: wazuhv1.WazuhCDBListSpec{Source: &wazuhv1.CDBListSource{URL: srv.URL}}})
	if err != nil || !truncated || len(body) != cdbListFetchMaxBytes {
		t.Fatalf("len %d, truncated %v, err %v; want %d bytes, truncated", len(body), truncated, err, cdbListFetchMaxBytes)
	}
}

// TestFetchHonorsSourceTimeout asserts the source timeout bounds the GET: a source slower
// than it fails, a longer timeout lets the same source through, and no timeout means 30s.
func TestFetchHonorsSourceTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte("k:\n"))
	}))
	defer srv.Close()
	r := &CDBListReconciler{HTTPClient: srv.Client()}
	list := func(d time.Duration) *wazuhv1.WazuhCDBList {
		return &wazuhv1.WazuhCDBList{Spec: wazuhv1.WazuhCDBListSpec{Source: &wazuhv1.CDBListSource{URL: srv.URL, Timeout: &metav1.Duration{Duration: d}}}}
	}
	if _, _, err := r.fetch(context.Background(), list(20*time.Millisecond)); err == nil || !strings.Contains(err.Error(), "deadline exceeded") {
		t.Errorf("20ms timeout on a 200ms source: err %v, want a deadline exceeded", err)
	}
	if body, _, err := r.fetch(context.Background(), list(5*time.Second)); err != nil || body != "k:\n" {
		t.Errorf("5s timeout: body %q, err %v; want the content", body, err)
	}
	if got := fetchTimeout(&wazuhv1.CDBListSource{}); got != cdbListFetchTimeout {
		t.Errorf("default timeout %s, want %s", got, cdbListFetchTimeout)
	}
	if got := fetchTimeout(&wazuhv1.CDBListSource{Timeout: &metav1.Duration{Duration: 2 * time.Minute}}); got != 2*time.Minute {
		t.Errorf("timeout %s, want 2m", got)
	}
}

// TestReloadRulesetSkipsListTooLargeForAPI asserts a list the API cannot take whole is left
// as the pods fetched it without holding back the reload of the other content.
func TestReloadRulesetSkipsListTooLargeForAPI(t *testing.T) {
	r, sts := newReloadFixture(t, map[string]string{constants.AnnotationRulesetContentHash: "old"}, map[string]string{"a": "1:new\n"})
	r.CDBListReconciler = &CDBListReconciler{}
	r.CDBListReconciler.fetched.Store("lists/big", &fetchedList{hash: "hb", content: "x:\n", truncated: true})
	files := rulesetFiles(nil, nil, []CDBListConfigMapInfo{cdbInfo("a", "1:new\n"),
		{FileName: "big", Mode: cdbDeliveryInitFetch, ContentHash: "hb", ListCRName: "big", ListCRNamespace: "lists"}})
	api := &fakeReloadAPI{files: map[string]string{"lists/a": "1:old\n", "lists/big": "start:\n"}, synced: true}
	cluster := &wazuhv1.WazuhCluster{ObjectMeta: metav1.ObjectMeta{Namespace: "ns"}, Spec: wazuhv1.WazuhClusterSpec{Version: "4.14.7"}}
	if err := r.reloadRuleset(context.Background(), cluster, sts, api, files, rulesetContentHash(files), time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(api.uploads) != 1 || api.uploads[0] != "lists/a" || api.reloads != 1 || api.files["lists/big"] != "start:\n" {
		t.Errorf("uploads %v, reloads %d, big %q: want only lists/a uploaded, one reload, big untouched", api.uploads, api.reloads, api.files["lists/big"])
	}
}
