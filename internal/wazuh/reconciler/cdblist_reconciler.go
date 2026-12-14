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
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"go.opentelemetry.io/otel/attribute"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/telemetry"
	"github.com/MaximeWewer/wazuh-operator/internal/utils"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/cdblist"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/validation"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

const (
	// CDBListFinalizer is the finalizer for WazuhCDBList resources.
	CDBListFinalizer = "wazuhcdblist.resources.wazuh.com/finalizer"

	// Condition types for WazuhCDBList.
	ConditionTypeCDBListFetched = "Fetched"

	// Labels used to identify CDB list ConfigMaps owned by a WazuhCDBList CR.
	// Cross-namespace owner references are forbidden, so cleanup is finalizer-driven.
	labelCDBListCROwnerName      = "resources.wazuh.com/cdblist-cr"
	labelCDBListCROwnerNamespace = "resources.wazuh.com/cdblist-cr-namespace"

	// CDB list delivery modes reported in per-cluster status and used to decide how the
	// list content reaches the manager.
	cdbDeliveryConfigMap = "configmap" // content baked into a mounted ConfigMap
	cdbDeliveryInitFetch = "initFetch" // content over the ConfigMap size limit, fetched by an init container

	// defaultCDBListRefreshInterval is used when a source has no explicit interval.
	defaultCDBListRefreshInterval = time.Hour

	// cdbListFetchTimeout bounds the HTTP GET when fetching remote list content and the
	// source sets no timeout of its own.
	cdbListFetchTimeout = 30 * time.Second

	// cdbListFetchMaxBytes caps the body the operator reads from a list source. A longer
	// source is still delivered whole at pod start by the cdb-fetch init container (curl),
	// but the operator never uploads its truncated copy.
	cdbListFetchMaxBytes = 10 << 20

	// cdbListAPIUploadMaxBytes is the Wazuh API default max_upload_size: a list over it is
	// refreshed at the next pod start only.
	cdbListAPIUploadMaxBytes = 10 << 20
)

// errCDBListTooLargeForAPI reports an init-fetch list the operator cannot upload whole
// through the Wazuh API (source over cdbListFetchMaxBytes, or content over
// cdbListAPIUploadMaxBytes): it keeps the content of the last pod start.
var errCDBListTooLargeForAPI = errors.New("cdb list too large to update through the Wazuh API")

// fetchedList is the converted content of an init-fetch list, kept from its last fetch so
// the in-place update serves what the status hash describes without fetching it again.
type fetchedList struct {
	hash      string
	content   string
	truncated bool // the source exceeded cdbListFetchMaxBytes
}

// errCDBListRefreshSkipped signals that resolveContent intentionally skipped re-fetching a
// URL source that is not due for refresh and has no operator-delivered content to reuse
// (init-fetch delivery). It is a control signal, not a failure.
var errCDBListRefreshSkipped = fmt.Errorf("cdb list refresh skipped (not due)")

// CDBListReconciler handles reconciliation of Wazuh CDB lists.
type CDBListReconciler struct {
	client.Client
	Scheme     *runtime.Scheme
	Recorder   record.EventRecorder
	Validator  *validation.CDBListValidator
	HTTPClient *http.Client

	// fetched holds the last fetched content of the init-fetch lists, keyed by
	// "<namespace>/<name>" (see FetchListContent).
	fetched sync.Map
}

// NewCDBListReconciler creates a new CDBListReconciler.
func NewCDBListReconciler(c client.Client, scheme *runtime.Scheme, recorder record.EventRecorder) *CDBListReconciler {
	return &CDBListReconciler{
		Client:    c,
		Scheme:    scheme,
		Recorder:  recorder,
		Validator: validation.NewCDBListValidator(c),
	}
}

// Reconcile reconciles the CDB list across all target clusters and returns the
// requeue interval to use for periodic source refresh (0 means no periodic refresh).
func (r *CDBListReconciler) Reconcile(ctx context.Context, list *wazuhv1.WazuhCDBList) (requeueAfter time.Duration, err error) {
	ctx, span := telemetry.Tracer().Start(ctx, "CDBListReconciler.Reconcile",
		telemetry.WithAttributes(
			attribute.String("resource.name", list.Name),
			attribute.String("resource.namespace", list.Namespace),
			attribute.Int("resource.clusterRefs", len(list.Spec.ClusterRefs)),
		))
	defer span.End()
	defer func() {
		if err != nil {
			telemetry.RecordError(span, err)
		}
	}()

	log := logf.FromContext(ctx)

	if list.Status.Phase == "" {
		list.Status.Phase = wazuhv1.CDBListPhasePending
	}

	// Content validation is cluster-independent.
	validationResult := r.Validator.Validate(ctx, list)
	if !validationResult.Valid {
		log.Info("CDB list validation failed", "errors", validationResult.Errors)
		list.Status.ValidationErrors = validationResult.Errors
		r.setCondition(list, ConditionTypeValidated, metav1.ConditionFalse, "ValidationFailed",
			validation.FormatValidationErrors(validationResult.Errors))
		r.setCondition(list, ConditionTypeReady, metav1.ConditionFalse, "ValidationFailed",
			"CDB list validation failed")
		list.Status.Phase = wazuhv1.CDBListPhaseFailed
		if r.Recorder != nil {
			r.Recorder.Event(list, corev1.EventTypeWarning, "ValidationFailed",
				validation.FormatValidationErrors(validationResult.Errors))
		}
		return 0, r.updateStatus(ctx, list)
	}
	list.Status.ValidationErrors = nil
	r.setCondition(list, ConditionTypeValidated, metav1.ConditionTrue, "ValidationPassed",
		"CDB list content is valid")

	// Resolve the desired list content (fetches the URL when a source is due for refresh).
	content, fetched, err := r.resolveContent(ctx, list)
	if errors.Is(err, errCDBListRefreshSkipped) {
		// Not due for refresh and nothing for the operator to deliver (init-fetch list).
		// Leave the existing status untouched and requeue for the next periodic refresh.
		return r.refreshInterval(list), nil
	}
	if err != nil {
		list.Status.Phase = wazuhv1.CDBListPhaseFailed
		list.Status.Message = err.Error()
		r.setCondition(list, ConditionTypeCDBListFetched, metav1.ConditionFalse, "FetchFailed", err.Error())
		r.setCondition(list, ConditionTypeReady, metav1.ConditionFalse, "FetchFailed",
			"Failed to resolve CDB list content")
		if r.Recorder != nil {
			r.Recorder.Event(list, corev1.EventTypeWarning, "FetchFailed", err.Error())
		}
		_ = r.updateStatus(ctx, list)
		return r.refreshInterval(list), err
	}
	if list.Spec.Source != nil {
		r.setCondition(list, ConditionTypeCDBListFetched, metav1.ConditionTrue, "Fetched",
			"CDB list content resolved from source")
		if fetched {
			now := metav1.Now()
			list.Status.LastFetchTime = &now
			list.Status.ConverterVersion = cdblist.ConverterVersion
		}
	}

	list.Status.EntryCount = int32(cdblist.CountEntries(content))
	list.Status.ContentHash = computeCDBListHash(content)

	existingByKey := make(map[string]wazuhv1.CDBListClusterStatus, len(list.Status.ClusterStatuses))
	for _, s := range list.Status.ClusterStatuses {
		existingByKey[clusterKey(s.Name, s.Namespace)] = s
	}

	newStatuses := make([]wazuhv1.CDBListClusterStatus, 0, len(list.Spec.ClusterRefs))
	anyFailed := false
	allApplied := true

	for _, ref := range list.Spec.ClusterRefs {
		st := existingByKey[clusterKey(ref.Name, ref.Namespace)]
		st.Name = ref.Name
		st.Namespace = ref.Namespace

		if err := r.reconcileListForCluster(ctx, list, ref, content, &st); err != nil {
			anyFailed = true
			log.Error(err, "Failed to reconcile CDB list on cluster",
				"cluster", ref.Name, "clusterNamespace", ref.Namespace)
		}
		if st.Phase != wazuhv1.CDBListPhaseApplied {
			allApplied = false
		}
		newStatuses = append(newStatuses, st)
	}

	sort.Slice(newStatuses, func(i, j int) bool {
		if newStatuses[i].Namespace != newStatuses[j].Namespace {
			return newStatuses[i].Namespace < newStatuses[j].Namespace
		}
		return newStatuses[i].Name < newStatuses[j].Name
	})
	list.Status.ClusterStatuses = newStatuses

	switch {
	case anyFailed:
		list.Status.Phase = wazuhv1.CDBListPhaseFailed
		r.setCondition(list, ConditionTypeReady, metav1.ConditionFalse, "ClusterFailures",
			"One or more target clusters failed to apply the CDB list")
		list.Status.Message = "One or more target clusters failed to apply the CDB list"
	case allApplied:
		list.Status.Phase = wazuhv1.CDBListPhaseApplied
		r.setCondition(list, ConditionTypeReady, metav1.ConditionTrue, "ListApplied",
			"CDB list applied to all target clusters")
		r.setCondition(list, ConditionTypeConfigMapCreated, metav1.ConditionTrue, "ConfigMapCreated",
			"All cluster ConfigMaps reconciled")
		list.Status.Message = ""
	default:
		list.Status.Phase = wazuhv1.CDBListPhasePending
	}

	list.Status.ObservedGeneration = list.Generation

	if err := r.updateStatus(ctx, list); err != nil {
		return r.refreshInterval(list), fmt.Errorf("failed to update CDB list status: %w", err)
	}

	if anyFailed {
		return r.refreshInterval(list), fmt.Errorf("one or more target clusters failed to apply the CDB list")
	}
	log.Info("CDB list reconciliation completed", "name", list.Name)
	return r.refreshInterval(list), nil
}

// resolveContent computes the desired CDB list content. For a URL source it fetches
// only when due (generation changed, no stored hash, or the refresh interval elapsed);
// otherwise it reuses the content already stored in a target ConfigMap.
func (r *CDBListReconciler) resolveContent(ctx context.Context, list *wazuhv1.WazuhCDBList) (string, bool, error) {
	switch {
	case len(list.Spec.Entries) > 0:
		entries := make([]cdblist.Entry, 0, len(list.Spec.Entries))
		for _, e := range list.Spec.Entries {
			entries = append(entries, cdblist.Entry{Key: e.Key, Value: e.Value})
		}
		return cdblist.RenderEntries(entries), false, nil

	case list.Spec.Content != "":
		return r.formatRaw(list.Spec.Content, list.Spec.Format, list.Spec.SkipLines), false, nil

	case list.Spec.Source != nil:
		if !r.shouldRefetch(list) {
			if existing, ok := r.readExistingContent(ctx, list); ok {
				return existing, false, nil
			}
			// No operator-stored ConfigMap to reuse: this is an init-fetch list whose
			// content is delivered by a pod init-container at startup, not by the operator.
			// Since the source is not due for a refresh, skip re-fetching entirely —
			// otherwise we would rewrite LastFetchTime on every reconcile, hot-loop the
			// controller, and hammer the upstream feed.
			return "", false, errCDBListRefreshSkipped
		}
		raw, truncated, err := r.fetch(ctx, list)
		if err != nil {
			return "", false, err
		}
		content := r.formatRaw(raw, list.Spec.Format, list.Spec.SkipLines)
		if truncated {
			logf.FromContext(ctx).Info("CDB list source exceeds the operator fetch limit; the status describes its first bytes only and the list is refreshed at pod start only",
				"list", list.Name, "limitBytes", cdbListFetchMaxBytes)
		}
		if len(content) > constants.CDBConfigMapMaxBytes {
			r.fetched.Store(list.Namespace+"/"+list.Name, &fetchedList{hash: computeCDBListHash(content), content: content, truncated: truncated})
		}
		return content, true, nil
	}

	return "", false, fmt.Errorf("no content source configured")
}

// formatRaw skips any header lines then applies the requested converter to raw content.
func (r *CDBListReconciler) formatRaw(raw string, format wazuhv1.CDBListFormat, skipLines int32) string {
	raw = cdblist.SkipLines(raw, int(skipLines))
	switch format {
	case wazuhv1.CDBListFormatIPList:
		return cdblist.IPListToCDB(raw)
	case wazuhv1.CDBListFormatKeyList:
		return cdblist.KeyListToCDB(raw)
	default:
		return cdblist.Normalize(raw)
	}
}

// shouldRefetch reports whether a URL source is due for a new fetch.
// cdbListAppliedEverywhere reports whether the list is Applied on every cluster it targets.
func cdbListAppliedEverywhere(list *wazuhv1.WazuhCDBList) bool {
	applied := map[string]bool{}
	for _, st := range list.Status.ClusterStatuses {
		if st.Phase == wazuhv1.CDBListPhaseApplied {
			applied[clusterKey(st.Name, st.Namespace)] = true
		}
	}
	for _, ref := range list.Spec.ClusterRefs {
		if !applied[clusterKey(ref.Name, ref.Namespace)] {
			return false
		}
	}
	return true
}

func (r *CDBListReconciler) shouldRefetch(list *wazuhv1.WazuhCDBList) bool {
	// Spec changed since last observed generation, or never fetched.
	if list.Status.ObservedGeneration != list.Generation || list.Status.ContentHash == "" || list.Status.LastFetchTime == nil {
		return true
	}
	// Converted by an older operator whose converter output differs: convert it again now.
	if list.Status.ConverterVersion != cdblist.ConverterVersion {
		return true
	}
	// Not applied on every target cluster yet (e.g. failed with an older operator): resolve
	// the delivery again now, otherwise an init-fetch list, which keeps no ConfigMap to
	// reuse, would keep its stale status until the next refresh.
	if !cdbListAppliedEverywhere(list) {
		return true
	}
	interval := r.refreshInterval(list)
	if interval <= 0 {
		return false // fetch-once semantics
	}
	return time.Since(list.Status.LastFetchTime.Time) >= interval
}

// FetchListContent returns the content of an init-fetch list, converted like the reconcile
// and the cdb-fetch init container do: the content kept from the reconcile fetch when it
// matches wantHash (the status hash), otherwise a new fetch of the source. Used to update
// such a list in place through the Wazuh API; errCDBListTooLargeForAPI when it cannot be
// uploaded whole.
func (r *CDBListReconciler) FetchListContent(ctx context.Context, namespace, name, wantHash string) (string, error) {
	key := namespace + "/" + name
	cached, ok := r.fetched.Load(key)
	entry, _ := cached.(*fetchedList)
	if !ok || entry.hash != wantHash {
		list := &wazuhv1.WazuhCDBList{}
		if err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, list); err != nil {
			return "", fmt.Errorf("failed to get WazuhCDBList %s/%s: %w", namespace, name, err)
		}
		if list.Spec.Source == nil {
			return "", fmt.Errorf("WazuhCDBList %s/%s has no source URL", namespace, name)
		}
		raw, truncated, err := r.fetch(ctx, list)
		if err != nil {
			return "", err
		}
		content := r.formatRaw(raw, list.Spec.Format, list.Spec.SkipLines)
		entry = &fetchedList{hash: computeCDBListHash(content), content: content, truncated: truncated}
		r.fetched.Store(key, entry)
	}
	if entry.truncated || len(entry.content) > cdbListAPIUploadMaxBytes {
		return "", errCDBListTooLargeForAPI
	}
	return entry.content, nil
}

// readExistingContent returns the stored list content from the first target ConfigMap.
func (r *CDBListReconciler) readExistingContent(ctx context.Context, list *wazuhv1.WazuhCDBList) (string, bool) {
	cmName := cdbListConfigMapName(list.Namespace, list.Name)
	for _, ref := range list.Spec.ClusterRefs {
		cm := &corev1.ConfigMap{}
		if err := r.Get(ctx, types.NamespacedName{Name: cmName, Namespace: ref.Namespace}, cm); err != nil {
			continue
		}
		if content, ok := cm.Data[cdbListDataKey(list.Spec.ListName)]; ok {
			return content, true
		}
	}
	return "", false
}

// fetch performs the HTTP GET for a URL source, applying optional headers and TLS settings.
// It reads at most cdbListFetchMaxBytes and reports whether the source was longer.
func (r *CDBListReconciler) fetch(ctx context.Context, list *wazuhv1.WazuhCDBList) (string, bool, error) {
	src := list.Spec.Source
	reqCtx, cancel := context.WithTimeout(ctx, fetchTimeout(src))
	defer cancel()

	url, err := r.resolveURL(ctx, list)
	if err != nil {
		return "", false, err
	}
	// Errors name src.URL, the template: the resolved URL may carry a credential.
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return "", false, fmt.Errorf("failed to build request for %s: %w", src.URL, err)
	}

	if src.HeadersSecretRef != nil {
		headers, err := r.resolveHeaders(ctx, list.Namespace, src.HeadersSecretRef)
		if err != nil {
			return "", false, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
	}

	httpClient := r.httpClientFor(src.InsecureSkipVerify)
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", false, fmt.Errorf("failed to fetch %s: %w", src.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", false, fmt.Errorf("fetch %s returned status %d", src.URL, resp.StatusCode)
	}

	// Cap the body to a sane size to avoid unbounded memory use.
	body, err := io.ReadAll(io.LimitReader(resp.Body, cdbListFetchMaxBytes+1))
	if err != nil {
		return "", false, fmt.Errorf("failed to read body from %s: %w", src.URL, err)
	}
	if len(body) > cdbListFetchMaxBytes {
		return string(body[:cdbListFetchMaxBytes]), true, nil
	}
	return string(body), false, nil
}

// urlPlaceholder matches a ${KEY} placeholder of a source URL.
var urlPlaceholder = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// resolveURL returns the source URL with its ${KEY} placeholders replaced by the keys of
// the URLSecretRef Secret. A placeholder left unresolved is an error, so a request never
// goes out with a literal "${KEY}" in it.
func (r *CDBListReconciler) resolveURL(ctx context.Context, list *wazuhv1.WazuhCDBList) (string, error) {
	src := list.Spec.Source
	values := map[string]string{}
	if src.URLSecretRef != nil {
		var err error
		if values, err = r.readSecretKeys(ctx, list.Namespace, src.URLSecretRef, "URL"); err != nil {
			return "", err
		}
	}
	var missing []string
	resolved := urlPlaceholder.ReplaceAllStringFunc(src.URL, func(m string) string {
		key := urlPlaceholder.FindStringSubmatch(m)[1]
		v, ok := values[key]
		if !ok {
			missing = append(missing, key)
			return m
		}
		return v
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("URL placeholders %v of %s have no value in urlSecretRef", missing, src.URL)
	}
	return resolved, nil
}

// readSecretKeys reads the key/value pairs of a Secret referenced by a source; ref.Key
// limits them to one key. what names the use in errors.
func (r *CDBListReconciler) readSecretKeys(ctx context.Context, crNamespace string, ref *wazuhv1.SecretReference, what string) (map[string]string, error) {
	ns := ref.Namespace
	if ns == "" {
		ns = crNamespace
	}
	secret := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{Name: ref.Name, Namespace: ns}, secret); err != nil {
		return nil, fmt.Errorf("failed to get %s secret %s/%s: %w", what, ns, ref.Name, err)
	}
	values := make(map[string]string, len(secret.Data))
	if ref.Key != "" {
		val, ok := secret.Data[ref.Key]
		if !ok {
			return nil, fmt.Errorf("key %q not found in secret %s/%s", ref.Key, ns, ref.Name)
		}
		values[ref.Key] = string(val)
		return values, nil
	}
	for k, v := range secret.Data {
		values[k] = string(v)
	}
	return values, nil
}

// resolveHeaders reads the header key/value pairs from the referenced Secret.
func (r *CDBListReconciler) resolveHeaders(ctx context.Context, crNamespace string, ref *wazuhv1.SecretReference) (map[string]string, error) {
	// With Key set, a single header whose name is the key.
	return r.readSecretKeys(ctx, crNamespace, ref, "headers")
}

// httpClientFor returns an HTTP client honoring the insecure TLS setting. It sets no
// timeout of its own: the request context bounds the whole GET with fetchTimeout.
func (r *CDBListReconciler) httpClientFor(insecure bool) *http.Client {
	if r.HTTPClient != nil && !insecure {
		return r.HTTPClient
	}
	transport := &http.Transport{}
	if insecure {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 - opt-in per source
	}
	return &http.Client{Transport: transport}
}

// fetchTimeout returns the bound of one GET of the source: its timeout when set, else
// cdbListFetchTimeout.
func fetchTimeout(src *wazuhv1.CDBListSource) time.Duration {
	if src == nil || src.Timeout == nil || src.Timeout.Duration <= 0 {
		return cdbListFetchTimeout
	}
	return src.Timeout.Duration
}

// refreshInterval returns the effective periodic refresh interval for a URL source.
func (r *CDBListReconciler) refreshInterval(list *wazuhv1.WazuhCDBList) time.Duration {
	src := list.Spec.Source
	if src == nil {
		return 0
	}
	if src.RefreshInterval == nil {
		return defaultCDBListRefreshInterval
	}
	if src.RefreshInterval.Duration <= 0 {
		return 0 // fetch-once
	}
	return src.RefreshInterval.Duration
}

// reconcileListForCluster reconciles the list on a single target cluster.
func (r *CDBListReconciler) reconcileListForCluster(
	ctx context.Context,
	list *wazuhv1.WazuhCDBList,
	ref wazuhv1.WazuhClusterRef,
	content string,
	st *wazuhv1.CDBListClusterStatus,
) error {
	log := logf.FromContext(ctx).WithValues("cluster", ref.Name, "clusterNamespace", ref.Namespace)

	cluster := &wazuhv1.WazuhCluster{}
	clusterKeyNN := types.NamespacedName{Name: ref.Name, Namespace: ref.Namespace}
	if err := r.Get(ctx, clusterKeyNN, cluster); err != nil {
		if apierrors.IsNotFound(err) {
			st.Phase = wazuhv1.CDBListPhasePending
			st.Message = fmt.Sprintf("WazuhCluster %s not found", clusterKeyNN)
			if r.Recorder != nil {
				r.Recorder.Event(list, corev1.EventTypeWarning, "ClusterNotFound", st.Message)
			}
			return nil
		}
		st.Phase = wazuhv1.CDBListPhaseFailed
		st.Message = fmt.Sprintf("failed to get WazuhCluster: %v", err)
		return err
	}

	// wasApplied is captured before any Phase mutation to detect the first transition.
	wasApplied := st.Phase == wazuhv1.CDBListPhaseApplied

	// Hybrid delivery: content over the ConfigMap size limit is delivered by a busybox
	// init container that fetches the source URL directly into the PVC at pod startup.
	if len(content) > constants.CDBConfigMapMaxBytes {
		// Only URL sources can be init-fetched at pod startup.
		if list.Spec.Source == nil {
			st.Phase = wazuhv1.CDBListPhaseFailed
			st.DeliveryMode = ""
			st.ConfigMapRef = nil
			st.Message = "inline CDB list exceeds ConfigMap size limit; use a URL source"
			if r.Recorder != nil {
				r.Recorder.Event(list, corev1.EventTypeWarning, "ListTooLarge", st.Message)
			}
			return nil
		}
		// Remove any content ConfigMap previously created for this list (it may have been
		// small before) so the manager never mounts an over-limit object.
		if err := r.deleteListConfigMap(ctx, list, ref.Namespace); err != nil {
			st.Phase = wazuhv1.CDBListPhaseFailed
			st.Message = fmt.Sprintf("Failed to remove ConfigMap for init-fetch delivery: %v", err)
			if r.Recorder != nil {
				r.Recorder.Event(list, corev1.EventTypeWarning, "ConfigMapFailed", err.Error())
			}
			return err
		}
		st.ConfigMapRef = nil
		st.DeliveryMode = cdbDeliveryInitFetch
		st.AppliedToNodes = r.determineAppliedNodes(list, cluster)
		st.Phase = wazuhv1.CDBListPhaseApplied
		st.Message = ""
		if !wasApplied {
			now := metav1.Now()
			st.LastAppliedTime = &now
			if r.Recorder != nil {
				r.Recorder.Event(list, corev1.EventTypeNormal, "ListApplied",
					fmt.Sprintf("CDB list %s applied to %s/%s via init-fetch", list.Name, ref.Namespace, ref.Name))
			}
		}
		log.V(1).Info("CDB list applied via init-fetch", "listName", list.Spec.ListName)
		return nil
	}

	cmName, err := r.reconcileConfigMap(ctx, list, ref, content)
	if err != nil {
		st.Phase = wazuhv1.CDBListPhaseFailed
		st.Message = fmt.Sprintf("Failed to reconcile ConfigMap: %v", err)
		if r.Recorder != nil {
			r.Recorder.Event(list, corev1.EventTypeWarning, "ConfigMapFailed", err.Error())
		}
		return err
	}

	st.ConfigMapRef = &wazuhv1.ConfigMapReference{Name: cmName, Namespace: ref.Namespace}
	st.DeliveryMode = cdbDeliveryConfigMap
	st.AppliedToNodes = r.determineAppliedNodes(list, cluster)

	st.Phase = wazuhv1.CDBListPhaseApplied
	st.Message = ""
	if !wasApplied {
		now := metav1.Now()
		st.LastAppliedTime = &now
		if r.Recorder != nil {
			r.Recorder.Event(list, corev1.EventTypeNormal, "ListApplied",
				fmt.Sprintf("CDB list %s applied to %s/%s", list.Name, ref.Namespace, ref.Name))
		}
	}
	log.V(1).Info("CDB list applied", "configMap", cmName)
	return nil
}

// deleteListConfigMap removes the content ConfigMap for a list in the given namespace,
// used when a list switches to init-fetch delivery. A missing ConfigMap is not an error.
func (r *CDBListReconciler) deleteListConfigMap(ctx context.Context, list *wazuhv1.WazuhCDBList, namespace string) error {
	cmName := cdbListConfigMapName(list.Namespace, list.Name)
	cm := &corev1.ConfigMap{}
	if err := r.Get(ctx, types.NamespacedName{Name: cmName, Namespace: namespace}, cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	if err := r.Client.Delete(ctx, cm); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

// cdbListConfigMapName returns the cross-namespace-safe ConfigMap name for the list on a given cluster.
func cdbListConfigMapName(crNamespace, crName string) string {
	return fmt.Sprintf("%s-%s-cdblist", crNamespace, crName)
}

// cdbListDataKey returns the ConfigMap data key (and mount subPath) for a list.
// It is the last path segment of listName, since ConfigMap keys cannot contain "/".
// For a top-level list this equals listName; for "malicious-ioc/malicious-ip" it is
// "malicious-ip". The file is still mounted at /var/ossec/etc/lists/<listName>.
func cdbListDataKey(listName string) string {
	if _, base, found := strings.CutLast(listName, "/"); found {
		return base
	}
	return listName
}

// reconcileConfigMap creates/updates the list ConfigMap in the target cluster's namespace.
// The ConfigMap key is the list filename (no extension), matching the mount at
// /var/ossec/etc/lists/<listName>.
func (r *CDBListReconciler) reconcileConfigMap(
	ctx context.Context,
	list *wazuhv1.WazuhCDBList,
	ref wazuhv1.WazuhClusterRef,
	content string,
) (string, error) {
	log := logf.FromContext(ctx)
	cmName := cdbListConfigMapName(list.Namespace, list.Name)

	desired := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cmName,
			Namespace: ref.Namespace,
			Labels: map[string]string{
				constants.LabelName:          "wazuh-cdblist",
				constants.LabelInstance:      list.Name,
				constants.LabelManagedBy:     constants.OperatorName,
				constants.LabelComponent:     "cdblist",
				"wazuh.com/cluster":          ref.Name,
				labelCDBListCROwnerName:      list.Name,
				labelCDBListCROwnerNamespace: list.Namespace,
			},
		},
		Data: map[string]string{
			cdbListDataKey(list.Spec.ListName): content,
		},
	}

	existing := &corev1.ConfigMap{}
	err := r.Get(ctx, types.NamespacedName{Name: cmName, Namespace: ref.Namespace}, existing)
	if err != nil && apierrors.IsNotFound(err) {
		log.Info("Creating CDB list ConfigMap", "name", cmName, "namespace", ref.Namespace)
		if err := r.Create(ctx, desired); err != nil {
			return "", err
		}
		return cmName, nil
	} else if err != nil {
		return "", err
	}

	if !mapsEqual(existing.Data, desired.Data) || !mapsEqual(existing.Labels, desired.Labels) {
		existing.Data = desired.Data
		existing.Labels = desired.Labels
		log.V(1).Info("Updating CDB list ConfigMap", "name", cmName, "namespace", ref.Namespace)
		if err := r.Update(ctx, existing); err != nil {
			return "", err
		}
	}
	return cmName, nil
}

// setCondition sets a status condition on the list.
func (r *CDBListReconciler) setCondition(list *wazuhv1.WazuhCDBList, conditionType string, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&list.Status.Conditions, metav1.Condition{
		Type:               conditionType,
		Status:             status,
		ObservedGeneration: list.Generation,
		Reason:             reason,
		Message:            message,
	})
}

// updateStatus updates the list status with retry on conflict.
func (r *CDBListReconciler) updateStatus(ctx context.Context, list *wazuhv1.WazuhCDBList) error {
	desiredStatus := list.Status
	return utils.RetryOnConflict(ctx, func() error {
		latest := &wazuhv1.WazuhCDBList{}
		if err := r.Get(ctx, types.NamespacedName{Name: list.Name, Namespace: list.Namespace}, latest); err != nil {
			return err
		}
		if apiequality.Semantic.DeepEqual(latest.Status, desiredStatus) {
			return nil
		}
		latest.Status = desiredStatus
		if err := r.Status().Update(ctx, latest); err != nil {
			return err
		}
		list.Status = latest.Status
		return nil
	})
}

// determineAppliedNodes determines which manager nodes the list applies to.
func (r *CDBListReconciler) determineAppliedNodes(list *wazuhv1.WazuhCDBList, cluster *wazuhv1.WazuhCluster) []string {
	targetNodes := list.Spec.TargetNodes
	if targetNodes == "" {
		targetNodes = "all"
	}

	workerCount := int32(0)
	if cluster.Spec.Manager != nil && cluster.Spec.Manager.Workers.Replicas != nil {
		workerCount = *cluster.Spec.Manager.Workers.Replicas
	}

	var nodes []string
	if targetNodes == "master" || targetNodes == "all" {
		nodes = append(nodes, fmt.Sprintf("%s-manager-master-0", cluster.Name))
	}
	if targetNodes == "workers" || targetNodes == "all" {
		for i := range workerCount {
			nodes = append(nodes, fmt.Sprintf("%s-manager-worker-%d", cluster.Name, i))
		}
	}
	return nodes
}

// Delete handles cleanup when a list is deleted. Deletes the list ConfigMap from
// each target cluster's namespace (cross-NS, no ownerRef).
func (r *CDBListReconciler) Delete(ctx context.Context, list *wazuhv1.WazuhCDBList) error {
	cmName := cdbListConfigMapName(list.Namespace, list.Name)

	// Delete the ConfigMap only once the manager StatefulSets no longer mount it: a
	// manager pod starting with a missing or emptied file would not come up.
	if err := deleteContentConfigMap(ctx, r.Client, list.Spec.ClusterRefs, cmName); err != nil {
		return err
	}

	if r.Recorder != nil {
		r.Recorder.Event(list, corev1.EventTypeNormal, "ListDeleted",
			fmt.Sprintf("CDB list %s deleted on all target clusters", list.Name))
	}
	return nil
}

// ListCDBListsForCluster lists all WazuhCDBLists targeting a specific cluster (cross-NS).
func (r *CDBListReconciler) ListCDBListsForCluster(ctx context.Context, clusterName, namespace string) ([]wazuhv1.WazuhCDBList, error) {
	listList := &wazuhv1.WazuhCDBListList{}
	if err := r.List(ctx, listList); err != nil {
		return nil, fmt.Errorf("failed to list WazuhCDBLists: %w", err)
	}

	var matching []wazuhv1.WazuhCDBList
	for _, l := range listList.Items {
		// A resource being deleted is no longer delivered, so the cluster reconcile drops
		// its mount before its ConfigMap is deleted.
		if !l.DeletionTimestamp.IsZero() {
			continue
		}
		for _, ref := range l.Spec.ClusterRefs {
			if ref.Name == clusterName && ref.Namespace == namespace {
				matching = append(matching, l)
				break
			}
		}
	}
	return matching, nil
}

// CDBListConfigMapInfo holds information about a CDB list for mounting or init-fetching.
type CDBListConfigMapInfo struct {
	ConfigMapName string // empty for init-fetch lists
	FileName      string // list path relative to etc/lists (may contain a subdir), used for the link path and <list> entry
	Key           string // ConfigMap data key (basename of FileName)
	ContentHash   string // hash of the list content (ConfigMap, or last fetch for init-fetch lists)
	TargetNodes   string
	ListCRName    string
	// ListCRNamespace is the namespace of the WazuhCDBList, where its source Secrets live.
	ListCRNamespace string
	// FetchConfigKey is the key of the init-fetch list's curl config in the
	// CDBFetchSecretName Secret (empty for ConfigMap-delivered lists).
	FetchConfigKey string

	// Mode is the delivery mode: "configmap" (baked into ConfigMapName) or "initFetch".
	Mode string
	// URL, Format, SkipLines and InsecureSkipVerify are populated only for init-fetch
	// lists; the cdb-fetch init container uses them to download and convert the content.
	URL                string
	Format             string
	SkipLines          int32
	InsecureSkipVerify bool
}

// GetCDBListConfigMapsForCluster returns ConfigMap references and a restart hash for
// all CDB lists applied on a cluster. Only lists whose per-cluster status is Applied
// are returned so half-reconciled lists are not mounted.
//
// The restart hash covers which lists are installed and how, not the content of the lists
// the Wazuh API can update (see apiUpdatableCDBList): the operator uploads their new
// content and reloads the manager nodes through the API (see reconcileRulesetReload), which is
// much shorter than recreating the pods.
func (r *CDBListReconciler) GetCDBListConfigMapsForCluster(ctx context.Context, clusterName, namespace string) ([]CDBListConfigMapInfo, string, error) {
	lists, err := r.ListCDBListsForCluster(ctx, clusterName, namespace)
	if err != nil {
		return nil, "", err
	}

	var configMaps []CDBListConfigMapInfo
	var hashInputs []string

	for _, l := range lists {
		var status *wazuhv1.CDBListClusterStatus
		for i := range l.Status.ClusterStatuses {
			s := &l.Status.ClusterStatuses[i]
			if s.Name == clusterName && s.Namespace == namespace && s.Phase == wazuhv1.CDBListPhaseApplied {
				status = s
				break
			}
		}
		if status == nil {
			continue
		}

		if status.DeliveryMode == cdbDeliveryInitFetch {
			var url string
			insecure := false
			if l.Spec.Source != nil {
				url = l.Spec.Source.URL
				insecure = l.Spec.Source.InsecureSkipVerify
			}
			format := string(l.Spec.Format)
			if format == "" {
				format = string(wazuhv1.CDBListFormatCDB)
			}
			configMaps = append(configMaps, CDBListConfigMapInfo{
				FileName: l.Spec.ListName,
				// The content hash drives the in-place reload (see rulesetFiles), never the
				// restart hash below.
				ContentHash:        l.Status.ContentHash,
				TargetNodes:        l.Spec.TargetNodes,
				ListCRName:         l.Name,
				ListCRNamespace:    l.Namespace,
				FetchConfigKey:     cdbFetchConfigKey(l.Spec.ListName),
				Mode:               cdbDeliveryInitFetch,
				URL:                url,
				Format:             format,
				SkipLines:          l.Spec.SkipLines,
				InsecureSkipVerify: insecure,
			})
			// initFetch content is pulled at pod start by the init-container, so a change
			// in the upstream feed does not require a rolling restart: the pod re-fetches on
			// its next start. Only the fetch *config* (url/format/skiplines/insecure) belongs
			// in the restart hash. Including the volatile ContentHash here caused perpetual
			// manager rollouts whenever a threat-intel feed changed.
			hashInputs = append(hashInputs, fmt.Sprintf("%s=initfetch:%s:%s:%d:%t",
				l.Spec.ListName, url, format, l.Spec.SkipLines, insecure))
			continue
		}

		// ConfigMap-delivered lists (including legacy status with no DeliveryMode set)
		// require the ConfigMap to have been created.
		if status.ConfigMapRef == nil {
			continue
		}
		configMaps = append(configMaps, CDBListConfigMapInfo{
			ConfigMapName:   cdbListConfigMapName(l.Namespace, l.Name),
			FileName:        l.Spec.ListName,
			Key:             cdbListDataKey(l.Spec.ListName),
			ContentHash:     l.Status.ContentHash,
			TargetNodes:     l.Spec.TargetNodes,
			ListCRName:      l.Name,
			ListCRNamespace: l.Namespace,
			Mode:            cdbDeliveryConfigMap,
		})
		info := configMaps[len(configMaps)-1]
		if apiUpdatableCDBList(info) {
			hashInputs = append(hashInputs, l.Spec.ListName+"=configmap:"+info.ConfigMapName)
		} else {
			hashInputs = append(hashInputs, l.Spec.ListName+"="+l.Status.ContentHash)
		}
	}

	sort.Slice(configMaps, func(i, j int) bool {
		return configMaps[i].ListCRName < configMaps[j].ListCRName
	})
	sort.Strings(hashInputs)

	return configMaps, computeCDBListHash(joinStrings(hashInputs)), nil
}

// GetCDBListNamesForCluster returns the ossec.conf <list> paths (etc/lists/<name>) for
// all CDB lists applied on a cluster, so the operator can inject them into the manager
// ruleset configuration.
func (r *CDBListReconciler) GetCDBListNamesForCluster(ctx context.Context, clusterName, namespace string) ([]string, error) {
	infos, _, err := r.GetCDBListConfigMapsForCluster(ctx, clusterName, namespace)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(infos))
	for _, info := range infos {
		names = append(names, "etc/lists/"+info.FileName)
	}
	sort.Strings(names)
	return names, nil
}

// computeCDBListHash computes a short hash of the given content for change detection.
func computeCDBListHash(content string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])[:16]
}

// joinStrings concatenates strings with a newline separator.
func joinStrings(items []string) string {
	var out strings.Builder
	for _, s := range items {
		out.WriteString(s + "\n")
	}
	return out.String()
}
