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

package adapters

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeWazuhAPI serves logins and GET /manager/info, answering status for the latter.
type fakeWazuhAPI struct {
	logins   atomic.Int32
	requests atomic.Int32
	status   atomic.Int32
}

func (f *fakeWazuhAPI) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/security/user/authenticate" {
			f.logins.Add(1)
			time.Sleep(20 * time.Millisecond) // widen the window for concurrent logins
			_, _ = w.Write([]byte(`{"data":{"token":"t"},"error":0}`))
			return
		}
		f.requests.Add(1)
		w.WriteHeader(int(f.status.Load()))
		_, _ = w.Write([]byte(`{"data":{},"error":0}`))
	})
}

func newFakeWazuhAPI(t *testing.T) (*fakeWazuhAPI, *WazuhAPIAdapter) {
	t.Helper()
	f := &fakeWazuhAPI{}
	f.status.Store(http.StatusOK)
	srv := httptest.NewTLSServer(f.handler())
	t.Cleanup(srv.Close)
	return f, NewWazuhAPIAdapter(WazuhAPIConfig{BaseURL: srv.URL, Username: "u", Password: "p", Insecure: true})
}

func TestWazuhAPIAdapterConcurrentCallersShareOneLogin(t *testing.T) {
	f, a := newFakeWazuhAPI(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := a.GetManagerInfo(context.Background()); err != nil {
				t.Errorf("GetManagerInfo: %v", err)
			}
		})
	}
	wg.Wait()
	if n := f.logins.Load(); n != 1 {
		t.Errorf("logins = %d, want 1 for 20 concurrent callers", n)
	}
}

func TestWazuhAPIAdapterBacksOffWhileUnavailable(t *testing.T) {
	f, a := newFakeWazuhAPI(t)
	ctx := context.Background()

	f.status.Store(http.StatusTooManyRequests)
	if _, err := a.GetManagerInfo(ctx); !errors.Is(err, ErrAPIUnavailable) {
		t.Fatalf("on 429: err = %v, want ErrAPIUnavailable", err)
	}
	sent := f.requests.Load()

	// During the back-off every call fails fast without reaching the API.
	for range 10 {
		if _, err := a.GetManagerInfo(ctx); !errors.Is(err, ErrAPIUnavailable) {
			t.Fatalf("during back-off: err = %v, want ErrAPIUnavailable", err)
		}
	}
	if n := f.requests.Load(); n != sent {
		t.Errorf("requests during back-off = %d, want 0", n-sent)
	}

	// Once the back-off is over and the API answers again, calls go through and the
	// back-off is reset.
	f.status.Store(http.StatusOK)
	a.mu.Lock()
	a.unavailableUntil = time.Now()
	a.mu.Unlock()
	if _, err := a.GetManagerInfo(ctx); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
	a.mu.Lock()
	failures := a.failures
	a.mu.Unlock()
	if failures != 0 {
		t.Errorf("failures after recovery = %d, want 0", failures)
	}
}

func TestWazuhAPIAdapterBackoffGrows(t *testing.T) {
	a := NewWazuhAPIAdapter(WazuhAPIConfig{BaseURL: "https://127.0.0.1:1"})
	var got []time.Duration
	for range 6 {
		start := time.Now()
		_ = a.markUnavailable(0, errors.New("down"))
		got = append(got, a.unavailableUntil.Sub(start).Round(time.Second))
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("back-off %d = %s, want %s", i+1, got[i], want[i])
		}
	}
}

func TestWazuhAPIAdapterUnreachableIsUnavailable(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing listens any more: connection refused

	a := NewWazuhAPIAdapter(WazuhAPIConfig{BaseURL: url, Username: "u", Password: "p", Insecure: true})
	if _, err := a.GetManagerInfo(context.Background()); !errors.Is(err, ErrAPIUnavailable) {
		t.Errorf("err = %v, want ErrAPIUnavailable", err)
	}
}

func TestSharedWazuhAPIAdapter(t *testing.T) {
	cfg := WazuhAPIConfig{BaseURL: "https://shared.test:55000", Username: "u", Password: "p1", Insecure: true}
	a1 := SharedWazuhAPIAdapter(cfg)
	if a2 := SharedWazuhAPIAdapter(cfg); a2 != a1 {
		t.Error("same config must return the same adapter")
	}
	cfg.Password = "p2"
	a3 := SharedWazuhAPIAdapter(cfg)
	if a3 == a1 {
		t.Error("a new password must return a new adapter")
	}
	cfg.Password = "p1"
	if a4 := SharedWazuhAPIAdapter(cfg); a4 == a1 {
		t.Error("the adapter of the replaced password must have been dropped")
	}
}

func TestWazuhAPIAdapterRateLimit(t *testing.T) {
	f, a := newFakeWazuhAPI(t)
	f.status.Store(http.StatusTooManyRequests)

	start := time.Now()
	_, err := a.GetManagerInfo(context.Background())
	if !errors.Is(err, ErrAPIRateLimited) || !errors.Is(err, ErrAPIUnavailable) {
		t.Fatalf("on 429: err = %v, want ErrAPIRateLimited wrapping ErrAPIUnavailable", err)
	}
	// The pause covers the API quota window plus jitter, not the 5s of an outage.
	a.mu.Lock()
	wait := a.unavailableUntil.Sub(start)
	a.mu.Unlock()
	if wait < apiRateLimitBackoff || wait > apiRateLimitBackoff+apiRateLimitJitter+time.Second {
		t.Errorf("back-off after 429 = %s, want between 1m and 1m15s", wait)
	}
	// A rate-limited API is up: health checks must not report it down, during the
	// back-off either.
	if !a.IsHealthy(context.Background()) {
		t.Error("IsHealthy = false for a rate-limited API, want true")
	}
}

func TestGetUserRunAs(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/security/user/authenticate" {
			_, _ = w.Write([]byte(`{"data":{"token":"t"},"error":0}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"affected_items":[` +
			`{"id":1,"username":"wazuh","allow_run_as":false},` +
			`{"id":100,"username":"wazuh-wui","allow_run_as":true}]},"error":0}`))
	}))
	t.Cleanup(srv.Close)
	a := NewWazuhAPIAdapter(WazuhAPIConfig{BaseURL: srv.URL, Username: "u", Password: "p", Insecure: true})

	id, runAs, err := a.GetUserRunAs(context.Background(), "wazuh-wui")
	if err != nil || id != 100 || !runAs {
		t.Errorf("GetUserRunAs(wazuh-wui) = %d, %v, %v; want 100, true, nil", id, runAs, err)
	}
	if id, _, err := a.GetUserRunAs(context.Background(), "missing"); err != nil || id != 0 {
		t.Errorf("GetUserRunAs(missing) = %d, %v; want 0, nil", id, err)
	}
}

func TestListFilesAndRulesetSynchronized(t *testing.T) {
	synced, uploaded := `true`, ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/security/user/authenticate":
			_, _ = w.Write([]byte(`{"data":{"token":"t"},"error":0}`))
		case r.Method == http.MethodGet && r.URL.Path == "/lists/files/ip-list" && r.URL.Query().Get("raw") == "true":
			_, _ = w.Write([]byte(uploaded))
		case r.Method == http.MethodPut && r.URL.Path == "/lists/files/ip-list" && r.URL.Query().Get("overwrite") == "true" &&
			r.Header.Get("Content-Type") == "application/octet-stream":
			b, _ := io.ReadAll(r.Body)
			uploaded = string(b)
			_, _ = w.Write([]byte(`{"data":{"affected_items":["etc/lists/ip-list"],"total_failed_items":0,"failed_items":[]},"error":0}`))
		case r.URL.Path == "/cluster/ruleset/synchronization":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"name":"master","synced":true},{"name":"worker","synced":` + synced + `}]},"error":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	a := NewWazuhAPIAdapter(WazuhAPIConfig{BaseURL: srv.URL, Username: "u", Password: "p", Insecure: true})
	ctx := context.Background()

	if err := a.UploadListFile(ctx, "ip-list", "1.2.3.4:\n"); err != nil {
		t.Fatalf("UploadListFile = %v", err)
	}
	if got, err := a.GetListFile(ctx, "ip-list"); err != nil || got != "1.2.3.4:\n" {
		t.Errorf("GetListFile = %q, %v; want the uploaded content", got, err)
	}
	if _, err := a.GetListFile(ctx, "missing"); err == nil {
		t.Error("GetListFile(missing) returned no error")
	}
	if ok, err := a.RulesetSynchronized(ctx); err != nil || !ok {
		t.Errorf("RulesetSynchronized = %v, %v; want true", ok, err)
	}
	synced = `false`
	if ok, err := a.RulesetSynchronized(ctx); err != nil || ok {
		t.Errorf("RulesetSynchronized with a worker out of sync = %v, %v; want false", ok, err)
	}
}

func TestReloadAnalysisd(t *testing.T) {
	status, body := http.StatusOK, `{"data":{"affected_items":[{"name":"master"}],"total_failed_items":0,"failed_items":[]},"error":0}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/security/user/authenticate" {
			_, _ = w.Write([]byte(`{"data":{"token":"t"},"error":0}`))
			return
		}
		if r.Method != http.MethodPut || r.URL.Path != "/cluster/analysisd/reload" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	a := NewWazuhAPIAdapter(WazuhAPIConfig{BaseURL: srv.URL, Username: "u", Password: "p", Insecure: true})
	ctx := context.Background()

	if err := a.ReloadAnalysisd(ctx); err != nil {
		t.Errorf("ReloadAnalysisd = %v, want nil", err)
	}
	body = `{"data":{"affected_items":[],"total_failed_items":1,"failed_items":[{"error":{"code":1}}]},"error":1}`
	if err := a.ReloadAnalysisd(ctx); err == nil || errors.Is(err, ErrEndpointNotFound) {
		t.Errorf("ReloadAnalysisd with a failed node = %v, want a reload error", err)
	}
	status = http.StatusNotFound
	if err := a.ReloadAnalysisd(ctx); !errors.Is(err, ErrEndpointNotFound) {
		t.Errorf("ReloadAnalysisd on an older manager = %v, want ErrEndpointNotFound", err)
	}
}

func TestRulesetFilesAndValidation(t *testing.T) {
	files := map[string]string{"/decoders/files/ok.xml": "<decoder name=\"ok\"/>\n"}
	valid, timedOut := true, false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fail := func(code int, msg, id string) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"data":{"affected_items":[],"total_failed_items":1,"failed_items":[{"error":{"code":1,"message":"` + msg + `"},"id":["` + id + `"]}]},"error":1}`))
		}
		switch {
		case r.URL.Path == "/security/user/authenticate":
			_, _ = w.Write([]byte(`{"data":{"token":"t"},"error":0}`))
		case r.URL.Path == "/manager/configuration/validation" && r.Method == http.MethodGet:
			if timedOut {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"title":"Wazuh Internal Error","detail":"Timeout executing API request","dapi_errors":{"master":{"error":"Timeout executing API request"}},"error":3021}`))
				return
			}
			if valid {
				_, _ = w.Write([]byte(`{"data":{"affected_items":[{"name":"master","status":"OK"}],"total_failed_items":0,"failed_items":[]},"error":0}`))
				return
			}
			fail(http.StatusOK, "Error validating configuration: (2101): Parent decoder name invalid", "master")
		case r.Method == http.MethodGet:
			if content, ok := files[r.URL.Path]; ok {
				_, _ = w.Write([]byte(content))
				return
			}
			fail(http.StatusBadRequest, "Decoders file not found", "x")
		case r.Method == http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			files[r.URL.Path] = string(b)
			if strings.Contains(string(b), "bad") {
				fail(http.StatusBadRequest, "XML syntax error", "etc/decoders/x.xml")
				return
			}
			_, _ = w.Write([]byte(`{"data":{"affected_items":["x"],"total_failed_items":0,"failed_items":[]},"error":0}`))
		case r.Method == http.MethodDelete:
			if _, ok := files[r.URL.Path]; !ok {
				fail(http.StatusBadRequest, "File does not exist", "x")
				return
			}
			delete(files, r.URL.Path)
			_, _ = w.Write([]byte(`{"data":{"affected_items":["x"],"total_failed_items":0,"failed_items":[]},"error":0}`))
		}
	}))
	t.Cleanup(srv.Close)
	a := NewWazuhAPIAdapter(WazuhAPIConfig{BaseURL: srv.URL, Username: "u", Password: "p", Insecure: true})
	ctx := context.Background()

	if got, err := a.GetRulesetFile(ctx, RulesetDecoders, "ok.xml"); err != nil || got != files["/decoders/files/ok.xml"] {
		t.Errorf("GetRulesetFile(ok) = %q, %v", got, err)
	}
	if _, err := a.GetRulesetFile(ctx, RulesetDecoders, "missing.xml"); !errors.Is(err, ErrRulesetFileNotFound) {
		t.Errorf("GetRulesetFile(missing) = %v, want ErrRulesetFileNotFound", err)
	}
	if err := a.UploadRulesetFile(ctx, RulesetDecoders, "new.xml", "<decoder name=\"new\"/>"); err != nil {
		t.Errorf("UploadRulesetFile(valid) = %v", err)
	}
	if err := a.UploadRulesetFile(ctx, RulesetDecoders, "new.xml", "bad"); err == nil || !strings.Contains(err.Error(), "XML syntax error") {
		t.Errorf("UploadRulesetFile(rejected) = %v, want the Wazuh message", err)
	}
	if err := a.DeleteRulesetFile(ctx, RulesetDecoders, "new.xml"); err != nil {
		t.Errorf("DeleteRulesetFile = %v", err)
	}
	if err := a.DeleteRulesetFile(ctx, RulesetDecoders, "new.xml"); err != nil {
		t.Errorf("DeleteRulesetFile(missing) = %v, want nil", err)
	}
	if err := a.ValidateConfiguration(ctx); err != nil {
		t.Errorf("ValidateConfiguration(valid) = %v", err)
	}
	valid = false
	if err := a.ValidateConfiguration(ctx); !errors.Is(err, ErrInvalidConfiguration) || !strings.Contains(err.Error(), "(2101)") {
		t.Errorf("ValidateConfiguration(invalid) = %v, want ErrInvalidConfiguration with the Wazuh message", err)
	}
	// A validation that exceeds the API request_timeout was not judged: unavailable, retried.
	timedOut = true
	err := a.ValidateConfiguration(ctx)
	if !errors.Is(err, ErrAPIUnavailable) || errors.Is(err, ErrInvalidConfiguration) || !strings.Contains(err.Error(), "3021") {
		t.Errorf("ValidateConfiguration(timed out) = %v, want ErrAPIUnavailable naming error 3021", err)
	}
	// It must not start the availability back-off: the other API calls keep working.
	if err := a.DeleteRulesetFile(ctx, RulesetDecoders, "ok.xml"); err != nil {
		t.Errorf("DeleteRulesetFile after a validation timeout = %v, want nil", err)
	}
}

// countingAPI counts the non-login requests per "METHOD path?query".
type countingAPI struct {
	mu     sync.Mutex
	hits   map[string]int
	status atomic.Int32
}

func newCountingAPI(t *testing.T) (*countingAPI, *WazuhAPIAdapter) {
	t.Helper()
	c := &countingAPI{hits: map[string]int{}}
	c.status.Store(http.StatusOK)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/security/user/authenticate" {
			_, _ = w.Write([]byte(`{"data":{"token":"t"},"error":0}`))
			return
		}
		c.mu.Lock()
		c.hits[r.Method+" "+r.URL.RequestURI()]++
		c.mu.Unlock()
		w.WriteHeader(int(c.status.Load()))
		_, _ = w.Write([]byte(`{"data":{"affected_items":[]},"error":0}`))
	}))
	t.Cleanup(srv.Close)
	return c, NewWazuhAPIAdapter(WazuhAPIConfig{BaseURL: srv.URL, Username: "u", Password: "p", Insecure: true})
}

func (c *countingAPI) count(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits[key]
}

func get(t *testing.T, a *WazuhAPIAdapter, path string) string {
	t.Helper()
	resp, err := a.doRequest(context.Background(), http.MethodGet, path, nil)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// TestResponseCacheServesPolledReads: the endpoints polled by every reconcile are
// fetched once within their TTL, the body is intact on every hit, and the query
// string is part of the key (pagination, select).
func TestResponseCacheServesPolledReads(t *testing.T) {
	c, a := newCountingAPI(t)
	for _, path := range []string{"/manager/info", "/agents?limit=500&offset=0", "/agents/summary/status", "/security/users"} {
		for range 3 {
			if body := get(t, a, path); !strings.Contains(body, "affected_items") {
				t.Fatalf("GET %s: unexpected body %q", path, body)
			}
		}
		if n := c.count("GET " + path); n != 1 {
			t.Errorf("GET %s reached the API %d times, want 1", path, n)
		}
	}
	get(t, a, "/agents?limit=500&offset=500")
	if n := c.count("GET /agents?limit=500&offset=500"); n != 1 {
		t.Errorf("another page must not be served from the first page's entry (hits %d)", n)
	}
	// Uncached paths always reach the API.
	get(t, a, "/cluster/status")
	get(t, a, "/cluster/status")
	if n := c.count("GET /cluster/status"); n != 2 {
		t.Errorf("GET /cluster/status hits = %d, want 2 (not cached)", n)
	}
}

// TestResponseCacheSkipsErrors: only successful responses are cached.
func TestResponseCacheSkipsErrors(t *testing.T) {
	c, a := newCountingAPI(t)
	c.status.Store(http.StatusNotFound)
	for range 2 {
		resp, err := a.doRequest(context.Background(), http.MethodGet, "/security/users", nil)
		if err == nil {
			resp.Body.Close()
		}
	}
	if n := c.count("GET /security/users"); n != 2 {
		t.Errorf("error responses cached: hits = %d, want 2", n)
	}
}

// TestResponseCacheInvalidatedByWrites: a write to /agents or /groups drops the
// cached agent reads, a write to /security drops the cached users, so a reconcile
// sees its own change immediately.
func TestResponseCacheInvalidatedByWrites(t *testing.T) {
	c, a := newCountingAPI(t)
	get(t, a, "/agents?select=name")
	get(t, a, "/agents/summary/status")
	get(t, a, "/security/users")
	get(t, a, "/manager/info")

	resp, err := a.doRequest(context.Background(), http.MethodPut, "/agents/group?group_id=linux&agents_list=001", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	get(t, a, "/agents?select=name")
	get(t, a, "/agents/summary/status")
	get(t, a, "/security/users")
	get(t, a, "/manager/info")
	if n := c.count("GET /agents?select=name"); n != 2 {
		t.Errorf("agents list after an agent write: hits = %d, want 2", n)
	}
	if n := c.count("GET /agents/summary/status"); n != 2 {
		t.Errorf("agents summary after an agent write: hits = %d, want 2", n)
	}
	if n := c.count("GET /security/users"); n != 1 {
		t.Errorf("users must stay cached after an agent write: hits = %d", n)
	}
	if n := c.count("GET /manager/info"); n != 1 {
		t.Errorf("manager info must stay cached after an agent write: hits = %d", n)
	}

	resp, err = a.doRequest(context.Background(), http.MethodPost, "/security/users", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	get(t, a, "/security/users")
	if n := c.count("GET /security/users"); n != 2 {
		t.Errorf("users after a security write: hits = %d, want 2", n)
	}

	resp, err = a.doRequest(context.Background(), http.MethodDelete, "/groups?groups_list=old", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	get(t, a, "/agents?select=name")
	if n := c.count("GET /agents?select=name"); n != 3 {
		t.Errorf("agents list after a group write: hits = %d, want 3", n)
	}
}

// TestResponseCacheExpires: an entry past its TTL is fetched again.
func TestResponseCacheExpires(t *testing.T) {
	c, a := newCountingAPI(t)
	get(t, a, "/manager/info")
	a.cacheMu.Lock()
	e := a.respCache["/manager/info"]
	e.expires = time.Now().Add(-time.Second)
	a.respCache["/manager/info"] = e
	a.cacheMu.Unlock()
	get(t, a, "/manager/info")
	if n := c.count("GET /manager/info"); n != 2 {
		t.Errorf("expired entry not refetched: hits = %d, want 2", n)
	}
}

func TestResponseCacheTTLs(t *testing.T) {
	cases := map[string]time.Duration{
		"/manager/info":                     time.Minute,
		"/agents?limit=500":                 15 * time.Minute,
		"/agents/summary/status":            5 * time.Minute,
		"/security/users?search=wazuh":      15 * time.Minute,
		"/agents/001":                       0,
		"/manager/configuration/validation": 0,
		"/rules/files/linux.xml":            0,
	}
	for path, want := range cases {
		if got := responseCacheTTL(path); got != want {
			t.Errorf("responseCacheTTL(%q) = %s, want %s", path, got, want)
		}
	}
}

func TestAPIAdapterVerifiesCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"token":"t"},"error":0}`))
	}))
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	ok := NewWazuhAPIAdapter(WazuhAPIConfig{BaseURL: srv.URL, Username: "u", Password: "p", CACert: ca})
	if !ok.IsHealthy(context.Background()) {
		t.Error("the API must be trusted with its CA")
	}

	// httptest servers share one certificate: build an unrelated CA.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	wrongCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	bad := NewWazuhAPIAdapter(WazuhAPIConfig{BaseURL: srv.URL, Username: "u", Password: "p", CACert: wrongCA})
	if bad.IsHealthy(context.Background()) {
		t.Error("a certificate not signed by the CA must be refused")
	}
}
