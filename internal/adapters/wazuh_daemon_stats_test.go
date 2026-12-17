package adapters

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGetNodeQueuedEvents(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			_, _ = w.Write([]byte(`{"data":{"token":"t"}}`))
		case "/cluster/w-0/daemons/stats":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[
				{"name":"wazuh-manager-remoted","metrics":{"queues":{"received":{"size":64,"usage":5}}}},
				{"name":"wazuh-manager-analysisd","global":[{"name":"router.queue.size","value":3},{"name":"indexer.queue.size","value":2},{"name":"server.events.received","value":900},{"name":"router.eps.5m","value":0.0033333333333333335}]}]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"title":"Resource Not Found","error":1730}`))
		}
	}))
	defer srv.Close()
	a := NewWazuhAPIAdapter(WazuhAPIConfig{BaseURL: srv.URL, Username: "u", Password: "p", Insecure: true})

	n, err := a.GetNodeQueuedEvents(context.Background(), "w-0")
	if err != nil || n != 10 {
		t.Fatalf("queued %d %v, want 10", n, err)
	}
	if _, err := a.GetNodeQueuedEvents(context.Background(), "gone"); !errors.Is(err, ErrNodeNotInCluster) {
		t.Fatalf("want ErrNodeNotInCluster, got %v", err)
	}
}
