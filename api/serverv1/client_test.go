package serverv1

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"
	"github.com/The-NeXT-Project/NeXT-Server/option"
)

func TestReportsCarryTheReportID(t *testing.T) {
	bodies := make(map[string]map[string]any)
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(content, &body); err != nil {
			t.Error(err)
		}
		bodies[r.URL.Path] = body
		w.WriteHeader(status)
		w.Write([]byte(`{"data": {"accepted": 0, "skipped": 0, "duplicate": true}}`))
	}))
	defer server.Close()
	client, err := NewClient(option.ServerOptions{URL: server.URL, Key: "key"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// A duplicate answer is a success: the batch is delivered.
	if err = client.ReportTraffic(ctx, "abc", []adapter.UserTraffic{{UserID: 1, Upload: 2, Download: 3}}); err != nil {
		t.Fatal(err)
	}
	if err = client.ReportDetectLogs(ctx, "def", []adapter.DetectLog{{UserID: 1, RuleID: 4}}); err != nil {
		t.Fatal(err)
	}
	if id := bodies["/api/server/v1/users/traffic"]["report_id"]; id != "abc" {
		t.Error("traffic report_id: ", id)
	}
	if id := bodies["/api/server/v1/users/detect_logs"]["report_id"]; id != "def" {
		t.Error("detect log report_id: ", id)
	}
	// The panel refuses an empty ID, so none is sent.
	client.ReportTraffic(ctx, "", []adapter.UserTraffic{{UserID: 1, Upload: 2}})
	if _, sent := bodies["/api/server/v1/users/traffic"]["report_id"]; sent {
		t.Error("empty report_id sent")
	}

	for _, testCase := range []struct {
		status  int
		refused bool
	}{
		{http.StatusBadRequest, true},
		{http.StatusUnauthorized, true},
		{http.StatusForbidden, true},
		{http.StatusTooManyRequests, true},
		{http.StatusInternalServerError, false},
		{http.StatusBadGateway, false},
		{http.StatusGatewayTimeout, false},
	} {
		status = testCase.status
		err = client.ReportTraffic(ctx, "abc", []adapter.UserTraffic{{UserID: 1, Upload: 2}})
		if err == nil || adapter.IsRefused(err) != testCase.refused {
			t.Errorf("HTTP %d: refused = %v (%v)", testCase.status, adapter.IsRefused(err), err)
		}
	}

	// Without an answer the outcome is open.
	server.Close()
	if err = client.ReportTraffic(ctx, "abc", nil); err == nil || adapter.IsRefused(err) {
		t.Error("a failed connection counts as a refusal: ", err)
	}
}

// The panel stores rule types as its form offers them: 1 for plaintext, 0
// for hexadecimal.
func TestDetectRuleTypes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data": [
			{"id": 1, "name": "plain", "text": "", "regex": "torrent", "type": 1},
			{"id": 2, "name": "hex", "text": "", "regex": "^1603", "type": 0},
			{"id": 3, "name": "unknown", "text": "", "regex": "x", "type": 7},
			{"id": 4, "name": "broken", "text": "", "regex": "(", "type": 1}
		]}`))
	}))
	defer server.Close()
	client, err := NewClient(option.ServerOptions{URL: server.URL, Key: "key"})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := client.FetchDetectRules(context.Background())
	if err == nil {
		t.Error("the unknown type and the broken regex were not reported")
	}
	if len(rules) != 2 || rules[0].Type != adapter.DetectRuleTypePlain || rules[1].Type != adapter.DetectRuleTypeHex {
		t.Fatalf("rules: %+v", rules)
	}
}

func TestClientRefusesUnsafeRedirectsAndNonFiniteNumbers(t *testing.T) {
	otherHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data": []}`))
	}))
	defer otherHost.Close()

	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/server/v1/info":
			http.Redirect(w, r, otherHost.URL+"/api/server/v1/info", http.StatusFound)
		case "/api/server/v1/heartbeat":
			http.Redirect(w, r, "/api/server/v1/heartbeat2", http.StatusFound)
		default:
			w.Write([]byte(`{"data": {}}`))
		}
	}))
	defer panel.Close()

	client, err := NewClient(option.ServerOptions{URL: panel.URL, Key: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.FetchNodeConfig(context.Background()); err == nil {
		t.Error("followed cross-host redirect")
	}
	if err = client.Heartbeat(context.Background(), 1); err == nil {
		t.Error("followed redirect on PUT request")
	}

	for _, raw := range []string{`"NaN"`, `"Inf"`, `"-Inf"`} {
		var n Number
		if err = json.Unmarshal([]byte(raw), &n); err == nil {
			t.Errorf("accepted non-finite number %s", raw)
		}
	}
}
