package appui

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dfrossouw/kuvio-verification/provider/internal/config"
)

func TestLocalDashboardAPI(t *testing.T) {
	// Isolate config + state from the developer's home directory.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "provider.json")
	t.Setenv("KUVIO_CONFIG", cfgPath)
	t.Setenv("KUVIO_TOKEN", "")
	cfg := config.Default()
	cfg.Token = "test-token"
	cfg.APIURL = "https://kuvio.test"
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}

	// Mock the hosted Kuvio API endpoints the dashboard calls.
	var mu sync.Mutex
	created := 0
	deleted := 0
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/health":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.URL.Path == "/api/v1/auth/me":
			_, _ = w.Write([]byte(`{"id":"u1","email":"pat@example.com","role":"provider"}`))
		case r.URL.Path == "/api/v1/provider/status":
			_, _ = w.Write([]byte(`{"status":"active"}`))
		case r.URL.Path == "/api/v1/provider/schedule" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[]`))
		case r.URL.Path == "/api/v1/provider/schedule" && r.Method == http.MethodPost:
			mu.Lock()
			created++
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"s1","day_of_week":"Monday","start_time":"09:00","end_time":"17:00"}`))
		case r.URL.Path == "/api/v1/provider/schedule/s1" && r.Method == http.MethodDelete:
			mu.Lock()
			deleted++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/api/v1/provider/earnings":
			_, _ = w.Write([]byte(`{"available_usd":0.25,"total_earnings_usd":1.5,"total_executions":3}`))
		case r.URL.Path == "/api/v1/provider/nodes":
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mock.Close()

	if err := os.Setenv("KUVIO_API_URL", mock.URL); err != nil {
		t.Fatal(err)
	}
	if err := os.Setenv("KUVIO_CONFIG", cfgPath); err != nil {
		t.Fatal(err)
	}
	// Use cfg file (without env override) so Saved config points at mock.
	cfg.APIURL = mock.URL
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUVIO_API_URL", "")

	srv, err := New(18991, false)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := srv.ServeWithListener(ln)
	defer httpSrv.Close()
	base := "http://" + ln.Addr().String()
	auth := map[string]string{"X-Kuvio-Token": srv.token}

	// Host check rejects non-loopback Host headers.
	req, _ := http.NewRequest(http.MethodGet, base+"/api/state", nil)
	req.Host = "evil.example"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Host, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Index serves the embedded UI with the local token injected.
	resp, err = http.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	body := new(bytes.Buffer)
	_, _ = body.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || strings.Contains(body.String(), srv.token) {
		t.Fatalf("index should not embed local token inline (status %d)", resp.StatusCode)
	}
	cfgResp, err := http.Get(base + "/assets/config.js")
	if err != nil {
		t.Fatal(err)
	}
	cfgBody := new(bytes.Buffer)
	_, _ = cfgBody.ReadFrom(cfgResp.Body)
	cfgResp.Body.Close()
	if cfgResp.StatusCode != 200 || !strings.Contains(cfgBody.String(), srv.token) {
		t.Fatalf("config.js did not provide local token (status %d)", cfgResp.StatusCode)
	}
	for _, asset := range []string{"/assets/styles.css", "/assets/app.js"} {
		r, err := http.Get(base + asset)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("asset %s failed: %v", asset, err)
		}
		r.Body.Close()
	}

	// Local API requires the session token.
	resp, err = http.Get(base + "/api/state")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without local token, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	do := func(method, path string, payload any) (int, map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		if payload != nil {
			_ = json.NewEncoder(&buf).Encode(payload)
		}
		r, _ := http.NewRequest(method, base+path, &buf)
		for k, v := range auth {
			r.Header.Set(k, v)
		}
		if payload != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}

	status, st := do(http.MethodGet, "/api/state", nil)
	if status != 200 || st["token_set"] != true {
		t.Fatalf("unexpected state: %d %+v", status, st)
	}

	limit := 12.5
	status, _ = do(http.MethodPut, "/api/config", map[string]any{
		"max_concurrent_jobs": 4, "daily_compute_limit_gb_sec": limit,
	})
	if status != 200 {
		t.Fatalf("config save failed: %d", status)
	}
	saved, err := config.Load()
	if err != nil || saved.MaxConcurrentJobs != 4 || saved.DailyComputeLimit != 12.5 {
		t.Fatalf("config not persisted: %+v %v", saved, err)
	}

	status, _ = do(http.MethodPost, "/api/schedules", map[string]any{
		"day_of_week": "Monday", "start_time": "09:00", "end_time": "17:00",
	})
	if status != 200 {
		t.Fatalf("schedule create failed: %d", status)
	}
	status, _ = do(http.MethodDelete, "/api/schedules/s1", nil)
	if status != 200 {
		t.Fatalf("schedule delete failed: %d", status)
	}
	mu.Lock()
	if created != 1 || deleted != 1 {
		t.Fatalf("expected mock API create+delete, got %d/%d", created, deleted)
	}
	mu.Unlock()

	status, doc := do(http.MethodGet, "/api/doctor", nil)
	if status != 200 || len(doc["checks"].([]any)) < 5 {
		t.Fatalf("unexpected doctor result: %d %+v", status, doc)
	}
}
