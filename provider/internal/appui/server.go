// Package appui serves the local provider dashboard. It binds to loopback only
// and embeds a static HTML/CSS/JS interface so the provider app ships as a
// single binary with no external assets or runtime dependencies.
package appui

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/dfrossouw/kuvio-verification/provider/internal/agent"
	"github.com/dfrossouw/kuvio-verification/provider/internal/client"
	"github.com/dfrossouw/kuvio-verification/provider/internal/config"
)

//go:embed static/*
var staticFS embed.FS

// Server owns the local dashboard HTTP listener and the agent lifecycle.
type Server struct {
	mu       sync.Mutex
	cfg      config.Config
	client   *client.Client
	usage    *agent.UsageTracker
	metrics  agent.Metrics
	activity []agent.Event
	token    string
	port     int

	cancel   context.CancelFunc
	done     chan struct{}
	runID    int
	platform cachedPlatform
}

type cachedPlatform struct {
	at        time.Time
	status    map[string]any
	schedules []any
	earnings  map[string]any
	nodes     []any
	err       string
}

func (s *Server) apiClient() *client.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client
}

// New loads configuration, prepares the usage budget, and optionally starts
// the agent immediately when a token is already configured.
func New(port int, autoStart bool) (*Server, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	if port < 1 {
		port = cfg.UIPort
	}
	tok := make([]byte, 24)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	s := &Server{
		cfg:    cfg,
		client: client.New(cfg.APIURL, cfg.Token),
		usage:  agent.NewUsageTracker(cfg.DailyComputeLimit, config.StatePath()),
		token:  hex.EncodeToString(tok),
		port:   port,
	}
	s.metrics.Capacity = cfg.MaxConcurrentJobs
	s.pushEvent("info", "Provider app started")
	if autoStart && cfg.Token != "" {
		if err := s.startAgent(); err != nil {
			s.pushEvent("error", "Could not start node automatically: "+err.Error())
		}
	}
	return s, nil
}

// Listen opens a loopback listener, trying the next ports if the preferred one
// is occupied. Returns the bound port and an HTTP server ready to serve.
func (s *Server) Listen() (int, *http.Server, error) {
	var ln net.Listener
	var err error
	for p := s.port; p < s.port+10; p++ {
		ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			s.mu.Lock()
			s.port = p
			s.mu.Unlock()
			break
		}
	}
	if ln == nil {
		return 0, nil, fmt.Errorf("cannot bind a local port near %d: %w", s.port, err)
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return s.port, srv, nil
}

// ServeWithListener serves on an already-bound listener (used by tests).
func (s *Server) ServeWithListener(ln net.Listener) *http.Server {
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return srv
}

// Close stops the agent and the HTTP server.
func (s *Server) Close() {
	s.stopAgent()
}

func (s *Server) pushEvent(level, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activity = append([]agent.Event{{Time: time.Now(), Level: level, Message: message}}, s.activity...)
	if len(s.activity) > 60 {
		s.activity = s.activity[:60]
	}
}

func (s *Server) startAgent() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.metrics.Running {
		return nil
	}
	if strings.TrimSpace(s.cfg.Token) == "" {
		return fmt.Errorf("no access token configured — connect your account first")
	}
	s.runID++
	run := s.runID
	cfg := s.cfg
	c := client.New(cfg.APIURL, cfg.Token)
	s.client = c
	s.usage.SetLimit(cfg.DailyComputeLimit)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.cancel = cancel
	s.done = done
	go func() {
		defer close(done)
		err := agent.RunWithOptions(ctx, cfg, c, agent.Options{
			Quiet: true,
			Usage: s.usage,
			OnMetric: func(m agent.Metrics) {
				s.mu.Lock()
				s.metrics = m
				s.mu.Unlock()
			},
			OnEvent: func(e agent.Event) { s.pushEvent(e.Level, e.Message) },
		})
		if err != nil {
			s.pushEvent("error", err.Error())
		}
		s.mu.Lock()
		if s.runID == run {
			s.cancel = nil
			s.metrics.Running = false
		}
		s.mu.Unlock()
	}()
	return nil
}

func (s *Server) stopAgent() {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.runID++
	s.cancel = nil
	s.done = nil
	s.metrics.Running = false
	s.metrics.ActiveJobs = 0
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(4 * time.Second):
		}
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", s.handleAPI)
	mux.HandleFunc("/assets/", s.handleAsset)
	mux.HandleFunc("/", s.handleIndex)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLocalHost(r.Host) || !s.validOrigin(r) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func isLocalHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host == "::1"
}

func (s *Server) validOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	s.mu.Lock()
	port := s.port
	s.mu.Unlock()
	return origin == fmt.Sprintf("http://127.0.0.1:%d", port) ||
		origin == fmt.Sprintf("http://localhost:%d", port)
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Kuvio-Token") != s.token {
		writeError(w, http.StatusForbidden, "invalid local session token")
		return false
	}
	return true
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	raw, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "embedded UI missing", http.StatusInternalServerError)
		return
	}
	page := string(raw)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
	_, _ = w.Write([]byte(page))
}

func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/assets/config.js" {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, "window.kuvioToken = %q;\n", s.token)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/assets/")
	if strings.Contains(path, "..") {
		http.NotFound(w, r)
		return
	}
	data, err := staticFS.ReadFile("static/" + path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasSuffix(path, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(path, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(path, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	}
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(data)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

type configPatch struct {
	APIURL            *string  `json:"api_url"`
	Token             *string  `json:"token"`
	NodeName          *string  `json:"node_name"`
	Region            *string  `json:"region"`
	CPUCores          *int     `json:"cpu_cores"`
	MemoryMB          *int     `json:"memory_mb"`
	MaxConcurrentJobs *int     `json:"max_concurrent_jobs"`
	DailyComputeLimit *float64 `json:"daily_compute_limit_gb_sec"`
	PollMS            *int     `json:"poll_ms"`
}

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r) {
		return
	}
	path := r.URL.Path
	switch {
	case path == "/api/state" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.state())
	case path == "/api/config" && r.Method == http.MethodPut:
		s.updateConfig(w, r)
	case path == "/api/agent/start" && r.Method == http.MethodPost:
		if err := s.startAgent(); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case path == "/api/agent/stop" && r.Method == http.MethodPost:
		s.stopAgent()
		s.pushEvent("info", "Node stopped by operator")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case path == "/api/schedules" && r.Method == http.MethodGet:
		p, err := s.platformData(false)
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"schedules": p.schedules, "status": p.status})
	case path == "/api/schedules" && r.Method == http.MethodPost:
		s.createSchedules(w, r)
	case strings.HasPrefix(path, "/api/schedules/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(path, "/api/schedules/")
		if _, err := s.apiClient().Delete("/provider/schedule/" + id); err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		s.invalidatePlatform()
		s.pushEvent("info", "Availability window removed")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case path == "/api/status/pause" && r.Method == http.MethodPost:
		out, err := s.apiClient().Pause()
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		s.invalidatePlatform()
		writeJSON(w, http.StatusOK, out)
	case path == "/api/status/resume" && r.Method == http.MethodPost:
		out, err := s.apiClient().Resume()
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		s.invalidatePlatform()
		writeJSON(w, http.StatusOK, out)
	case path == "/api/doctor" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"checks": s.doctor()})
	case path == "/api/withdraw" && r.Method == http.MethodPost:
		var req struct {
			Amount      float64 `json:"amount"`
			Destination string  `json:"destination"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Amount <= 0 || req.Destination == "" {
			writeError(w, http.StatusBadRequest, "amount and destination are required")
			return
		}
		out, err := s.apiClient().Withdraw(req.Amount, req.Destination)
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		s.invalidatePlatform()
		writeJSON(w, http.StatusOK, out)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) state() map[string]any {
	s.mu.Lock()
	cfg := s.cfg
	metrics := s.metrics
	activity := append([]agent.Event(nil), s.activity...)
	port := s.port
	s.mu.Unlock()
	usage := s.usage.Snapshot()
	platform, perr := s.platformData(false)
	return map[string]any{
		"version":        config.Version,
		"port":           port,
		"config":         cfg.PublicView(),
		"token_set":      cfg.Token != "",
		"config_path":    config.Path(),
		"metrics":        metrics,
		"usage":          usage,
		"activity":       activity,
		"platform":       platform.status,
		"schedules":      platform.schedules,
		"earnings":       platform.earnings,
		"nodes":          platform.nodes,
		"platform_error": perr,
	}
}

func (s *Server) updateConfig(w http.ResponseWriter, r *http.Request) {
	var patch configPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	s.mu.Lock()
	cfg := s.cfg
	if patch.APIURL != nil {
		cfg.APIURL = strings.TrimSpace(*patch.APIURL)
	}
	if patch.Token != nil {
		cfg.Token = strings.TrimSpace(*patch.Token)
	}
	if patch.NodeName != nil {
		cfg.NodeName = strings.TrimSpace(*patch.NodeName)
	}
	if patch.Region != nil {
		cfg.Region = strings.TrimSpace(*patch.Region)
	}
	if patch.CPUCores != nil {
		cfg.CPUCores = *patch.CPUCores
	}
	if patch.MemoryMB != nil {
		cfg.MemoryMB = *patch.MemoryMB
	}
	if patch.MaxConcurrentJobs != nil {
		cfg.MaxConcurrentJobs = *patch.MaxConcurrentJobs
	}
	if patch.DailyComputeLimit != nil {
		cfg.DailyComputeLimit = *patch.DailyComputeLimit
	}
	if patch.PollMS != nil {
		cfg.PollMS = *patch.PollMS
	}
	cfg.Clamp()
	if cfg.NodeName == "" {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "Node name is required")
		return
	}
	if err := cfg.Save(); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "could not save config: "+err.Error())
		return
	}
	s.cfg = cfg
	s.client = client.New(cfg.APIURL, cfg.Token)
	s.usage.SetLimit(cfg.DailyComputeLimit)
	wasRunning := s.metrics.Running
	s.mu.Unlock()

	s.invalidatePlatform()
	if wasRunning {
		s.stopAgent()
		if cfg.Token != "" {
			_ = s.startAgent()
		}
	}
	s.pushEvent("success", "Configuration saved")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restarted": wasRunning})
}

func (s *Server) createSchedules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DayOfWeek string `json:"day_of_week"`
		StartTime string `json:"start_time"`
		EndTime   string `json:"end_time"`
		Preset    string `json:"preset"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Preset != "" {
		if err := s.applySchedulePreset(req.Preset); err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		s.invalidatePlatform()
		s.pushEvent("success", "Availability preset applied")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if _, err := s.apiClient().Post("/provider/schedule", map[string]any{
		"day_of_week": req.DayOfWeek, "start_time": req.StartTime, "end_time": req.EndTime,
	}); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.invalidatePlatform()
	s.pushEvent("success", fmt.Sprintf("Added %s %s–%s", req.DayOfWeek, req.StartTime, req.EndTime))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) applySchedulePreset(preset string) error {
	days := []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}
	type window struct{ day, start, end string }
	var windows []window
	switch preset {
	case "24/7":
		for _, d := range days {
			windows = append(windows, window{d, "00:00", "23:59"})
		}
	case "weekdays":
		for _, d := range days[:5] {
			windows = append(windows, window{d, "09:00", "18:00"})
		}
	case "clear":
		// remove all existing windows below
	default:
		return fmt.Errorf("unknown schedule preset %q", preset)
	}
	if preset != "clear" {
		existing, err := s.apiClient().Schedules()
		if err != nil {
			return err
		}
		for _, item := range existing {
			m, _ := item.(map[string]any)
			if id, _ := m["id"].(string); id != "" {
				if _, err := s.apiClient().Delete("/provider/schedule/" + id); err != nil {
					return err
				}
			}
		}
		for _, w := range windows {
			if _, err := s.apiClient().Post("/provider/schedule", map[string]any{
				"day_of_week": w.day, "start_time": w.start, "end_time": w.end,
			}); err != nil {
				return err
			}
		}
		return nil
	}
	existing, err := s.apiClient().Schedules()
	if err != nil {
		return err
	}
	for _, item := range existing {
		m, _ := item.(map[string]any)
		if id, _ := m["id"].(string); id != "" {
			if _, err := s.apiClient().Delete("/provider/schedule/" + id); err != nil {
				return err
			}
		}
	}
	return nil
}

type DoctorCheck struct {
	Label  string `json:"label"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func (s *Server) doctor() []DoctorCheck {
	s.mu.Lock()
	cfg := s.cfg
	running := s.metrics.Running
	s.mu.Unlock()
	var checks []DoctorCheck
	_, err := s.apiClient().Health()
	checks = append(checks, DoctorCheck{"API reachable", err == nil, cfg.APIURL})
	if err != nil {
		checks = append(checks, DoctorCheck{"Token valid", false, err.Error()})
		return checks
	}
	me, err := s.apiClient().Me()
	checks = append(checks, DoctorCheck{"Token valid", err == nil, detailOrError(err, fmt.Sprint(me["email"]))})
	st, err := s.apiClient().Status()
	checks = append(checks, DoctorCheck{"Provider profile", err == nil, detailOrError(err, fmt.Sprint(st["status"]))})
	scheds, err := s.apiClient().Schedules()
	today := time.Now().Weekday().String()
	covered := false
	for _, item := range scheds {
		m, _ := item.(map[string]any)
		if m["day_of_week"] == today || m["day"] == today {
			covered = true
		}
	}
	checks = append(checks, DoctorCheck{
		fmt.Sprintf("Availability for %s", today), err == nil && covered,
		detailOrError(err, fmt.Sprintf("%d window(s)", len(scheds))),
	})
	nodes, err := s.apiClient().Nodes()
	online := 0
	for _, item := range nodes {
		m, _ := item.(map[string]any)
		if m["online"] == true {
			online++
		}
	}
	checks = append(checks, DoctorCheck{
		"Online nodes", err == nil && online > 0,
		detailOrError(err, fmt.Sprintf("%d online", online)),
	})
	checks = append(checks, DoctorCheck{"Local agent", running, "running"})

	return checks
}

func detailOrError(err error, detail string) string {
	if err != nil {
		return err.Error()
	}
	return detail
}

func (s *Server) invalidatePlatform() {
	s.mu.Lock()
	s.platform.at = time.Time{}
	s.mu.Unlock()
}

func (s *Server) platformData(force bool) (cachedPlatform, error) {
	s.mu.Lock()
	cached := s.platform
	token := s.cfg.Token
	cfg := s.cfg
	s.mu.Unlock()
	if !force && token != "" && time.Since(cached.at) < 8*time.Second {
		return cached, nil
	}
	if token == "" {
		return cachedPlatform{}, nil
	}
	c := client.New(cfg.APIURL, cfg.Token)
	out := cachedPlatform{at: time.Now(), status: map[string]any{}, earnings: map[string]any{}}
	if st, err := c.Status(); err == nil {
		out.status = st
	} else {
		out.err = err.Error()
	}
	if scheds, err := c.Schedules(); err == nil {
		out.schedules = scheds
	} else if out.err == "" {
		out.err = err.Error()
	}
	if e, err := c.Earnings(); err == nil {
		out.earnings = e
	} else if out.err == "" {
		out.err = err.Error()
	}
	if nodes, err := c.Nodes(); err == nil {
		out.nodes = nodes
	} else if out.err == "" {
		out.err = err.Error()
	}
	s.mu.Lock()
	s.platform = out
	s.mu.Unlock()
	return out, nil
}
