package agent

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dfrossouw/kuvio-verification/provider/internal/client"
	"github.com/dfrossouw/kuvio-verification/provider/internal/config"
)

// Options customizes the agent loop for the CLI or the local app.
type Options struct {
	Verbose  bool
	Quiet    bool // suppress CLI-style stdout lines (used by the local app)
	Usage    *UsageTracker
	OnMetric func(Metrics)
	OnEvent  func(Event)
}

// Run registers this machine as a provider node, sends heartbeats, claims
// jobs, executes them locally, and reports results until interrupted.
func Run(cfg config.Config, c *client.Client, verbose bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return RunWithOptions(ctx, cfg, c, Options{Verbose: verbose})
}

// RunWithOptions is the cancellable agent loop used by both the CLI and the
// local provider app. It enforces MaxConcurrentJobs and the daily compute
// budget before claiming work.
func RunWithOptions(ctx context.Context, cfg config.Config, c *client.Client, opts Options) error {
	usage := opts.Usage
	if usage == nil {
		usage = NewUsageTracker(cfg.DailyComputeLimit, config.StatePath())
	}
	emit := func(level, msg string) {
		if opts.OnEvent != nil {
			opts.OnEvent(Event{Time: time.Now(), Level: level, Message: msg})
		}
		if opts.Verbose {
			prefix := "●"
			if level == "error" {
				prefix = "✗"
			} else if level == "success" {
				prefix = "✓"
			}
			log.Printf("%s %s", prefix, msg)
		}
	}
	metrics := Metrics{Running: true, Capacity: cfg.MaxConcurrentJobs, StartedAt: time.Now()}
	var mu sync.Mutex
	update := func(fn func(*Metrics)) {
		mu.Lock()
		fn(&metrics)
		snap := metrics
		mu.Unlock()
		if opts.OnMetric != nil {
			opts.OnMetric(snap)
		}
	}
	update(func(*Metrics) {})

	payload := map[string]any{
		"name": cfg.NodeName, "region": cfg.Region,
		"cpu_cores": cfg.CPUCores, "memory_mb": cfg.MemoryMB,
		"max_concurrent_jobs":        cfg.MaxConcurrentJobs,
		"daily_compute_limit_gb_sec": cfg.DailyComputeLimit,
		"version":                    config.Version,
	}
	priv, publicKey, err := LoadOrCreateKey()
	if err != nil {
		return fmt.Errorf("load proof key: %w", err)
	}
	// The API pins this key: results are accepted only with proofs signed by it.
	registration := map[string]any{}
	for k, v := range payload {
		registration[k] = v
	}
	registration["public_key"] = publicKey
	node, err := c.RegisterNode(registration)
	if err != nil {
		update(func(m *Metrics) { m.Running = false })
		return fmt.Errorf("register node: %w", err)
	}
	nodeID, _ := node["id"].(string)
	if nodeID == "" {
		update(func(m *Metrics) { m.Running = false })
		return fmt.Errorf("API did not return a node id")
	}
	me, err := c.Me()
	if err != nil {
		update(func(m *Metrics) { m.Running = false })
		return fmt.Errorf("resolve provider identity: %w", err)
	}
	providerID, _ := me["id"].(string)
	update(func(m *Metrics) { m.NodeID = nodeID })

	emit("success", fmt.Sprintf("Node online: %s (id %s)", cfg.NodeName, shortID(nodeID)))
	if !opts.Verbose && !opts.Quiet {
		fmt.Printf("● Node online: %s (id %s)\n", cfg.NodeName, shortID(nodeID))
		fmt.Printf("  API: %s | region: %s | %d vCPU / %d MB | %d concurrent jobs\n",
			c.Base, cfg.Region, cfg.CPUCores, cfg.MemoryMB, cfg.MaxConcurrentJobs)
		if cfg.DailyComputeLimit > 0 {
			fmt.Printf("  Daily compute allowance: %.2f GB-s\n", cfg.DailyComputeLimit)
		}
		fmt.Println("  Waiting for work… (Ctrl+C to stop)")
	}

	heartbeat := time.NewTicker(15 * time.Second)
	claim := time.NewTicker(time.Duration(cfg.PollMS) * time.Millisecond)
	defer heartbeat.Stop()
	defer claim.Stop()

	slots := make(chan struct{}, cfg.MaxConcurrentJobs)
	var active atomic.Int32
	cleanup := func() {
		_, _ = c.Offline(nodeID)
		update(func(m *Metrics) { m.Running = false; m.ActiveJobs = 0 })
		emit("info", fmt.Sprintf("Node offline. %d job(s) executed this session.", usage.Snapshot().Jobs))
	}

	for {
		select {
		case <-ctx.Done():
			cleanup()
			return nil
		case <-heartbeat.C:
			if _, err := c.Heartbeat(nodeID, payload); err != nil {
				update(func(m *Metrics) { m.LastError = err.Error() })
				emit("error", "heartbeat failed: "+err.Error())
			} else {
				update(func(m *Metrics) { m.LastError = ""; m.LastHeartbeat = time.Now() })
			}
		case <-claim.C:
			usage.ResetIfNewDay()
			// Do not claim if today's compute allowance is exhausted.
			if !usage.CanClaim(cfg.MemoryMB, 10) {
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				continue // all local execution slots are busy
			}
			job, err := c.Claim(nodeID)
			if err != nil {
				<-slots
				update(func(m *Metrics) { m.LastError = err.Error() })
				if !opts.Verbose && !opts.Quiet {
					fmt.Fprintf(os.Stderr, "  claim failed: %v\n", err)
				}
				emit("error", "claim failed: "+err.Error())
				continue
			}
			if job == nil {
				<-slots
				continue
			}
			active.Add(1)
			update(func(m *Metrics) { m.ActiveJobs = int(active.Load()) })
			go func(job map[string]any) {
				defer func() {
					active.Add(-1)
					update(func(m *Metrics) { m.ActiveJobs = int(active.Load()) })
					<-slots
				}()
				executeAndReport(job, cfg, c, nodeID, providerID, priv, publicKey, usage,
					emit, update, opts.Verbose || opts.Quiet)
			}(job)
		}
	}
}

func executeAndReport(
	job map[string]any, cfg config.Config, c *client.Client, nodeID, providerID string,
	priv ed25519.PrivateKey, publicKey string, usage *UsageTracker,
	emit func(string, string), update func(func(*Metrics)), suppressConsole bool,
) {
	executionID, _ := job["execution_id"].(string)
	code, _ := job["code"].(string)
	input, _ := job["input_json"].(string)
	timeoutSec := intNum(job["timeout_sec"])
	if timeoutSec < 1 {
		timeoutSec = 10
	}
	jobMemory := intNum(job["memory_mb"])
	if jobMemory < 64 {
		jobMemory = cfg.MemoryMB
	}
	started := time.Now()
	output, durationMs, execErr := executeJob(code, input, time.Duration(timeoutSec)*time.Second)
	result := map[string]any{
		"node_id": nodeID, "status": "success",
		"output_json": output, "duration_ms": durationMs,
	}
	if execErr != nil {
		result["status"] = "failed"
		result["error_message"] = execErr.Error()
		result["output_json"] = ""
	}
	statement, signature, signErr := SignProof(priv, publicKey, executionID,
		fmt.Sprint(job["function_id"]), providerID, fmt.Sprint(result["status"]),
		input, fmt.Sprint(result["output_json"]), durationMs)
	if signErr != nil {
		emit("error", "proof signing failed: "+signErr.Error())
	} else {
		result["proof"] = map[string]any{
			"statement": statement, "signature": signature, "public_key": publicKey,
		}
	}
	if _, err := c.Report(executionID, result); err != nil {
		emit("error", fmt.Sprintf("report %s failed: %v", shortID(executionID), err))
		update(func(m *Metrics) { m.LastError = err.Error() })
		return
	}
	usage.Record(jobMemory, durationMs, execErr != nil)
	update(func(m *Metrics) { m.LastJob = time.Now(); m.LastError = "" })
	status := fmt.Sprint(result["status"])
	msg := fmt.Sprintf("%s → %s in %s (%dms)", shortID(executionID), status, time.Since(started).Round(time.Millisecond), durationMs)
	if execErr != nil {
		emit("error", msg)
	} else {
		emit("success", msg)
	}
	if !suppressConsole {
		mark := "✓"
		if execErr != nil {
			mark = "✗"
		}
		fmt.Printf("  %s %s  %s  %dms\n", mark, shortID(executionID), status, durationMs)
	}
}

func intNum(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	}
	return 0
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return strings.TrimSpace(id)
}
