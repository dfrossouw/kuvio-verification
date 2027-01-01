package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// UsageTracker caps the compute a node may consume per UTC day, measured in
// GB-seconds using the advertised per-job memory allocation. Daily usage is
// persisted so restarting the app does not reset the budget.
type UsageTracker struct {
	mu            sync.Mutex
	date          string
	usedGBSec     float64
	limitGBSec    float64
	jobs          int
	errors        int
	stateFile     string
	budgetBlocked bool
}

type persistedUsage struct {
	Date      string  `json:"date"`
	UsedGBSec float64 `json:"used_gb_sec"`
	Jobs      int     `json:"jobs"`
	Errors    int     `json:"errors"`
}

func NewUsageTracker(limitGBSec float64, stateFile string) *UsageTracker {
	u := &UsageTracker{limitGBSec: limitGBSec, stateFile: stateFile}
	u.ResetIfNewDay()
	return u
}

func (u *UsageTracker) today() string { return time.Now().UTC().Format("2006-01-02") }

func (u *UsageTracker) ResetIfNewDay() {
	u.mu.Lock()
	defer u.mu.Unlock()
	today := u.today()
	if u.date == today {
		return
	}
	u.date = today
	u.usedGBSec = 0
	u.jobs = 0
	u.errors = 0
	if u.stateFile != "" {
		if data, err := os.ReadFile(u.stateFile); err == nil {
			var p persistedUsage
			if json.Unmarshal(data, &p) == nil && p.Date == today {
				u.usedGBSec = p.UsedGBSec
				u.jobs = p.Jobs
				u.errors = p.Errors
			}
		}
	}
	u.saveLocked()
}

func (u *UsageTracker) saveLocked() {
	if u.stateFile == "" {
		return
	}
	data, err := json.Marshal(persistedUsage{
		Date: u.date, UsedGBSec: u.usedGBSec, Jobs: u.jobs, Errors: u.errors,
	})
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(u.stateFile), 0o700)
	_ = os.WriteFile(u.stateFile, append(data, '\n'), 0o600)
}

func (u *UsageTracker) SetLimit(limit float64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if limit < 0 {
		limit = 0
	}
	u.limitGBSec = limit
}

// CanClaim conservatively checks whether the worst-case cost of a job fits in
// today's remaining allowance.
func (u *UsageTracker) CanClaim(memoryMB, timeoutSec int) bool {
	u.ResetIfNewDay()
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.limitGBSec <= 0 {
		u.budgetBlocked = false
		return true
	}
	worstCase := float64(memoryMB) / 1024 * float64(timeoutSec) / 1000
	ok := u.usedGBSec+worstCase <= u.limitGBSec
	u.budgetBlocked = !ok
	return ok
}

// Record adds actual GB-seconds consumed by a completed job.
func (u *UsageTracker) Record(memoryMB, durationMs int, failed bool) {
	u.ResetIfNewDay()
	u.mu.Lock()
	defer u.mu.Unlock()
	u.usedGBSec += float64(memoryMB) / 1024 * float64(durationMs) / 1000
	u.jobs++
	if failed {
		u.errors++
	}
	u.saveLocked()
}

type UsageSnapshot struct {
	Date          string  `json:"date"`
	UsedGBSec     float64 `json:"used_gb_sec"`
	LimitGBSec    float64 `json:"limit_gb_sec"`
	Jobs          int     `json:"jobs"`
	Errors        int     `json:"errors"`
	BudgetBlocked bool    `json:"budget_blocked"`
}

func (u *UsageTracker) Snapshot() UsageSnapshot {
	u.ResetIfNewDay()
	u.mu.Lock()
	defer u.mu.Unlock()
	return UsageSnapshot{
		Date: u.date, UsedGBSec: u.usedGBSec, LimitGBSec: u.limitGBSec,
		Jobs: u.jobs, Errors: u.errors, BudgetBlocked: u.budgetBlocked,
	}
}

// Metrics is a point-in-time view of the running agent.
type Metrics struct {
	Running       bool      `json:"running"`
	NodeID        string    `json:"node_id,omitempty"`
	StartedAt     time.Time `json:"started_at,omitempty"`
	LastHeartbeat time.Time `json:"last_heartbeat,omitempty"`
	LastJob       time.Time `json:"last_job,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
	ActiveJobs    int       `json:"active_jobs"`
	Capacity      int       `json:"capacity"`
}

// Event is a short activity log entry shown in the local app.
type Event struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"` // info, success, error
	Message string    `json:"message"`
}
