package agent

import (
	"path/filepath"
	"testing"
)

func TestUsageTrackerEnforcesDailyBudgetAndPersists(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")

	u := NewUsageTracker(2.0, state) // 2 GB-s per day
	if !u.CanClaim(1024, 10) {
		t.Fatal("expected claim allowed under budget")
	}
	u.Record(1024, 1000, false) // 1 GB-s
	snap := u.Snapshot()
	if snap.UsedGBSec != 1 || snap.Jobs != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// Reload from disk: budget consumption must survive a restart.
	reloaded := NewUsageTracker(2.0, state)
	if got := reloaded.Snapshot().UsedGBSec; got != 1 {
		t.Fatalf("expected persisted usage 1, got %v", got)
	}
	if !reloaded.CanClaim(1024, 5) {
		t.Fatal("expected claim allowed with remaining budget")
	}
	reloaded.Record(1024, 1000, false) // total 2 GB-s
	reloaded.ResetIfNewDay()
	if reloaded.CanClaim(1024, 10) {
		t.Fatal("expected claim blocked when daily budget is exhausted")
	}
	if !reloaded.Snapshot().BudgetBlocked {
		t.Fatal("expected budget_blocked metric to be set")
	}

	// Unlimited (0) always allows claims.
	reloaded.SetLimit(0)
	if !reloaded.CanClaim(4096, 60) {
		t.Fatal("expected unlimited budget to allow claims")
	}
}
