package agent

import (
	"strings"
	"testing"
	"time"
)

func TestExecuteHandler(t *testing.T) {
	out, ms, err := executeJob(`function handler(input) { return { sum: input.a + input.b }; }`, `{"a":40,"b":2}`, 5*time.Second)
	if err != nil || out != `{"sum":42}` || ms < 1 {
		t.Fatalf("out=%s ms=%d err=%v", out, ms, err)
	}
}

func TestExecuteBareReturnAndMain(t *testing.T) {
	out, _, err := executeJob(`return { doubled: input.n * 2 };`, `{"n":3}`, 5*time.Second)
	if err != nil || out != `{"doubled":6}` {
		t.Fatalf("bare: %s %v", out, err)
	}
	out, _, err = executeJob(`function main(input) { return input.value.toUpperCase(); }`, `{"value":"kuvio"}`, 5*time.Second)
	if err != nil || out != `"KUVIO"` {
		t.Fatalf("main: %s %v", out, err)
	}
}

func TestExecuteErrorAndTimeout(t *testing.T) {
	_, _, err := executeJob(`function handler(input) { throw new Error("boom"); }`, `{}`, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected boom, got %v", err)
	}
	_, _, err = executeJob(`function handler(input) { while (true) {} }`, `{}`, 200*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout, got %v", err)
	}
}
