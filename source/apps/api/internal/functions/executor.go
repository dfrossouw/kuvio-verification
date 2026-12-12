package functions

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/dop251/goja"
)

// Executor is the sandbox port. The local adapter runs JavaScript in-process
// via goja (no filesystem/network access for guest code). A future
// container/gVisor adapter implements the same port for provider nodes.
type Executor interface {
	// CompileCheck validates guest code for the given runtime without running it.
	CompileCheck(runtime, code string) error
	Execute(ctx context.Context, runtime, code, inputJSON string, timeout time.Duration) (outputJSON string, durationMs int, err error)
}

type GojaExecutor struct{}

func NewGojaExecutor() *GojaExecutor { return &GojaExecutor{} }

func (e *GojaExecutor) CompileCheck(_ string, code string) error {
	if _, err := goja.Compile("function", code, false); err == nil {
		return nil
	}
	// Bare-body code only compiles when wrapped in a function.
	_, err := goja.Compile("wrapped", "(function(input){\n"+code+"\n})", false)
	return err
}

func (e *GojaExecutor) Execute(ctx context.Context, _, code, inputJSON string, timeout time.Duration) (string, int, error) {
	start := time.Now()
	vm := goja.New()
	// Guest code gets no host objects except its input. JSON global is provided by goja.
	var input any
	if strings.TrimSpace(inputJSON) != "" {
		if err := json.Unmarshal([]byte(inputJSON), &input); err != nil {
			return "", elapsed(start), fmt.Errorf("invalid input JSON: %w", err)
		}
	}
	inputVal := vm.ToValue(input)
	_ = vm.Set("input", inputVal)

	// Interrupt on timeout or context cancellation.
	timer := time.AfterFunc(timeout, func() { vm.Interrupt("execution timed out") })
	defer timer.Stop()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			vm.Interrupt("execution cancelled")
		case <-done:
		}
	}()
	defer close(done)

	// Bare-body code (`return ...` at top level) does not compile as a
	// program; detect that first and go straight to the wrapped form.
	if _, err := goja.Compile("function", code, false); err != nil {
		return e.executeWrapped(vm, code, inputVal, start)
	}

	var result goja.Value
	// Preferred contract: code defines `function handler(input) { ... }`.
	if _, err := vm.RunString(code); err != nil {
		return "", elapsed(start), cleanErr(err)
	}
	if h, ok := goja.AssertFunction(vm.Get("handler")); ok {
		v, err := h(goja.Undefined(), inputVal)
		if err != nil {
			return "", elapsed(start), cleanErr(err)
		}
		result = v
	} else if m, ok := goja.AssertFunction(vm.Get("main")); ok {
		v, err := m(goja.Undefined(), inputVal)
		if err != nil {
			return "", elapsed(start), cleanErr(err)
		}
		result = v
	} else {
		return e.executeWrapped(vm, code, inputVal, start)
	}
	if result == nil || goja.IsUndefined(result) || goja.IsNull(result) {
		return "null", elapsed(start), nil
	}
	exported := result.Export()
	out, err := json.Marshal(exported)
	if err != nil {
		// Fall back to the JS string representation for non-JSON values.
		return jsonString(result.String()), elapsed(start), nil
	}
	return string(out), elapsed(start), nil
}

// executeWrapped runs bare-body code with `input` in scope and `return` allowed.
func (e *GojaExecutor) executeWrapped(vm *goja.Runtime, code string, inputVal goja.Value, start time.Time) (string, int, error) {
	fnVal, err := vm.RunString("(function(__goja_input){\nvar input = __goja_input;\n" + code + "\n})")
	if err != nil {
		return "", elapsed(start), cleanErr(err)
	}
	fn, ok := goja.AssertFunction(fnVal)
	if !ok {
		return "null", elapsed(start), nil
	}
	v, err := fn(goja.Undefined(), inputVal)
	if err != nil {
		return "", elapsed(start), cleanErr(err)
	}
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) {
		return "null", elapsed(start), nil
	}
	out, err := json.Marshal(v.Export())
	if err != nil {
		return jsonString(v.String()), elapsed(start), nil
	}
	return string(out), elapsed(start), nil
}

// elapsed returns billing duration in ms with a 1ms minimum so very fast
// executions still meter (and price) sensibly.
func elapsed(start time.Time) int {
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		return 1
	}
	return ms
}

func cleanErr(err error) error {
	msg := err.Error()
	msg = strings.TrimPrefix(msg, "GoError: ")
	return fmt.Errorf("%s", msg)
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
