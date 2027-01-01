package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/dop251/goja"
)

// executeJob runs guest JavaScript with no host objects except `input`, and
// an interrupt-based timeout. The contract matches apps/api's goja adapter:
// handler(input), main(input), or a bare body with `return`.
func executeJob(code, inputJSON string, timeout time.Duration) (output string, durationMs int, err error) {
	start := time.Now()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("execution panic: %v", r)
		}
	}()

	vm := goja.New()
	var input any
	if strings.TrimSpace(inputJSON) != "" {
		if err := json.Unmarshal([]byte(inputJSON), &input); err != nil {
			return "", elapsed(start), fmt.Errorf("invalid input JSON: %w", err)
		}
	}
	inputVal := vm.ToValue(input)
	_ = vm.Set("input", inputVal)

	timer := time.AfterFunc(timeout, func() { vm.Interrupt("execution timed out") })
	defer timer.Stop()

	var result goja.Value
	if _, compileErr := goja.Compile("function", code, false); compileErr == nil {
		if _, err := vm.RunString(code); err != nil {
			return "", elapsed(start), clean(err)
		}
		if h, ok := goja.AssertFunction(vm.Get("handler")); ok {
			v, err := h(goja.Undefined(), inputVal)
			if err != nil {
				return "", elapsed(start), clean(err)
			}
			result = v
		} else if m, ok := goja.AssertFunction(vm.Get("main")); ok {
			v, err := m(goja.Undefined(), inputVal)
			if err != nil {
				return "", elapsed(start), clean(err)
			}
			result = v
		} else {
			return wrapped(vm, code, inputVal, start)
		}
	} else {
		return wrapped(vm, code, inputVal, start)
	}

	if result == nil || goja.IsUndefined(result) || goja.IsNull(result) {
		return "null", elapsed(start), nil
	}
	return marshal(result, start)
}

func wrapped(vm *goja.Runtime, code string, inputVal goja.Value, start time.Time) (string, int, error) {
	fnVal, err := vm.RunString("(function(__input){ var input = __input;\n" + code + "\n})")
	if err != nil {
		return "", elapsed(start), clean(err)
	}
	fn, ok := goja.AssertFunction(fnVal)
	if !ok {
		return "null", elapsed(start), nil
	}
	v, err := fn(goja.Undefined(), inputVal)
	if err != nil {
		return "", elapsed(start), clean(err)
	}
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) {
		return "null", elapsed(start), nil
	}
	return marshal(v, start)
}

func marshal(v goja.Value, start time.Time) (string, int, error) {
	b, err := json.Marshal(v.Export())
	if err != nil {
		b, _ = json.Marshal(v.String())
	}
	return string(b), elapsed(start), nil
}

func clean(err error) error {
	msg := strings.TrimPrefix(err.Error(), "GoError: ")
	return fmt.Errorf("%s", msg)
}

func elapsed(start time.Time) int {
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		return 1
	}
	return ms
}
