package wish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"

	"integration/rsyscall/epoll"
)

// ErrHangup is returned by RunREPL when the REPL connection hung up: the
// RDHUP that cancels the REPL even mid-evaluation, the original's
// "REPL connection hangup".
var ErrHangup = errors.New("wish: REPL connection hangup")

// EvalFunc evaluates one REPL line against the REPL's variables, the
// arepl.evaluate hook: it returns the line's value rendered as text, or an
// error shown to the user.
type EvalFunc func(line string, vars map[string]any) (string, error)

// EvalShell is an EvalFunc passing each line through unchanged: the
// underlying transport decides what a line means (shell command,
// expression, automation protocol).
func EvalShell(vars map[string]any) EvalFunc {
	return func(line string, _ map[string]any) (string, error) {
		return line, nil
	}
}

// RunREPL serves a REPL on infd/outfd until the wanted type arrives or the
// connection hangs up, the original's run_repl: the message prints on
// start; every line is evaluated with eval; a line whose evaluated value
// converts to wanted ends the REPL with it. RDHUP on infd cancels the REPL
// even mid-evaluation. vars is shown to the eval function.
func RunREPL(ctx context.Context, infd, outfd *epoll.AsyncFD, wanted reflect.Type,
	message string, vars map[string]any, eval EvalFunc,
) (any, error) {
	if vars == nil {
		vars = map[string]any{}
	}
	if eval == nil {
		eval = EvalShell(vars)
	}
	hangup := infd.WaitForRdhup()
	if _, err := outfd.Write([]byte(message + "\n")); err != nil {
		return nil, fmt.Errorf("wish: writing REPL message: %w", err)
	}
	rbuf := epoll.NewAsyncReadBuffer(infd, 4096)
	for {
		line, err := rbuf.ReadLine()
		if err != nil {
			select {
			case <-hangup:
				return nil, ErrHangup
			default:
			}
			if errors.Is(err, io.EOF) || errors.Is(err, epoll.ErrRemovedFromEpoll) || errors.Is(err, epoll.ErrStopped) {
				return nil, ErrHangup
			}
			return nil, err
		}
		out, evalErr := eval(strings.TrimRight(string(line), "\r\n"), vars)
		if evalErr != nil {
			outfd.Write([]byte(evalErr.Error() + "\n"))
			continue
		}
		v, convErr := convert(out, wanted)
		if convErr != nil {
			outfd.Write([]byte(convErr.Error() + "\n"))
			continue
		}
		return v, nil
	}
}

// convert turns the evaluated text into the wished type: the WishGranter's
// type-check. Strings pass through; ints, bools, and byte slices parse.
func convert(s string, wanted reflect.Type) (any, error) {
	if wanted == nil {
		return s, nil
	}
	switch wanted.Kind() {
	case reflect.String:
		return s, nil
	case reflect.Int, reflect.Int64:
		n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("wish: %q is not an %s", s, wanted)
		}
		return reflect.ValueOf(n).Convert(wanted).Interface(), nil
	case reflect.Bool:
		b, err := strconv.ParseBool(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("wish: %q is not a bool", s)
		}
		return b, nil
	case reflect.Slice:
		if wanted.Elem().Kind() == reflect.Uint8 {
			return []byte(s), nil
		}
	}
	return nil, fmt.Errorf("wish: cannot convert %q to %s", s, wanted)
}
