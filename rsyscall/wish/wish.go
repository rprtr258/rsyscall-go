// Package wish ports rsyscall.org's wish library: typed requests for a
// value, granted by dropping to an interactive REPL. "Wishing" is a
// version of raising that returns a value: code wishes for a value of a
// type, the closest bound WishGranter presents the wish to a human (or
// another automation), and the granted value flows back. As with raise and
// handlers, unwished-for propagation is safe — an ungranted wish errors.
package wish

import (
	"context"
	"fmt"
	"reflect"
	"runtime/debug"
)

// Wish is a request for a value of WantedType, carrying the message shown
// to the granter and the wishing stack, the original's Wish exception.
type Wish struct {
	WantedType reflect.Type
	Message    string
	Stack      []byte

	response chan wishResult
}

type wishResult struct {
	value any
	err   error
}

// New returns a Wish for a value of wanted's type, with the message the
// granter sees. The wishing stack is captured here, at wish time.
func New(wantedType any, message string) *Wish {
	return &Wish{
		WantedType: reflect.TypeOf(wantedType),
		Message:    message,
		Stack:      debug.Stack(),
		response:   make(chan wishResult, 1),
	}
}

// Resolve grants the wish with v, if v has the wished type; the granter
// may type-check the value, like the original's WishGranter.
func (w *Wish) Resolve(v any) error {
	if v != nil && w.WantedType != nil && reflect.TypeOf(v) != w.WantedType {
		return fmt.Errorf("wish: granted %T, wanted %s", v, w.WantedType)
	}
	w.response <- wishResult{value: v}
	return nil
}

// Reject fails the wish: the granter couldn't or wouldn't grant it.
func (w *Wish) Reject(err error) {
	w.response <- wishResult{err: err}
}

// Result blocks until the wish is granted or rejected.
func (w *Wish) Result() (any, error) {
	r := <-w.response
	return r.value, r.err
}

// Error renders the wish as the message plus the wishing stack, for
// showing the granter.
func (w *Wish) Error() string {
	return w.Message + "\n" + string(w.Stack)
}

// WishGranter satisfies wishes: a REPL for a human, an automation, or a
// test double.
type WishGranter interface {
	Grant(w *Wish) error
}

// granterKey scopes the current granter in a context.
type granterKey struct{}

// CtxGranter is the context key the current WishGranter is stored under.
var CtxGranter = granterKey{}

// WithGranter returns a context with g as the wish granter.
func WithGranter(ctx context.Context, g WishGranter) context.Context {
	return context.WithValue(ctx, CtxGranter, g)
}

// Grant presents the wish to the closest bound WishGranter and blocks for
// the result. Without a granter, the wish errors — raise with no handler.
func Grant(ctx context.Context, w *Wish) (any, error) {
	g, _ := ctx.Value(CtxGranter).(WishGranter)
	if g == nil {
		return nil, fmt.Errorf("wish: no wish granter bound: %s", w.Message)
	}
	if err := g.Grant(w); err != nil {
		return nil, err
	}
	return w.Result()
}

// WishFor is the whole wish flow in one call: wish for a T, grant it, and
// get the T back.
func WishFor[T any](ctx context.Context, message string) (T, error) {
	var zero T
	w := New(zero, message)
	v, err := Grant(ctx, w)
	if err != nil {
		return zero, err
	}
	got, ok := v.(T)
	if !ok {
		return zero, fmt.Errorf("wish: granted %T, wanted %T", v, zero)
	}
	return got, nil
}
