package result

import "fmt"

type Result[T any] struct {
	V   T
	Err error
}

func Ok[T any](v T) Result[T] {
	return Result[T]{v, nil}
}

func Err[T any](err error) Result[T] {
	return Result[T]{*new(T), err}
}

func New[T any](v T, err error) Result[T] {
	if err != nil {
		return Err[T](err)
	}
	return Ok(v)
}

func (r Result[T]) Wrap(s string) Result[T] {
	if r.Err != nil {
		return Err[T](fmt.Errorf("%s: %w", s, r.Err))
	}
	return r
}

func (r Result[T]) Wrapf(format string, args ...any) Result[T] {
	if r.Err != nil {
		return Err[T](fmt.Errorf("%s: %w", fmt.Sprintf(format, args...), r.Err))
	}
	return r
}

func (r Result[T]) Unpack() (T, error) {
	return r.V, r.Err
}

func (r Result[T]) Call0[A1 any](
	f func(T, A1) error,
	a1 A1,
) error {
	if r.Err != nil {
		return r.Err
	}
	return f(r.V, a1)
}

func (r Result[T]) Call1E[A1, R any](
	f func(T, A1) (R, error),
	a1 A1,
) Result[R] {
	if r.Err != nil {
		return Err[R](r.Err)
	}
	return New(f(r.V, a1))
}
