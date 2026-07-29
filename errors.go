package egresseddie

import (
	"errors"

	"github.com/capnspacehook/egress-eddie/assert"
)

// errMalformed is returned when a DNS request or response is malformed
// such that attempts to parse it would likely result in a panic.
var errMalformed = errors.New("message is malformed")

// errorGate is a helper for permissive mode. It records a list of
// errors that have been encountered and allows callers to determine
// when they should stop processing and return if an error is serious.
type errorGate struct {
	permissive bool
	errs       []error
}

func (e *errorGate) Error() string {
	if e.empty() {
		return ""
	}
	if len(e.errs) == 1 {
		return e.errs[0].Error()
	}
	return errors.Join(e.errs...).Error()
}

func (e *errorGate) Unwrap() []error {
	return e.errs
}

// stop records err and returns true if err is a serious error and
// should be returned immediately.
func (e *errorGate) stop(err error) bool {
	// if we're not in permissive mode we should always stop and return
	// whatever error we encounter
	if !e.permissive {
		if assert.Enabled && !e.empty() {
			panic("stop would discard errors in non-empty errorGate")
		}
		e.errs = []error{err}
		return true
	}

	if s, ok := errors.AsType[*errorGate](err); ok {
		e.errs = append(e.errs, s.errs...)
	} else {
		e.errs = append(e.errs, err)
	}

	return errors.Is(err, errMalformed)
}

// add adds a single error; the error must not be another errorGate.
func (e *errorGate) add(err error) {
	if assert.Enabled {
		if _, ok := errors.AsType[*errorGate](err); ok {
			panic("add called with another errorGate")
		}
	}

	e.errs = append(e.errs, err)
}

// result returns nil if no errors have been recorded and the error
// gate otherwise.
func (e *errorGate) result() error {
	if e.empty() {
		return nil
	}
	return e
}

func (e *errorGate) disallowedError() *filterError {
	if assert.Enabled && e.empty() {
		panic("disallowedError called on empty errorGate")
	}

	return &filterError{
		serveFail: false,
		error:     e,
	}
}

func (e *errorGate) serveFailError(err error) *filterError {
	e.add(err)
	return &filterError{
		serveFail: true,
		error:     e,
	}
}

func (e *errorGate) empty() bool {
	return len(e.errs) == 0
}

type filterError struct {
	serveFail bool
	error
}

func (f filterError) Unwrap() error {
	return f.error
}
