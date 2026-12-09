// Package clierr defines the CLI's error model: stable error codes and exit statuses that
// scripts and coding agents can rely on.
package clierr

import (
	"errors"
	"fmt"
)

// ExitCode is the process status a failure maps to. The values are part of the CLI contract:
// scripts and coding agents branch on them, so existing values never change meaning.
type ExitCode int

const (
	ExitOK          ExitCode = 0
	ExitError       ExitCode = 1 // unexpected failure, network error, server error
	ExitUsage       ExitCode = 2 // bad flags or arguments
	ExitAuth        ExitCode = 3 // not signed in, or the session ended
	ExitForbidden   ExitCode = 4 // signed in but not permitted
	ExitConflict    ExitCode = 5 // stale version or concurrent change; re-read and retry
	ExitInvalid     ExitCode = 6 // the server or a local check rejected the input
	ExitNotFound    ExitCode = 7
	ExitRateLimited ExitCode = 8
	ExitCanceled    ExitCode = 130
)

// Error is a failure with a stable machine-readable code and an exit status.
type Error struct {
	Exit    ExitCode
	Code    string // stable identifier, e.g. "not_logged_in" or a server error code
	Message string // human explanation
	Hint    string // optional next step
	Details any    // optional structured detail (server payload, validation problems)
	Err     error  // wrapped cause
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Code
}

func (e *Error) Unwrap() error { return e.Err }

// UsageError reports invalid flags or arguments.
func UsageError(format string, args ...any) error {
	return &Error{Exit: ExitUsage, Code: "usage", Message: fmt.Sprintf(format, args...)}
}

// InvalidError reports input rejected by a local check.
func InvalidError(code, message string, details any) error {
	return &Error{Exit: ExitInvalid, Code: code, Message: message, Details: details}
}

// ErrCanceled is returned when the user declines a confirmation.
var ErrCanceled = &Error{Exit: ExitCanceled, Code: "canceled", Message: "canceled"}

// ErrSilent ends a command with a non-zero exit code and prints nothing. `hsulab connect ssh proxy` returns it when its
// tunnel ends: ssh has already reported the session, and the proxy only has to end at once.
var ErrSilent = &Error{Exit: ExitError, Code: "silent", Message: "tunnel ended"}

// Silent ends a command with exit code and prints nothing: another process already reported the failure.
func Silent(code ExitCode) error {
	return &Error{Exit: code, Code: "silent", Message: "already reported", Err: ErrSilent}
}

// ErrNotLoggedIn is returned when no credentials are stored.
var ErrNotLoggedIn = &Error{
	Exit:    ExitAuth,
	Code:    "not_logged_in",
	Message: "not signed in",
	Hint:    "run `hsulab auth login` (use --device on a machine without a browser)",
}

// AsError converts any error into an *Error, defaulting to ExitError.
func AsError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return &Error{Exit: ExitError, Code: "error", Message: err.Error(), Err: err}
}
