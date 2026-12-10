//go:build !windows

package service

import (
	"context"
	"errors"
)

// newSCMBackend is only used on Windows.
func newSCMBackend(Layout) Backend { return unsupported{} }

type unsupported struct{}

var errNotWindows = errors.New("the Windows service manager is not available on this platform")

func (unsupported) Install(context.Context, Spec) ([]LedgerEntry, error) { return nil, errNotWindows }
func (unsupported) Uninstall(context.Context) error                      { return errNotWindows }
func (unsupported) Start(context.Context) error                          { return errNotWindows }
func (unsupported) Stop(context.Context) error                           { return errNotWindows }
func (unsupported) Reconcile(context.Context, Spec) (bool, error)        { return false, errNotWindows }
