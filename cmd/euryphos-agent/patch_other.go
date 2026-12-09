//go:build !linux

package main

import (
	"context"
	"errors"
)

// patchAction reports that patch actions are unsupported on this platform.
func patchAction(_ context.Context, action string) (map[string]any, error) {
	return nil, errors.New("patch management is not yet supported on this operating system: " + action)
}
