//go:build !linux

package main

import (
	"context"
	"errors"
)

func patchAction(_ context.Context, action string) (map[string]any, error) {
	return nil, errors.New("patch management is not yet supported on this operating system: " + action)
}
