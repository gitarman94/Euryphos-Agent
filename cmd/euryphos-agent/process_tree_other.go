//go:build !linux && !windows && !darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

// runManagedProcess runs a command using the platform fallback process handler.
func runManagedProcess(ctx context.Context, name string, args ...string) (string, bool, error) {
	if ctx == nil {
		return "", false, errors.New("managed process requires a context")
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}

	cmd := exec.Command(name, args...)
	output := &boundedProcessOutput{limit: 64 << 10}
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		return output.String(), false, err
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return output.String(), false, err
	case <-ctx.Done():
		select {
		case waitErr := <-done:
			return output.String(), false, waitErr
		default:
		}
		if err := cmd.Process.Kill(); err != nil {
			return output.String(), false, fmt.Errorf("terminate managed process: %w", err)
		}
		select {
		case <-done:
			if errors.Is(context.Cause(ctx), errAgentForceCancelRequested) {
				return output.String(), false, errors.New("this platform cannot verify managed process-tree termination; cancellation remains unconfirmed")
			}
			return output.String(), false, ctx.Err()
		case <-time.After(10 * time.Second):
			return output.String(), false, errors.New("managed process did not exit after termination")
		}
	}
}
