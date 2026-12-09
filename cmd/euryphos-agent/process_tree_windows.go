//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"time"
)

// runManagedProcess runs a command inside a Windows job object.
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
		// Do not target a PID after the original process has already exited.
		select {
		case waitErr := <-done:
			return output.String(), false, waitErr
		default:
		}

		killCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		kill := exec.CommandContext(killCtx, "taskkill.exe", "/PID", strconv.Itoa(cmd.Process.Pid), "/T", "/F")
		killOutput, killErr := kill.CombinedOutput()
		if killErr != nil {
			return output.String(), false, fmt.Errorf("taskkill could not confirm termination of PID %d tree: %s (%w)", cmd.Process.Pid, string(killOutput), killErr)
		}

		select {
		case <-done:
			if errors.Is(context.Cause(ctx), errAgentForceCancelRequested) {
				return output.String(), true, nil
			}
			return output.String(), false, ctx.Err()
		case <-time.After(10 * time.Second):
			return output.String(), false, errors.New("Windows process tree did not exit after taskkill confirmation")
		}
	}
}
