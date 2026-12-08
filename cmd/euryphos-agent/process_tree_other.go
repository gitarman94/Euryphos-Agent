//go:build !linux && !windows

package main

import (
	"context"
	"errors"
	"os/exec"
)

func runProcessTree(ctx context.Context, cmd *exec.Cmd) error {
	if ctx == nil || cmd == nil {
		return errors.New("process context and command are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-done
		return ctx.Err()
	}
}
