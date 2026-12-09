//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const maxPatchCommandOutput = 64 * 1024

type cappedCommandOutput struct {
	buffer bytes.Buffer
	limit int
	truncated bool
}

// Write appends command output while enforcing the configured size limit.
func (w *cappedCommandOutput) Write(p []byte) (int, error) {
	n := len(p)
	remaining := w.limit - w.buffer.Len()
	if remaining > 0 {
		if remaining > n { remaining = n }
		_, _ = w.buffer.Write(p[:remaining])
	}
	if remaining < n { w.truncated = true }
	return n, nil
}

// String returns captured command output with a truncation notice when required.
func (w *cappedCommandOutput) String() string {
	value := strings.TrimSpace(w.buffer.String())
	if w.truncated { value += "\n[output truncated]" }
	return value
}

type patchCommandRunner func(context.Context, string, ...string) (string, error)

// patchCommand maps a supported patch action to its package-manager command.
func patchCommand(manager, action string) (string, []string, error) {
	switch manager {
	case "apt-get":
		switch action {
		case "patch.scan": return manager, []string{"-s", "upgrade"}, nil
		case "patch.install": return manager, []string{"upgrade", "-y"}, nil
		}
	case "dnf":
		switch action {
		case "patch.scan": return manager, []string{"check-update"}, nil
		case "patch.install": return manager, []string{"upgrade", "--refresh", "-y"}, nil
		}
	case "pacman":
		switch action {
		case "patch.scan": return manager, []string{"-Qu"}, nil
		case "patch.install": return manager, []string{"-Syu", "--noconfirm"}, nil
		}
	}
	return "", nil, fmt.Errorf("patch action %q is not supported by package manager %q", action, manager)
}

// runPatchAction executes a validated patch action and returns its result.
func runPatchAction(ctx context.Context, manager, action string, run patchCommandRunner) (map[string]any, error) {
	command,args,err:=patchCommand(manager,action)
	if err!=nil{return nil,err}
	output,err:=run(ctx,command,args...)
	if errors.Is(err,errManagedProcessTreeStopped){
		return map[string]any{"action":action,"package_manager":manager,"output":output,"force_cancel_terminated":true},nil
	}
	if err!=nil{return nil,err}
	return map[string]any{"action":action,"package_manager":manager,"output":output},nil
}

// patchAction runs the requested patch action using the detected package manager.
func patchAction(ctx context.Context, action string) (map[string]any, error) {
	if action == "patch.install" && os.Geteuid() != 0 {
		return nil, errors.New("patch installation requires the Euryphos Agent service to run with root privileges")
	}
	manager := ""
	for _, candidate := range []string{"apt-get", "dnf", "pacman"} {
		if _, err := exec.LookPath(candidate); err == nil {
			manager = candidate
			break
		}
	}
	if manager == "" { return nil, errors.New("no supported Linux package manager found (apt-get, dnf, pacman)") }
	return runPatchAction(ctx, manager, action, runPatchManagerCommand)
}

// runPatchManagerCommand runs a package-manager command and normalizes its result.
func runPatchManagerCommand(ctx context.Context, name string, args ...string) (string, error) {
	output,forceCancelled,err:=runManagedProcess(ctx,name,args...)
	if forceCancelled{return output,errManagedProcessTreeStopped}
	if err==nil{return output,nil}
	// DNF and pacman use non-zero codes to report available updates.
	if name=="dnf"&&len(args)>0&&args[0]=="check-update"{
		var exitErr *exec.ExitError
		if errors.As(err,&exitErr)&&exitErr.ExitCode()==100{return output,nil}
	}
	if name=="pacman"&&len(args)>0&&args[0]=="-Qu"{
		var exitErr *exec.ExitError
		if errors.As(err,&exitErr)&&exitErr.ExitCode()==1{return output,nil}
	}
	return output,fmt.Errorf("%s %s failed: %w",name,strings.Join(args," "),err)
}
