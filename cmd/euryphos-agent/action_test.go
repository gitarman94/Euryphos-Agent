package main

import (
	"context"
	"errors"
	"testing"
)

func TestGeneralSoftwareDistributionActionsAreUnsupported(t *testing.T) {
	for _, action := range []string{"software.install", "software.uninstall"} {
		state, result, failureCode := executeAction(context.Background(), action, map[string]any{})
		if state != "failed" || failureCode != "unsupported_action" || result["error"] != "unsupported_action" {
			t.Errorf("%s: state=%q failureCode=%q result=%#v; want unsupported_action", action, state, failureCode, result)
		}
	}
}

func TestPatchActionsDispatchToPlatformExecutor(t *testing.T) {
	for _, action := range []string{"patch.scan", "patch.install"} {
		called := false
		state, result, failureCode := executeActionWithPatchExecutor(context.Background(), action, map[string]any{}, func(_ context.Context, requested string) (map[string]any, error) {
			called = true
			if requested != action { t.Fatalf("executor action=%q, want %q", requested, action) }
			return map[string]any{"package_manager": "test"}, nil
		})
		if !called || state != "succeeded" || failureCode != "" || result["package_manager"] != "test" {
			t.Errorf("%s: called=%v state=%q failureCode=%q result=%#v", action, called, state, failureCode, result)
		}
	}
}

func TestPatchExecutorFailureIsReported(t *testing.T) {
	state, result, failureCode := executeActionWithPatchExecutor(context.Background(), "patch.install", map[string]any{}, func(context.Context, string) (map[string]any, error) {
		return nil, errors.New("package manager failed")
	})
	if state != "failed" || failureCode != "patch_action_failed" || result["message"] != "package manager failed" {
		t.Fatalf("unexpected patch failure: state=%q failureCode=%q result=%#v", state, failureCode, result)
	}
}
