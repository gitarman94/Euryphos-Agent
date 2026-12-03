package main

import (
	"context"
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

func TestPatchActionsRemainDistinctFromGeneralSoftwareDistribution(t *testing.T) {
	for _, action := range []string{"patch.scan", "patch.install"} {
		state, result, failureCode := executeAction(context.Background(), action, map[string]any{})
		if state != "failed" || failureCode != "executor_not_implemented" || result["error"] != "executor_not_implemented" {
			t.Errorf("%s: state=%q failureCode=%q result=%#v; want recognized patch action with unimplemented executor", action, state, failureCode, result)
		}
	}
}
