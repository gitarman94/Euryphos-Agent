//go:build linux

package main

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestPatchCommandUsesNativePackageManager(t *testing.T) {
	tests := []struct {
		manager, action, command string
		args []string
	}{
		{"apt-get", "patch.scan", "apt-get", []string{"-s", "upgrade"}},
		{"apt-get", "patch.install", "apt-get", []string{"upgrade", "-y"}},
		{"dnf", "patch.scan", "dnf", []string{"check-update"}},
		{"dnf", "patch.install", "dnf", []string{"upgrade", "--refresh", "-y"}},
		{"pacman", "patch.scan", "pacman", []string{"-Qu"}},
		{"pacman", "patch.install", "pacman", []string{"-Syu", "--noconfirm"}},
	}
	for _, test := range tests {
		command, args, err := patchCommand(test.manager, test.action)
		if err != nil { t.Fatalf("%s/%s: %v", test.manager, test.action, err) }
		if command != test.command || !reflect.DeepEqual(args, test.args) {
			t.Errorf("%s/%s: got %s %#v, want %s %#v", test.manager, test.action, command, args, test.command, test.args)
		}
	}
}

func TestPatchCommandRejectsUnknownActionAndManager(t *testing.T) {
	for _, test := range [][2]string{{"apt-get", "software.install"}, {"unknown", "patch.install"}} {
		if _, _, err := patchCommand(test[0], test[1]); err == nil {
			t.Errorf("accepted manager/action %q/%q", test[0], test[1])
		}
	}
}

func TestRunPatchActionUsesInjectedRunner(t *testing.T) {
	called := false
	result, err := runPatchAction(context.Background(), "dnf", "patch.scan", func(_ context.Context, command string, args ...string) (string, error) {
		called = true
		if command != "dnf" || !reflect.DeepEqual(args, []string{"check-update"}) {
			t.Fatalf("unexpected command: %s %#v", command, args)
		}
		return "updates available", nil
	})
	if err != nil { t.Fatal(err) }
	if !called || result["package_manager"] != "dnf" || result["output"] != "updates available" {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestRunPatchActionReturnsCommandFailure(t *testing.T) {
	want := errors.New("package database locked")
	_, err := runPatchAction(context.Background(), "apt-get", "patch.install", func(context.Context, string, ...string) (string, error) {
		return "", want
	})
	if !errors.Is(err, want) { t.Fatalf("got %v, want %v", err, want) }
}
