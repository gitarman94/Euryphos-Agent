//go:build !linux && !windows

package main

func collectPlatformFacts() map[string]any {
	return map[string]any{}
}

func defaultGateway() string {
	return ""
}
