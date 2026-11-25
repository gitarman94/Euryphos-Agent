//go:build !linux && !windows

package main

func platformNetworkFacts() map[string]any { return map[string]any{} }

func collectPlatformFacts() map[string]any {
	return map[string]any{}
}

func defaultGateway() string {
	return ""
}
