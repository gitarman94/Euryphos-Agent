//go:build !linux && !windows

package main

func platformNetworkFacts() map[string]any { return map[string]any{} }

func collectStorageInventory() map[string]any {
	return map[string]any{"schema_version": 1, "collection_status": "unsupported",
		"disks": []map[string]any{}, "volumes": []map[string]any{}}
}

func collectPlatformFacts() map[string]any {
	return map[string]any{}
}

func defaultGateway() string {
	return ""
}
