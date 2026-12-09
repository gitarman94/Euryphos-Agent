//go:build !linux && !windows

package main

// platformNetworkFacts returns network facts when platform-specific collection is unavailable.
func platformNetworkFacts() map[string]any { return map[string]any{} }

// collectServicesInventory returns an empty service inventory on unsupported platforms.
func collectServicesInventory() map[string]any {
	return map[string]any{"schema_version": 1, "collection_status": "unsupported",
		"manager": "unsupported", "services": []map[string]any{}}
}

// collectStorageInventory returns an empty storage inventory on unsupported platforms.
func collectStorageInventory() map[string]any {
	return map[string]any{"schema_version": 1, "collection_status": "unsupported",
		"disks": []map[string]any{}, "volumes": []map[string]any{}}
}

// collectPlatformFacts returns an empty platform inventory on unsupported platforms.
func collectPlatformFacts() map[string]any {
	return map[string]any{}
}

// defaultGateway returns no default gateway when platform collection is unavailable.
func defaultGateway() string {
	return ""
}
