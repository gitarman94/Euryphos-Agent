//go:build linux

package main

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// decodeMountField decodes an escaped field from the Linux mount table.
func decodeMountField(value string) string {
	replacer := strings.NewReplacer(
		"\\040", " ", "\\011", "\t", "\\012", "\n", "\\134", "\\",
	)
	return replacer.Replace(value)
}

// isPseudoFilesystem reports whether a filesystem is a kernel or virtual pseudo-filesystem.
func isPseudoFilesystem(name string) bool {
	switch name {
	case "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "securityfs", "cgroup",
		"cgroup2", "efivarfs", "debugfs", "tracefs", "configfs", "pstore",
		"autofs", "mqueue", "hugetlbfs", "fusectl":
		return true
	default:
		return false
	}
}

// collectStorageInventory collects storage inventory using the current operating system.
func collectStorageInventory() map[string]any {
	return collectLinuxStorageInventory()
}

// collectLinuxStorageInventory collects Linux mount, filesystem and disk inventory.
func collectLinuxStorageInventory() map[string]any {
	disks := make([]map[string]any, 0)
	volumes := make([]map[string]any, 0)

	entries, err := os.ReadDir("/sys/block")
	if err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") ||
				strings.HasPrefix(name, "zram") || strings.HasPrefix(name, "dm-") ||
				strings.HasPrefix(name, "md") || strings.HasPrefix(name, "fd") {
				continue
			}
			base := filepath.Join("/sys/block", name)
			sectors, sectorErr := strconv.ParseUint(strings.TrimSpace(readFile(filepath.Join(base, "size"))), 10, 64)
			if sectorErr != nil || sectors == 0 || sectors > ^uint64(0)/512 {
				continue
			}
			readText := func(path string) string {
				return strings.TrimSpace(readFile(path))
			}
			removable := parseSysfsBool(readText(filepath.Join(base, "removable")))
			rotational := parseSysfsBool(readText(filepath.Join(base, "queue/rotational")))
			model := readText(filepath.Join(base, "device/model"))
			vendor := readText(filepath.Join(base, "device/vendor"))
			serial := readText(filepath.Join(base, "device/serial"))
			if serial == "" {
				serial = readText(filepath.Join(base, "device/wwid"))
			}
			disks = append(disks, map[string]any{
				"key": name, "name": name, "model": model, "manufacturer": vendor,
				"serial_number": serial, "interface_type": readSysfsLinkBase(filepath.Join(base, "device/subsystem")),
				"capacity_bytes": sectors * 512, "logical_block_size": parsePositiveInt(readText(filepath.Join(base, "queue/logical_block_size"))),
				"is_removable": removable, "is_rotational": rotational,
				"status": "present",
			})
		}
	}

	mounts, err := os.Open("/proc/self/mounts")
	if err == nil {
		defer mounts.Close()
		scanner := bufio.NewScanner(mounts)
		scanner.Buffer(make([]byte, 4096), 1024*1024)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 || isPseudoFilesystem(fields[2]) {
				continue
			}
			device, mountPoint := decodeMountField(fields[0]), decodeMountField(fields[1])
			filesystem, options := fields[2], fields[3]
			var stats syscall.Statfs_t
			if err := syscall.Statfs(mountPoint, &stats); err != nil || stats.Bsize <= 0 {
				continue
			}
			blockSize := uint64(stats.Bsize)
			total, free, available := stats.Blocks*blockSize, stats.Bfree*blockSize, stats.Bavail*blockSize
			used := uint64(0)
			if total >= free { used = total - free }
			parentKey := linuxStorageParentKey(device)
			volumes = append(volumes, map[string]any{
				"key": device + "@" + mountPoint, "name": filepath.Base(mountPoint),
				"parent_key": parentKey, "device": device, "filesystem": filesystem, "mount_point": mountPoint,
				"capacity_bytes": total, "free_bytes": free, "available_bytes": available,
				"used_bytes": used, "block_size": blockSize,
				"is_read_only": strings.Contains(","+options+",", ",ro,"),
				"status": "mounted",
			})
		}
	}
	return map[string]any{
		"schema_version": 1, "collection_status": "collected",
		"disks": disks, "volumes": volumes,
	}
}

// linuxStorageParentKey returns the normalized parent device key for a Linux storage path.
func linuxStorageParentKey(device string) string {
	base := filepath.Base(device)
	if !strings.HasPrefix(device, "/dev/") || base == "." || base == "/" {
		return ""
	}
	sysPath := filepath.Join("/sys/class/block", base)
	resolved, err := filepath.EvalSymlinks(sysPath)
	if err != nil {
		return ""
	}
	if _, err := os.Stat(filepath.Join(sysPath, "partition")); err == nil {
		return filepath.Base(filepath.Dir(resolved))
	}
	return base
}

// collectServicesInventory collects the installed service inventory using the current operating system.
func collectServicesInventory() map[string]any {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return map[string]any{"schema_version": 1, "collection_status": "unsupported",
			"manager": "systemd", "services": []map[string]any{}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	unitFiles, filesErr := exec.CommandContext(ctx, "systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager").Output()
	if ctx.Err() != nil {
		return map[string]any{"schema_version": 1, "collection_status": "unavailable",
			"manager": "systemd", "services": []map[string]any{}}
	}
	units, unitsErr := exec.CommandContext(ctx, "systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager").Output()
	if ctx.Err() != nil {
		return map[string]any{"schema_version": 1, "collection_status": "unavailable",
			"manager": "systemd", "services": []map[string]any{}}
	}
	if filesErr != nil && unitsErr != nil {
		return map[string]any{"schema_version": 1, "collection_status": "unavailable",
			"manager": "systemd", "services": []map[string]any{}}
	}
	services := parseSystemdServices(string(unitFiles), string(units))
	return map[string]any{"schema_version": 1, "collection_status": "collected",
		"manager": "systemd", "services": services}
}

// parseSystemdServices parses service records returned by systemd.
func parseSystemdServices(unitFilesText, unitsText string) []map[string]any {
	type serviceState struct {
		load, active, sub, description string
	}
	activeByName := make(map[string]serviceState)
	for _, line := range strings.Split(unitsText, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.HasSuffix(fields[0], ".service") {
			continue
		}
		activeByName[fields[0]] = serviceState{
			load: fields[1], active: fields[2], sub: fields[3],
			description: strings.Join(fields[4:], " "),
		}
	}
	enabledByName := make(map[string]string)
	for _, line := range strings.Split(unitFilesText, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasSuffix(fields[0], ".service") {
			continue
		}
		enabledByName[fields[0]] = fields[1]
	}
	keys := make(map[string]bool, len(activeByName)+len(enabledByName))
	for name := range activeByName { keys[name] = true }
	for name := range enabledByName { keys[name] = true }
	names := make([]string, 0, len(keys))
	for name := range keys { names = append(names, name) }
	sort.Strings(names)
	if len(names) > 10000 { names = names[:10000] }
	services := make([]map[string]any, 0, len(names))
	for _, name := range names {
		state := activeByName[name]
		services = append(services, map[string]any{
			"key": name, "name": name, "display_name": state.description,
			"manager": "systemd", "load_state": state.load,
			"active_state": state.active, "sub_state": state.sub,
			"start_type": enabledByName[name], "description": state.description,
			"status": state.active,
		})
	}
	return services
}

// parseSysfsBool parses a boolean value read from sysfs.
func parseSysfsBool(value string) any {
	switch strings.TrimSpace(value) {
	case "0":
		return false
	case "1":
		return true
	default:
		return nil
	}
}

// readSysfsLinkBase resolves a sysfs link to its base device path.
func readSysfsLinkBase(path string) string {
	target, err := os.Readlink(path)
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

// parsePositiveInt parses a positive integer from system inventory data.
func parsePositiveInt(value string) any {
	number, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || number <= 0 { return nil }
	return number
}

// collectPlatformFacts collects Linux-specific hardware and operating-system facts.
func collectPlatformFacts() map[string]any {
	out := map[string]any{}
	hardware := map[string]any{}
	readDMI := func(name string) string {
		value, err := os.ReadFile(filepath.Join("/sys/class/dmi/id", name))
		if err != nil {
			return ""
		}
		text := strings.TrimSpace(string(value))
		switch strings.ToLower(text) {
		case "", "to be filled by o.e.m.", "default string", "not specified", "none", "unknown":
			return ""
		default:
			return text
		}
	}
	for field, source := range map[string]string{
		"manufacturer": "sys_vendor",
		"model": "product_name",
		"serial_number": "product_serial",
		"smbios_uuid": "product_uuid",
		"chassis_type": "chassis_type",
		"bios_version": "bios_version",
		"bios_release_date": "bios_date",
	} {
		if value := readDMI(source); value != "" {
			hardware[field] = value
		}
	}
	cpu := parseCPUInfo(readFile("/proc/cpuinfo"))
	for key, value := range cpu {
		hardware[key] = value
	}
	if runtimeCPUCount := cpuCount(); runtimeCPUCount > 0 {
		hardware["logical_processors"] = runtimeCPUCount
	}
	if fqdn, err := exec.Command("hostname", "-f").Output(); err == nil {
		if value := strings.TrimSpace(string(fqdn)); value != "" {
			out["fqdn"] = value
		}
	}
	if len(hardware) > 0 {
		out["hardware"] = hardware
	}
	if release := parseOSRelease(readFile("/etc/os-release")); len(release) > 0 {
		out["os_distribution"] = release["id"]
		out["os_distribution_version"] = release["version_id"]
	}
	if kernel, err := exec.Command("uname", "-r").Output(); err == nil {
		out["kernel_version"] = strings.TrimSpace(string(kernel))
	}
	for key, value := range collectLinuxDirectoryFacts() {
		out[key] = value
	}
	if memory := parseMemInfo(readFile("/proc/meminfo")); len(memory) > 0 {
		out["memory"] = memory
	}
	if uptimeFields := strings.Fields(readFile("/proc/uptime")); len(uptimeFields) > 0 {
		if uptime, err := strconv.ParseFloat(uptimeFields[0], 64); err == nil && uptime >= 0 {
			now := time.Now().UTC()
			out["uptime_seconds"] = uptime
			out["last_boot"] = now.Add(-time.Duration(uptime * float64(time.Second))).Format(time.RFC3339Nano)
		}
	}
	var filesystem syscall.Statfs_t
	if err := syscall.Statfs("/", &filesystem); err == nil {
		blockSize := uint64(filesystem.Bsize)
		total := filesystem.Blocks * blockSize
		free := filesystem.Bfree * blockSize
		available := filesystem.Bavail * blockSize
		out["root_filesystem"] = map[string]any{
			"mount_point": "/",
			"total_bytes": total,
			"free_bytes": free,
			"available_bytes": available,
			"used_bytes": total - free,
			"collection_status": "collected",
		}
	}
	batteries, batteryState := collectBatteries()
	out["batteries"] = batteries
	out["battery_collection_status"] = batteryState
	return out
}

// parseOSRelease parses the operating-system release metadata file.
func parseOSRelease(content string) map[string]string {
	result := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok { continue }
		switch key {
		case "ID", "VERSION_ID":
			result[strings.ToLower(key)] = strings.Trim(strings.TrimSpace(value), "\"'")
		}
	}
	return result
}

// platformNetworkFacts collects Linux-specific network interface facts.
func platformNetworkFacts() map[string]any {
	return map[string]any{"dhcp_interfaces": collectSystemdDHCPInterfaces()}
}

// parseSystemdDHCPLease parses a systemd DHCP lease record.
func parseSystemdDHCPLease(index int, name, content string, modifiedAt time.Time) map[string]any {
	values := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	server := values["SERVER_ADDRESS"]
	if server == "" {
		return nil
	}
	leaseExpires := ""
	if lifetime, err := strconv.ParseInt(values["LIFETIME"], 10, 64); err == nil && lifetime > 0 &&
		lifetime < int64((time.Duration(1<<63-1))/time.Second) && !modifiedAt.IsZero() {
		leaseExpires = modifiedAt.UTC().Add(time.Duration(lifetime) * time.Second).Format(time.RFC3339Nano)
	}
	return map[string]any{
		"name": name,
		"interface_index": index,
		"dhcp_enabled": true,
		"dhcp_server": server,
		"dhcp_lease_expires": leaseExpires,
		"dhcp_lease_expiry_estimated": leaseExpires != "",
		"dhcp_lease_lifetime_seconds": values["LIFETIME"],
	}
}

// collectSystemdDHCPInterfaces collects DHCP facts for systemd-managed interfaces.
func collectSystemdDHCPInterfaces() []map[string]any {
	leaseDir := "/run/systemd/netif/leases"
	entries, err := os.ReadDir(leaseDir)
	if err != nil {
		return []map[string]any{}
	}
	out := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		index, err := strconv.Atoi(entry.Name())
		if err != nil || index < 1 {
			continue
		}
		path := filepath.Join(leaseDir, entry.Name())
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		name := strconv.Itoa(index)
		if iface, err := net.InterfaceByIndex(index); err == nil && iface.Name != "" {
			name = iface.Name
		}
		if item := parseSystemdDHCPLease(index, name, string(content), info.ModTime()); item != nil {
			out = append(out, item)
		}
	}
	return out
}

// collectLinuxDirectoryFacts collects Linux directory and domain membership facts.
func collectLinuxDirectoryFacts() map[string]any {
	content := readFile("/etc/sssd/sssd.conf")
	facts := parseLinuxDirectoryFacts(content, "")
	if _, ok := facts["directory_domain"]; ok {
		return facts
	}
	// Some LDAP configurations identify the domain only through realmd. Do not
	// infer the directory type from the domain name alone: realmd can join
	// non-Active-Directory Kerberos realms too.
	if realm, err := exec.Command("realm", "list", "--name-only").Output(); err == nil {
		for _, line := range strings.Split(string(realm), "\n") {
			if value := strings.TrimSpace(line); value != "" {
				return parseLinuxDirectoryFacts(content, value)
			}
		}
	}
	return facts
}

// parseLinuxDirectoryFacts parses the portable facts available from SSSD and
// an optional realmd domain name. Missing attributes stay absent rather than
// being inferred from unrelated configuration.
func parseLinuxDirectoryFacts(content, realmDomain string) map[string]any {
	out := map[string]any{}
	provider, domain, searchBase, site, sectionDomain, configuredDomain := "", "", "", "", "", ""
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section := strings.TrimSpace(line[1 : len(line)-1])
			if strings.HasPrefix(strings.ToLower(section), "domain/") {
				sectionDomain = strings.TrimSpace(section[len("domain/"):])
			}
			continue
		}
		if !strings.Contains(line, "=") {
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		switch key {
		case "id_provider":
			provider = strings.ToLower(value)
		case "ad_domain", "krb5_realm":
			if domain == "" {
				domain = value
			}
		case "domains":
			if configuredDomain == "" {
				if first, _, ok := strings.Cut(value, ","); ok {
					configuredDomain = strings.TrimSpace(first)
				} else {
					configuredDomain = value
				}
			}
		case "ldap_search_base", "ldap_user_search_base":
			if searchBase == "" {
				searchBase = value
			}
		case "ad_site":
			site = value
		}
	}
	if domain == "" {
		domain = directoryDomainFromDN(searchBase)
	}
	if domain == "" {
		domain = realmDomain
	}
	if domain == "" {
		// SSSD domain section names are aliases, not guaranteed DNS names.
		// Retain them only when they are already qualified; otherwise leave
		// the DNS domain unknown and let realmd provide an explicit realm.
		candidate := sectionDomain
		if candidate == "" {
			candidate = configuredDomain
		}
		candidate = strings.ToLower(strings.TrimSpace(candidate))
		if strings.Contains(candidate, ".") {
			domain = candidate
		}
	}
	if provider == "ad" || provider == "active_directory" {
		out["directory_type"] = "active_directory"
	} else if provider == "ldap" {
		out["directory_type"] = "ldap"
	}
	if domain = strings.ToLower(strings.TrimSpace(domain)); domain != "" {
		out["directory_domain"] = domain
	}
	if searchBase != "" {
		ous := []string{}
		for _, part := range strings.Split(searchBase, ",") {
			key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && strings.EqualFold(strings.TrimSpace(key), "OU") && strings.TrimSpace(value) != "" {
				ous = append(ous, strings.TrimSpace(value))
			}
		}
		// LDAP distinguished names are ordered from the leaf toward the root.
		// Windows reports the same path from the root toward the leaf.
		for left, right := 0, len(ous)-1; left < right; left, right = left+1, right-1 {
			ous[left], ous[right] = ous[right], ous[left]
		}
		if len(ous) > 0 {
			out["organizational_unit"] = strings.Join(ous, "/")
		}
	}
	if site = strings.TrimSpace(site); site != "" {
		out["directory_site"] = site
	}
	return out
}

// directoryDomainFromDN derives a DNS-style domain only from DC components
// in a configured LDAP distinguished name.
func directoryDomainFromDN(dn string) string {
	parts := []string{}
	for _, part := range strings.Split(dn, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "DC") && strings.TrimSpace(value) != "" {
			parts = append(parts, strings.ToLower(strings.TrimSpace(value)))
		}
	}
	return strings.Join(parts, ".")
}
// readFile reads a bounded local inventory file.
func readFile(path string) string {
	value, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(value)
}

// cpuCount returns the number of available logical CPUs.
func cpuCount() int {
	return runtime.NumCPU()
}

// parseCPUInfo parses processor details from the Linux CPU information file.
func parseCPUInfo(content string) map[string]any {
	result := map[string]any{}
	physicalCores := map[string]bool{}
	for _, line := range strings.Split(content, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "model name", "Hardware":
			if _, exists := result["cpu_model"]; !exists && value != "" {
				result["cpu_model"] = value
			}
		case "vendor_id", "CPU implementer":
			if _, exists := result["cpu_vendor"]; !exists && value != "" {
				result["cpu_vendor"] = value
			}
		case "physical id":
			physicalCores["socket:"+value] = true
		case "core id":
			// Pairing is performed below using a second pass where possible.
		}
	}
	// Count unique socket/core pairs on systems exposing both fields.
	socket, core := "", ""
	for _, line := range strings.Split(content, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			if socket != "" && core != "" {
				physicalCores[socket+"/"+core] = true
			}
			socket, core = "", ""
			continue
		}
		switch strings.TrimSpace(key) {
		case "physical id":
			socket = strings.TrimSpace(value)
		case "core id":
			core = strings.TrimSpace(value)
		}
	}
	if socket != "" && core != "" {
		physicalCores[socket+"/"+core] = true
	}
	// Ignore socket-only fallback keys. They do not represent individual cores.
	deletePrefix := "socket:"
	coreCount := 0
	for key := range physicalCores {
		if !strings.HasPrefix(key, deletePrefix) {
			coreCount++
		}
	}
	if coreCount > 0 {
		result["physical_cores"] = coreCount
	}
	return result
}

// parseMemInfo parses memory totals from the Linux memory information file.
func parseMemInfo(content string) map[string]any {
	result := map[string]any{}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		if len(fields) >= 3 && fields[2] == "kB" {
			value *= 1024
		}
		switch strings.TrimSuffix(fields[0], ":") {
		case "MemTotal":
			result["total_bytes"] = value
		case "MemAvailable":
			result["available_bytes"] = value
		}
	}
	if total, ok := result["total_bytes"].(uint64); ok {
		if available, ok := result["available_bytes"].(uint64); ok && total >= available {
			result["used_bytes"] = total - available
		}
	}
	return result
}

// collectBatteries collects battery status and health information.
func collectBatteries() ([]map[string]any, string) {
	root := "/sys/class/power_supply"
	entries, err := os.ReadDir(root)
	if err != nil {
		return []map[string]any{}, "unsupported"
	}
	out := []map[string]any{}
	for _, entry := range entries {
		base := filepath.Join(root, entry.Name())
		if strings.ToLower(strings.TrimSpace(readFile(filepath.Join(base, "type")))) != "battery" {
			continue
		}
		item := map[string]any{"name": entry.Name()}
		for field, source := range map[string]string{
			"status": "status",
			"capacity_percent": "capacity",
			"cycle_count": "cycle_count",
		} {
			if value := strings.TrimSpace(readFile(filepath.Join(base, source))); value != "" {
				if field == "capacity_percent" || field == "cycle_count" {
					if parsed, err := strconv.ParseInt(value, 10, 64); err == nil {
						item[field] = parsed
					}
				} else {
					item[field] = value
				}
			}
		}
		full, fullErr := strconv.ParseFloat(strings.TrimSpace(readFile(filepath.Join(base, "energy_full"))), 64)
		if fullErr != nil {
			full, fullErr = strconv.ParseFloat(strings.TrimSpace(readFile(filepath.Join(base, "charge_full"))), 64)
		}
		design, designErr := strconv.ParseFloat(strings.TrimSpace(readFile(filepath.Join(base, "energy_full_design"))), 64)
		if designErr != nil {
			design, designErr = strconv.ParseFloat(strings.TrimSpace(readFile(filepath.Join(base, "charge_full_design"))), 64)
		}
		if fullErr == nil && designErr == nil && design > 0 {
			item["health_percent"] = full / design * 100
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		return out, "not_present"
	}
	return out, "collected"
}

// defaultGateway returns the default gateway for the Linux host.
func defaultGateway() string {
	content := readFile("/proc/net/route")
	lines := strings.Split(content, "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		raw, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil {
			continue
		}
		bytes := []byte{byte(raw), byte(raw >> 8), byte(raw >> 16), byte(raw >> 24)}
		return net.IP(bytes).String()
	}
	return ""
}
