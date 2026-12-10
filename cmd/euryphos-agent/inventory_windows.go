//go:build windows

package main

import (
	"encoding/json"
	"os/exec"
	"strings"
)

// collectServicesInventory collects installed Windows services.
func collectServicesInventory() map[string]any {
	script := `
$ErrorActionPreference = 'Stop'
$services = @(Get-CimInstance Win32_Service | ForEach-Object {
  [ordered]@{
    key = [string]$_.Name
    name = [string]$_.Name
    display_name = [string]$_.DisplayName
    manager = 'windows-service-control'
    active_state = [string]$_.State
    start_type = [string]$_.StartMode
    account_name = [string]$_.StartName
    executable_path = [string]$_.PathName
    process_id = [int]$_.ProcessId
    description = [string]$_.Description
    status = [string]$_.State
  }
})
$out = [ordered]@{
  schema_version = 1
  collection_status = 'collected'
  manager = 'windows-service-control'
  services = $services
}
$out | ConvertTo-Json -Depth 5 -Compress
`
	out := map[string]any{"schema_version": 1, "collection_status": "unavailable",
		"manager": "windows-service-control", "services": []map[string]any{}}
	raw, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil { return out }
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{"schema_version": 1, "collection_status": "unavailable",
			"manager": "windows-service-control", "services": []map[string]any{}}
	}
	if _, ok := out["services"]; !ok {
		out["services"] = []map[string]any{}
	}
	return out
}

// collectStorageInventory collects storage inventory using the current operating system.
func collectStorageInventory() map[string]any {
	return collectWindowsStorageInventory()
}

// collectWindowsStorageInventory collects Windows disk and volume inventory.
func collectWindowsStorageInventory() map[string]any {
	script := `
$ErrorActionPreference = 'SilentlyContinue'
$disks = @()
foreach ($disk in @(Get-Disk | Sort-Object Number)) {
  $disks += [ordered]@{
    key = 'disk:' + [string]$disk.Number
    name = [string]$disk.Number
    model = [string]$disk.FriendlyName
    manufacturer = [string]$disk.Manufacturer
    serial_number = [string]$disk.SerialNumber
    interface_type = [string]$disk.BusType
    capacity_bytes = [uint64]$disk.Size
    is_removable = [bool]$disk.IsRemovable
    is_rotational = $null
    is_read_only = [bool]$disk.IsReadOnly
    status = [string]$disk.HealthStatus
  }
}
$volumes = @()
foreach ($volume in @(Get-Volume | Where-Object { $_.Size -gt 0 } | Sort-Object DriveLetter,Path)) {
  $diskNumber = ''
  $driveLetter = [string]$volume.DriveLetter
  if ($driveLetter) {
    $partition = Get-Partition -DriveLetter $driveLetter -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($partition) { $diskNumber = [string]$partition.DiskNumber }
  }
  $mountPoint = if ($driveLetter) { $driveLetter + ':' } else { [string]$volume.Path }
  $key = if ($mountPoint) { $mountPoint } else { [string]$volume.UniqueId }
  $free = [uint64]$volume.SizeRemaining
  $size = [uint64]$volume.Size
  $volumes += [ordered]@{
    key = $key
    name = [string]$volume.FileSystemLabel
    parent_key = if ($diskNumber -ne '') { 'disk:' + $diskNumber } else { '' }
    filesystem = [string]$volume.FileSystem
    mount_point = $mountPoint
    volume_label = [string]$volume.FileSystemLabel
    capacity_bytes = $size
    free_bytes = $free
    available_bytes = $free
    used_bytes = if ($size -ge $free) { $size - $free } else { 0 }
    is_read_only = [bool]$volume.IsReadOnly
    status = [string]$volume.HealthStatus
  }
}
$out = [ordered]@{schema_version=1;collection_status='collected';disks=$disks;volumes=$volumes}
$out | ConvertTo-Json -Depth 5 -Compress
`
	out := map[string]any{"schema_version": 1, "collection_status": "unavailable",
		"disks": []map[string]any{}, "volumes": []map[string]any{}}
	raw, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil { return out }
	if err := json.Unmarshal(raw, &out); err != nil { return map[string]any{
		"schema_version": 1, "collection_status": "unavailable",
		"disks": []map[string]any{}, "volumes": []map[string]any{},
	} }
	return out
}

// collectPlatformFacts collects Windows-specific hardware and operating-system facts.
func collectPlatformFacts() map[string]any {
	script := `
$ErrorActionPreference = 'Stop'
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$mem = [uint64]$cs.TotalPhysicalMemory
$ou = ''
$directoryType = 'workgroup'
$domain = ''
$site = ''
if ($cs.PartOfDomain) {
  $directoryType = 'active_directory'
  $domain = [string]$cs.Domain
  try {
    $site = [System.DirectoryServices.ActiveDirectory.ActiveDirectorySite]::GetComputerSite().Name
  } catch {}
  try {
    $root = [ADSI]'LDAP://RootDSE'
    $base = [string]$root.defaultNamingContext
    if ($base) {
      $searcher = New-Object System.DirectoryServices.DirectorySearcher([ADSI]('LDAP://' + $base))
      $searcher.Filter = '(&(objectCategory=computer)(sAMAccountName=' + $env:COMPUTERNAME + '$))'
      [void]$searcher.PropertiesToLoad.Add('distinguishedName')
      $found = $searcher.FindOne()
      if ($found) {
        $dn = [string]$found.Properties['distinguishedname'][0]
        $ous = @($dn -split ',' | Where-Object { $_ -match '^(?i)OU=' } | ForEach-Object { $_.Substring(3) })
        [array]::Reverse($ous)
        $ou = $ous -join '/'
      }
    }
  } catch {}
}
$rootDisk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" | Select-Object -First 1
$chassis = (Get-CimInstance Win32_SystemEnclosure | Select-Object -First 1).ChassisTypes
$out = [ordered]@{
  fqdn = [string]$cs.DNSHostName + '.' + [string]$cs.Domain
  os_distribution = 'windows'
  os_distribution_version = [string]$os.Version
  os_build = [string]$os.BuildNumber
  directory_type = $directoryType
  directory_domain = $domain
  directory_site = $site
  organizational_unit = $ou
  hardware = @{
    manufacturer = [string]$cs.Manufacturer
    model = [string]$cs.Model
    serial_number = [string]$bios.SerialNumber
    smbios_uuid = [string](Get-CimInstance Win32_ComputerSystemProduct).UUID
    chassis_type = ($chassis -join ',')
    bios_version = [string]$bios.SMBIOSBIOSVersion
    bios_release_date = if ($bios.ReleaseDate) { ([datetime]$bios.ReleaseDate).ToUniversalTime().ToString('o') } else { '' }
    cpu_model = [string]$cpu.Name
    cpu_vendor = [string]$cpu.Manufacturer
    physical_cores = [int]$cpu.NumberOfCores
    logical_processors = [int]$cpu.NumberOfLogicalProcessors
  }
  memory = @{ total_bytes = $mem }
  root_filesystem = if ($rootDisk) { @{ mount_point = 'C:'; total_bytes = [uint64]$rootDisk.Size; free_bytes = [uint64]$rootDisk.FreeSpace; available_bytes = [uint64]$rootDisk.FreeSpace } } else { @{} }
  os_install_date = if ($os.InstallDate) { ([datetime]$os.InstallDate).ToUniversalTime().ToString('o') } else { '' }
}
$out | ConvertTo-Json -Depth 6 -Compress
`
	out := map[string]any{}
	raw, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return out
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{}
	}
	if hardware, ok := out["hardware"].(map[string]any); ok {
		if value, ok := hardware["chassis_type"].(string); ok {
			hardware["chassis_type"] = strings.TrimSpace(value)
		}
	}
	return out
}

// platformNetworkFacts collects Windows network interface facts.
func platformNetworkFacts() map[string]any {
	script := `
$ErrorActionPreference = 'SilentlyContinue'
$dns = @()
$interfaces = @()
$adapters = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True")
foreach ($adapter in $adapters) {
  $alias = ''
  try {
    $configuration = Get-NetIPConfiguration -InterfaceIndex $adapter.InterfaceIndex
    if ($configuration) { $alias = [string]$configuration.InterfaceAlias }
  } catch {}
  if (-not $alias) { $alias = [string]$adapter.Description }
  $lease = ''
  if ($adapter.DHCPLeaseExpires) {
    try {
      $lease = [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$adapter.DHCPLeaseExpires).ToUniversalTime().ToString('o')
    } catch {
      $lease = [string]$adapter.DHCPLeaseExpires
    }
  }
  $servers = @($adapter.DNSServerSearchOrder | Where-Object { $_ })
  $dns += $servers
  $interfaces += [ordered]@{
    name = $alias
    interface_index = [int]$adapter.InterfaceIndex
    dhcp_enabled = [bool]$adapter.DHCPEnabled
    dhcp_server = [string]$adapter.DHCPServer
    dhcp_lease_expires = $lease
    dns_servers = $servers
  }
}
$out = [ordered]@{
  dns_servers = @($dns | Select-Object -Unique)
  dhcp_interfaces = $interfaces
}
$out | ConvertTo-Json -Depth 5 -Compress
`
	out := map[string]any{}
	raw, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return out
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{}
	}
	return out
}

// defaultGateway returns the default gateway for the Windows host.
func defaultGateway() string {
	script := "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop)"
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
