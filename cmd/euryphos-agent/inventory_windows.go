//go:build windows

package main

import (
	"encoding/json"
	"os/exec"
	"strings"
)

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
if ($cs.PartOfDomain) {
  $directoryType = 'active_directory'
  $domain = [string]$cs.Domain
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

func defaultGateway() string {
	script := "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop)"
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
