# Endpoint telemetry and inventory collection specification

**Status:** Required collection contract; most listed providers are not yet implemented.  
**Owner:** Euryphos-Agent repository.  
**Server contract:** [Euryphos device management UI and record specification](https://github.com/gitarman94/Euryphos/blob/main/docs/DEVICE_MANAGEMENT_UI_SPEC.md).

## 1. Collection principles

- Collect facts needed for authorized fleet management, not unrelated personal content.
- Use Go and platform-native APIs/commands; do not introduce a Python or Rust runtime.
- Every category includes a schema version, observation timestamp, provider/source, and collection status.
- Distinguish unsupported, unavailable, permission denied, failed, stale, and intentionally disabled fields.
- Preserve multiple interfaces, IPs, disks, GPUs, DPUs, batteries, and user sessions.
- Do not invent values or treat empty strings, zeroes, or missing properties as factual values.
- Use least privilege. Separate unprivileged inventory from operations that require elevation.
- Never upload passwords, device bearer tokens, private keys, or unrelated user files.

## 2. Required system identity facts

Collect where supported:
- Hostname and FQDN.
- DNS domain, directory domain/join state, and Active Directory OU distinguished path when available.
- OS type/family, distribution/product, edition, version, normalized version number, build/revision, kernel, and architecture.
- Euryphos-Agent version, build ID, update channel, service state, and last start time.
- First successful server connection is server-derived; agent must not claim to authoritatively set it.
- Last boot timestamp and uptime.
- OS installation date/time only from a documented reliable platform source; mark unavailable or inferred values clearly.

## 3. Hardware inventory

Collect where supported:
- Manufacturer, model, serial number, device type, and standardized chassis type.
- SMBIOS system UUID/GUID.
- CPU model/vendor, architecture, cores, and threads.
- Total/available RAM and memory module type/capacity/speed where available.
- GPU vendor/model/type/architecture, driver, and memory when available.
- DPU (Data Processing Unit) vendor/model/type/architecture and firmware/driver where present. Keep DPU separate from GPU.
- BIOS/UEFI vendor/version/release date and boot mode.
- Battery presence, design/full-charge capacity, health percentage, cycles, and charge state when supported.
- Physical disk and volume inventory, filesystems, total/used/free bytes, mount points/drive letters, and encryption state where supported.

## 4. Network and connection inventory

For each network interface, collect:
- Interface name/description, type, link status, and speed when available.
- All local IPv4 and IPv6 addresses with prefix lengths.
- MAC address.
- DHCP enabled state, DHCP server, lease acquired/expiry timestamps where available.
- Default gateway(s), DNS server list, and search domains.
- Connection type (Ethernet, Wi-Fi, cellular, VPN, virtual, loopback, other).
- Optional Wi-Fi SSID only if separately enabled by a local policy due to its privacy implications.

Collect connection diagnostics where possible:
- Last successful authenticated connection should be server-derived.
- Last local network transition, connection attempts, reconnects, failures, last error category.
- Bytes sent/received and latency samples when the platform/network stack provides them.
- Do not report the connecting IP as an agent-supplied fact; the server derives it from the remote socket peer, or from a trusted reverse proxy's validated metadata.

## 5. Presence and logged-in users

- Server calculates online/offline from last authenticated contact and a configurable grace threshold.
- Agent submits periodic heartbeat and inventory; server records received times.
- Agent may report current console user and active interactive sessions where the platform supports it and required permissions are present.
- Multi-user and remote-session systems may have multiple active sessions; do not collapse these into one ambiguous identity.
- Treat usernames/session details as sensitive inventory; apply least privilege and server-side read/export audit.

## 6. Certificate and device identity metadata

The current agent authenticates using enrollment/device bearer tokens. It does not yet have certificate-based identity. Do not label the current bearer credential as a certificate.

When certificate-based device identity is implemented, collect only public metadata:
- Certificate type/profile.
- Subject, issuer, serial number, thumbprint.
- Valid-from and expiration times.
- Renewal and revocation status.
- Never collect or upload private keys or secret key material.

Server HTTPS/TLS certificate diagnostics are separate from the endpoint's device identity certificate.

## 7. Location privacy — mandatory behavior

Timezone is a normal OS system fact and must be reported independently of GPS.

GPS coordinate collection must obey all of these rules:

1. Default is disabled for every fresh install and migration where the setting is absent.
2. Add a local agent configuration option `privacy.gps_collection_enabled`, default `false`.
3. The local setting is authoritative. When false, the agent must not invoke platform location APIs, request or retain coordinates, or include GPS data in any inventory payload.
4. A server policy or remote command must never override a locally disabled value.
5. Enabling it requires an explicit action by a local administrator and any OS-level location permission required by the platform.
6. When enabled and permitted, collect only during the configured inventory observation cadence. Do not run continuous background tracking.
7. Include observation timestamp and accuracy radius when the OS supplies them.
8. If disabled, report the state `disabled_by_client` without coordinates. If permission is denied or the OS lacks support, use distinct states.
9. Upgrades, repair, config regeneration, enrollment reset, and server reconnect must preserve the disabled state. No default or remote policy may silently enable GPS.
10. Add tests that inspect API-call paths and outgoing payloads to prove that disabled mode performs no location lookup and sends no coordinates.

Proposed config example:

```json
{
  "privacy": {
    "gps_collection_enabled": false
  }
}
```

The UI must make this setting visible and explain that GPS coordinates are optional and disabled by default. The client must provide a supported local method to inspect and change the setting. Server-side administrators may see the reported setting state but cannot force it on.

## 8. Platform provider roadmap

- Windows: CIM/WMI for system/BIOS/OS/hardware, registry for software, IP Helper/network APIs for interfaces, Windows session APIs for users, directory/LDAP APIs for domain and OU where permitted, and supported power/battery APIs.
- Linux: `/etc/os-release`, DMI/sysfs, `/proc`, `/sys`, `ip`, NetworkManager/systemd-networkd or distro-specific APIs, package database providers, and supported session/battery interfaces. Do not assume every command exists on every distribution.
- macOS (later): IOKit/SystemConfiguration/Network framework and appropriate Apple-supported APIs, launchd integration, Keychain, and permission-aware location access. macOS remains future work until implemented and validated.
- Virtual machines and cloud guests: report virtualization vendor/type and unavailable physical-only facts accurately.

## 9. Validation requirements

- Unit-test parsers and providers with representative fixtures for each platform family.
- Integration-test non-privileged and elevated providers separately.
- Test multi-interface, multiple address, multi-disk, multi-user, laptop battery, domain-joined/workgroup, VM, and offline states.
- Test permission denied, unsupported, stale, and command/provider failure cases.
- Test that a reboot, network reconnect, upgrade, repair, or config migration does not enable GPS if it was disabled.
- Run real enrollment/approval/inventory exchange against the Euryphos server and verify fields are persisted and retrievable by the detail API.
