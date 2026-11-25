# Euryphos-Agent implementation status

**Status:** Early development. Not production-ready.

## Implemented in current source

- Standalone Go command under `cmd/euryphos-agent`.
- Reads server URL and enrollment token from environment variables or a JSON configuration file.
- Performs enrollment through `POST /api/v1/enrollment` and stores the returned device ID and device bearer token.
- Sends lightweight heartbeats and polls jobs every 30 seconds by default; performs full system/network/storage/services/software inventory uploads every 15 minutes by default, configurable with `inventory_interval_seconds` (minimum 60 seconds). An `inventory.refresh` job triggers an immediate upload.
- Linux: DMI identity, CPU/RAM, uptime/last boot, root filesystem capacity, battery data, network interfaces/IP/MAC/DNS/gateway, systemd-networkd DHCP server and lease lifetime where available, OS distribution/kernel, FQDN, DPKG/RPM/pacman software, and SSSD/realmd directory domain/OU metadata where configured. Linux systemd-networkd lease expiry is estimated from the lease file timestamp and is explicitly marked estimated. Windows: native CIM hardware/BIOS/CPU/memory/root C: volume/OS build/install date, AD domain/OU discovery where joined, DNS servers, DHCP enabled/server/lease expiry, gateway, and uninstall-registry software.
- Linux systemd service inventory includes loaded/running state and unit-file enablement, including stopped and disabled services; Windows uses CIM `Win32_Service` for state, start mode, account, path, process ID, and description. Unsupported/unavailable providers report status rather than fabricate an empty collection.
- Polls for a queued job and reports job results; `inventory.refresh` is acknowledged only after a full inventory upload succeeds.
- Initial typed `service.control` executor for Linux (`systemctl`) and Windows (constrained PowerShell service cmdlets), with start/stop/restart/enable/disable operations, strict service-name/operation validation, bounded execution time, and structured result reporting. This code path is awaiting successful CI and runtime validation on real Linux and Windows endpoints.
- Uses only Go standard library packages.

## Not implemented

- Production Linux installer, systemd service lifecycle, update, repair, uninstall, and rollback.
- Production Windows installer/service, code signing, update, repair, uninstall, and rollback.
- macOS native service/launchd, Keychain credential storage, PKG signing/notarization, MDM deployment, or native inventory/update provider.
- Full hardware, storage, network, service, security, and configuration inventory providers.
- Arch/pacman, full Debian/apt, Fedora/dnf/dnf5, Bazzite/rpm-ostree update executors.
- Patch discovery/install, Windows Update, application deployment/removal, configuration enforcement, reboot/shutdown, and signed self-update executors.
- Robust retry/backoff, proxy/custom CA configuration, protocol version negotiation, request signing/replay defense, credential rotation, and structured diagnostics.
- Privilege separation for elevated platform operations.
- End-to-end integration test against a real running Euryphos server.

The current `execute` implementation performs `inventory.refresh` and includes an initial `service.control` executor; most other recognized operations still report `executor_not_implemented`. The job action allowlist on the server is not evidence that the endpoint can perform those actions.

## Validation required before release

- `go test ./...`, `go vet ./...`, race tests, and supported OS/architecture builds.
- Test enrollment, administrator approval, heartbeat, inventory, job polling, result reporting, revocation, retry, server restart, network interruption, and reconnect against the actual server with SQLite.
- VM install/upgrade/repair/uninstall/rollback matrix for each declared OS.
- Security review for secrets, TLS, filesystem permissions, service identity, updater integrity, and privileged operations.


## Complete endpoint telemetry contract

The field catalog and provider requirements are defined in `docs/TELEMETRY_COLLECTION_SPEC.md`. The current Linux provider collects an initial subset of hardware, network, boot, battery, memory, physical block devices, mounted filesystems, systemd service state, distribution/kernel, SSSD/realmd directory facts, and systemd-networkd DHCP leases where exposed. The Windows provider collects an initial CIM-based hardware/BIOS/CPU/memory, physical disks, logical volumes, Windows service metadata, OS build, AD domain/OU where available, and per-interface DNS/DHCP facts. DHCP lease expiry derived from systemd-networkd's lease-file modification time is an estimate and is explicitly marked as such. The complete catalog is not implemented. Storage collection is an initial provider implementation: Linux reads `/sys/block` and `/proc/self/mounts`; Windows uses `Get-Disk` and `Get-Volume`. RAID/device-mapper relationships, detailed SMART/health telemetry, storage controller metadata, NetworkManager/dhclient DHCP coverage, wireless metadata, network traffic/latency history, certificate identity/expiry, interactive sessions, complete scheduled-task/service configuration and security posture, and complete Windows/Linux distribution-specific validation remain outstanding. macOS providers are future work. GPS coordinates remain unimplemented; the local config field defaults to false and no remote override path exists.


## Initial endpoint inventory implementation

The current Go agent source now collects these additional facts on Linux where the platform exposes them:

- DMI manufacturer, model, system serial, SMBIOS UUID, chassis type, BIOS version, and BIOS release date.
- Physical disk inventory (device name, model/vendor/serial where exposed, bus, capacity, logical block size, removable/rotational state where available) and mounted volume inventory (device, filesystem, mount, capacity, free/available/used bytes, read-only state). Windows uses Storage cmdlets; Linux uses sysfs and the current mount table.
- CPU model/vendor, physical core count where the kernel exposes socket/core IDs, and logical processor count.
- Total and available RAM from `/proc/meminfo`.
- Uptime and derived last-boot timestamp from `/proc/uptime`.
- Root filesystem total, free, available, and used bytes.
- Battery presence/status/capacity/cycle count and a health ratio where sysfs supplies the required design/full-capacity fields.
- Hostname/FQDN where `hostname -f` succeeds, system timezone, network interfaces, local IP addresses, MAC addresses, interface state/type, DNS nameservers, default IPv4 gateway, and systemd-networkd DHCP lease facts where exposed.
- Installed package metadata from DPKG, RPM, and pacman-based hosts.

The agent now uploads `system`, `network`, `storage`, `services`, and `software` inventory categories. Inventory payloads carry a schema version and observation timestamp. To limit write amplification, heartbeat/job polling is separated from full inventory collection: 30-second default heartbeat cadence, 15-minute default inventory cadence, and immediate collection when an `inventory.refresh` job is received. The server refreshes the current payload on each upload but writes a history snapshot only when the category payload changes.

Privacy: `privacy.gps_collection_enabled` is present in local configuration and its zero value is disabled. No GPS lookup or coordinate upload is implemented. This field is not yet a complete user-facing opt-in workflow and must not be treated as one.

Platform scope: the DMI, procfs, sysfs, root filesystem, battery, and systemd-networkd lease-file providers are Linux-only. Windows uses native CIM/PowerShell for system identity, directory membership, DNS, and DHCP facts. macOS remains future work.

Tests cover network/storage/services schemas, disabled-by-default GPS configuration, Linux memory and CPU parsing, systemd-networkd lease parsing/estimated expiry semantics, Linux storage field/path parsing, systemd service parsing (including stopped/disabled units), inventory-refresh upload ordering for all five categories, and typed service-control validation/result reporting. The previously successful workflow run listed below predates the service-control implementation. The subsequent run 45614617941 failed because the new validator accepted the reserved name `systemctl`; that check was added in commit `305ad77ccf12ff9c7ce8e8aadbd3a155befbba58`. The GitHub connector did not expose a follow-up run for the corrected HEAD, so current agent CI status remains unverified.


## Automated validation

GitHub Actions run [45610280091](https://github.com/gitarman94/Euryphos-Agent/actions/runs/45610280091), against commit `efe2b69ac50fa2d03071eefa4bdc34b3bc0941a8`, completed successfully on 2026-11-25. It passed:

- `go test ./...`
- `go vet ./...`
- Linux build
- Windows amd64 cross-build
- macOS arm64 cross-build

The test suite includes systemd-networkd DHCP lease parsing and estimated-expiry handling, plus the HTTP-level `inventory.refresh` flow, checking that system, network, and software data are uploaded before the successful job result is reported.

Cross-compilation demonstrates that Go can produce target binaries; it is not platform certification or proof of end-to-end Windows/macOS inventory behavior.


## Current directory-provider coverage

- Linux reads SSSD domain provider/domain/LDAP search-base information and falls back to `realm list` where available. AD/LDAP type, domain, and OU components are mapped into the shared system inventory fields.
- Windows uses native CIM/PowerShell for system identity and directory membership. When domain joined, it attempts to resolve the computer object's distinguished name and flatten the OU path into the same `organizational_unit` field.
- Collection is best-effort; missing or inaccessible directory services return absent values rather than fabricated attributes. Per-distro and per-domain testing remains required.
