# Euryphos-Agent implementation status

**Status:** Early development. Not production-ready.

## Implemented in current source

- Standalone Go command under `cmd/euryphos-agent`.
- Reads server URL and enrollment token from environment variables or a JSON configuration file.
- Performs enrollment through `POST /api/v1/enrollment` and stores the returned device ID and device bearer token.
- Sends heartbeat and categorized inventory requests after device approval.
- Collects basic hostname, runtime OS/architecture, Linux `/etc/os-release` PRETTY_NAME, basic DPKG/RPM installed software, and Windows uninstall-registry software metadata.
- Polls for a queued job and reports job results.
- Uses only Go standard library packages.

## Not implemented

- Production Linux installer, systemd service lifecycle, update, repair, uninstall, and rollback.
- Production Windows installer/service, code signing, update, repair, uninstall, and rollback.
- macOS native service/launchd, Keychain credential storage, PKG signing/notarization, MDM deployment, or native inventory/update provider.
- Full hardware, storage, network, service, security, and configuration inventory providers.
- Arch/pacman, full Debian/apt, Fedora/dnf/dnf5, Bazzite/rpm-ostree update executors.
- Windows Update, application deployment, configuration enforcement, service control, reboot/shutdown, and self-update executors.
- Robust retry/backoff, proxy/custom CA configuration, protocol version negotiation, request signing/replay defense, credential rotation, and structured diagnostics.
- Privilege separation for elevated platform operations.
- End-to-end integration test against a real running Euryphos server.

The current `execute` implementation reports most recognized operations as `executor_not_implemented`. The job action allowlist on the server is not evidence that the endpoint can perform those actions.

## Validation required before release

- `go test ./...`, `go vet ./...`, race tests, and supported OS/architecture builds.
- Test enrollment, administrator approval, heartbeat, inventory, job polling, result reporting, revocation, retry, server restart, network interruption, and reconnect against the actual server with SQLite.
- VM install/upgrade/repair/uninstall/rollback matrix for each declared OS.
- Security review for secrets, TLS, filesystem permissions, service identity, updater integrity, and privileged operations.


## Complete endpoint telemetry contract

The field catalog and provider requirements are defined in `docs/TELEMETRY_COLLECTION_SPEC.md`. Current code does not yet collect most of the requested hardware, directory, network, connection, boot, battery, certificate, storage, or session data. GPS collection must remain unimplemented and disabled until the client-local opt-in setting and its no-remote-override guarantees are implemented and tested. Do not claim that the complete device inventory is already collected.
