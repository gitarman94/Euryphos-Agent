# Euryphos-Agent platform support matrix

**Important:** All entries below are roadmap targets. No listed operating system is currently certified for production use by this agent repository.

| Family | Candidate targets | Current state | Required provider/validation |
|---|---|---|---|
| Arch | Arch Linux, CachyOS; later EndeavourOS, Manjaro | Planned | pacman inventory/update provider; distro detection; VM install/service/update/rollback tests |
| Debian | Debian 13, Ubuntu LTS, Linux Mint Ubuntu-based editions, LMDE | Planned | dpkg/apt inventory and update providers; derivative/release tests |
| Fedora | Fedora Workstation/Server, Nobara | Planned | RPM plus dnf/dnf5 provider; repository and package transaction tests |
| Fedora Atomic | Bazzite, Silverblue, Kinoite | Planned | rpm-ostree/image-aware inventory, update, reboot, rollback and deployment tests |
| Windows | Current supported workstation/server releases to be defined | Planned | Windows service, registry/WMI/CIM, Windows Update, signed installer and rollback tests |
| macOS | Intel and Apple Silicon | Future roadmap | launchd, Keychain, PKG signing/notarization, MDM, Apple-native inventory/update tests |

## Support levels

A distribution is not considered supported just because the Go binary compiles or launches. Each OS/release/architecture must pass all applicable gates:

1. Installation, permissions, service registration, first boot, upgrade, repair, uninstall, and rollback.
2. Hardware, OS, architecture, application, package, service, and security inventory completeness.
3. Authentication, TLS validation, proxy/CA behavior, server enrollment, approval, heartbeat, inventory, job and result communication.
4. Supported update operations, failure reporting, reboot handling, and recovery.
5. Release artifact signatures/checksums and clean VM acceptance testing.
