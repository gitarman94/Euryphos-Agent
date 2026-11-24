# Euryphos-Agent installer roadmap

**Current state:** No supported installer scripts are included in this repository yet. The historic CommandPilot-Agent Linux and Windows scripts must be audited before reuse; they are not Euryphos installers.

## Linux

- [ ] Implement a signed/reproducible Go binary release and checksum manifest.
- [ ] Create an installer for Debian/Ubuntu/Mint that does not build source on the endpoint and creates a least-privilege service account and systemd unit.
- [ ] Add Arch/pacman/CachyOS branch and test pacman-specific service/update assumptions.
- [ ] Add Fedora/Nobara dnf/dnf5/RPM branch.
- [ ] Add image-based Bazzite/rpm-ostree workflow without treating immutable systems as mutable Fedora.
- [ ] Implement safe upgrade, repair, uninstall, and rollback; preserve credentials/config unless explicitly purged.
- [ ] Test install and lifecycle behavior on each named distribution and architecture.

## Windows

- [ ] Choose the supported installer format (MSI or signed PowerShell/bootstrapper plus MSI).
- [ ] Sign binaries and packages; verify signatures before installation and upgrade.
- [ ] Implement Windows service install/recovery/upgrade/repair/uninstall/rollback.
- [ ] Store credentials with restrictive ACLs and use an appropriately scoped service identity.
- [ ] Test reboot, upgrade, interrupted installation, rollback, and clean removal on supported Windows editions.

## macOS — later phase

- [ ] Build Intel and Apple Silicon binaries.
- [ ] Integrate launchd and Keychain.
- [ ] Sign and notarize PKG installer and update artifacts.
- [ ] Support MDM deployment and Apple-native inventory/update providers.

## Release and end-to-end gates

- [ ] Publish immutable versioned releases with SHA-256 checksums and cryptographic signatures.
- [ ] Do not pipe unverified remote shell content directly to a privileged shell.
- [ ] Test installer enrollment and device approval with the real Euryphos server.
- [ ] Verify heartbeat, inventory freshness, job dispatch/result, revoke, reconnect, update, and rollback.
