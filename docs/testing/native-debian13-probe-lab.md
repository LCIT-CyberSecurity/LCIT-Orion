# Orion Probe native Debian 13 laboratory

This runbook prepares the systemd acceptance test required by LST-40/LST-62. It is a proposal until the infrastructure owner approves a dedicated hypervisor, network, resource budget and lifecycle. No VM was provisioned during its preparation.

## Current capability and boundary

The retained Docker systemd laboratory on VM-Integrations fails before PID 1 starts: systemd exits 255 after `MS_SLAVE: Permission denied`. Repeating the same Docker configuration is not a valid test. Read-only host capability checks on 2026-12-03 found no KVM device or installed `virsh`, `virt-install`, VirtualBox or QEMU system emulator on VM-Integrations. No host configuration was changed.

The native VM must be created on an explicitly approved virtualization platform. Do not enable nested virtualization, change Docker/AppArmor/seccomp/cgroups, attach production networks, or install a hypervisor on VM-Integrations as part of this runbook.

## Approval and preflight

Before provisioning, the environment owner must record in LST-62:

- Hypervisor/host and exact disposable VM identity, owner, expiry and destruction authority.
- Debian 13 image source, image version and verified SHA-256; CPU/RAM/disk limits and snapshot/rollback method.
- Isolated network/subnet, assigned address, DNS/NTP, administrator access path and exact permitted egress. Deny routes to production and existing Orion services. Permit only required package retrieval and the explicitly authorized test target(s).
- Confirmation that synthetic test data only will be used, and that no real connector credentials or production certificates enter the lab.
- A named independent security reviewer and the review scope below.

Stop before provisioning if any item is missing. Do not infer access from the availability of VM-Integrations.

## Provisioning sequence

1. Download the owner-approved Debian 13 image from its official source on the approved hypervisor host. Verify its published digest/signature and record the source URL, version and SHA-256 in LST-62.
2. Create one VM named `orion-probe-lab-<ticket>-<date>` with the approved resource limits, a single isolated virtual NIC and no shared folders, host Docker socket, production routes or persistent mounts.
3. Install Debian 13 with its default systemd init. Create a named administrator account and a separate unprivileged `orion-probe` service account. Apply only the ordinary Debian security updates required for the test. Record package versions and the VM image/configuration fingerprint.
4. Verify `ps -p 1 -o comm=` returns `systemd`, `systemctl is-system-running` is `running` or `degraded` with every degradation explained, and `findmnt /sys/fs/cgroup` shows the guest's own cgroup v2 mount. Confirm the guest has no route to production and egress matches the approved allowlist. If these checks fail, stop and roll back the VM.
5. Copy the already-built Orion Probe Debian package into the guest through the approved admin channel. Record its repository commit, package version and SHA-256; inspect package metadata with `dpkg-deb --info` and contents with `dpkg-deb --contents`. Do not rebuild the package in the VM or install an unreviewed artifact.
6. Install and test the package using the acceptance sequence below. Capture command exit codes, package/systemd versions and redacted journal output only. Never capture private keys, credentials, environment dumps or secret file contents.
7. Request the independent review before closing the lab. Keep the VM and its evidence until the owner accepts the results; then destroy the exact disposable VM and its test-only disk/snapshot, record the destruction result, and retain only sanitized logs and hashes.

## Orion Probe acceptance sequence

Run as the VM administrator, with the artifact hash verified:

```sh
sha256sum /var/tmp/orion-probe.deb
dpkg-deb --info /var/tmp/orion-probe.deb
dpkg-deb --contents /var/tmp/orion-probe.deb
sudo apt install /var/tmp/orion-probe.deb
systemctl is-enabled orion-probe.service
systemctl start orion-probe.service
systemctl --no-pager --full status orion-probe.service
systemctl stop orion-probe.service
systemctl is-active orion-probe.service
systemctl start orion-probe.service
systemctl restart orion-probe.service
systemctl --no-pager --full status orion-probe.service
systemctl show orion-probe.service -p User -p Group -p NoNewPrivileges -p CapabilityBoundingSet -p ProtectSystem -p ProtectHome
journalctl -u orion-probe.service --since '-10 minutes' --no-pager
sudo apt purge orion-probe
```

For each operation record PASS only when the command was executed and the expected state is observed. Expected service states: enabled after install; active after start/restart; inactive after stop; absent after purge. Verify that the service runs as the dedicated non-root user, writable paths are limited to documented state/cache paths, and no secret values appear in process arguments or journal output. Verify the unit does not request unneeded Linux capabilities. If a probe's requested network operation needs additional privileges, record the exact requirement for owner/security review; do not broaden capabilities during this recipe.

Use only a synthetic, explicitly authorized target for any live network behavior. Leave real connectors, production scans and CA-13 unexecuted.

## Independent security review

A reviewer who did not implement the package or provision the VM should verify:

- Image provenance and checksum; VM network isolation, egress rules, access control, resource limits and destruction evidence.
- Package checksum/provenance, unit privilege settings, account ownership, filesystem modes, capabilities and writable paths.
- mTLS: the probe refuses TLS clients without a certificate or with a chain outside the configured internal CA; Orion presents its centrally provisioned client identity and still checks the registered probe certificate.
- No secrets in package, process arguments, logs, artifacts or Jira evidence.
- Install/start/stop/restart/purge behavior and the rollback procedure.
- Network activity is bounded to the approved synthetic target; no production path is reachable.

Record reviewer identity, date, findings and disposition in LST-40/LST-62. A self-review does not satisfy this requirement.

## Failure handling and rollback

- If preflight or systemd validation fails before package installation: stop the VM and destroy only the named disposable VM and its test-only disks/snapshots; record the failure and preserve sanitized diagnostics.
- If package installation or service checks fail: collect `systemctl status`, `journalctl -u orion-probe.service` with sensitive values removed, run `sudo apt purge orion-probe`, confirm the package is absent, then revert the VM snapshot or destroy the disposable VM.
- If network isolation is uncertain, disconnect the lab NIC at the hypervisor before further commands.
- Never delete or alter the retained Docker lab, VM-Integrations services, persistent volumes or any non-lab resource.

## Validation status as of 2026-12-03

- PASS: Docker PID 1 failure and retained laboratory are already documented in LST-40; host read-only checks found no local virtualization engine/KVM on VM-Integrations.
- NOT RUN: native Debian 13 VM provisioning, package lifecycle, runtime security tests and independent review. An approved VM host/platform and its network/resource plan are not yet available.
- No production or main branch changes were made.
