# Orion Probe native Debian 13 laboratory

This runbook prepares the systemd acceptance test required by LST-40/LST-62. The owner has prohibited installing or running QEMU, KVM, VirtualBox or any hypervisor on VM-Integrations, including inside Docker. The Docker systemd PID 1 experiments are stopped; the retained Docker lab remains historical evidence and may be used for ordinary application tests only.

The recipe uses Debian 13 guests hosted on a **different, already approved hypervisor host**. No guest, host, network or service is provisioned by this document or its helper script. An owner-approved infrastructure plan and explicit execution authorization are still required.

## Current capability and boundary

The retained Docker systemd laboratory on VM-Integrations fails before PID 1 starts: systemd exits 255 after `MS_SLAVE: Permission denied`. Repeating the same Docker configuration is not a valid test. Read-only host capability checks on 2026-12-03 found no KVM device or installed `virsh`, `virt-install`, VirtualBox or QEMU system emulator on VM-Integrations. No host configuration was changed.

Do not install or run any hypervisor on VM-Integrations. Do not enable nested virtualization, change Docker/AppArmor/seccomp/cgroups, attach production networks, or use Docker to emulate the native guest.

## Proposed test topology and resource prerequisites

| Resource | Requirement |
|---|---|
| Hypervisor host | Separate from VM-Integrations; existing managed KVM/VMware/Hyper-V platform; hardware virtualization enabled in firmware; administrator and snapshot/restore access approved. No new hypervisor installation is included. |
| Primary probe VM | Debian 13 amd64, systemd as PID 1, guest cgroup v2; proposed starting allocation 2 vCPU, 2 GiB RAM and 20 GiB disk. |
| Second probe VM | Clone of the **clean Debian base before Orion installation or identity provisioning**; same proposed starting allocation; unique hostname, IP, TLS identity, pairing code and state. |
| Hypervisor capacity | Plan for both guests, snapshots, package cache and host overhead; proposed starting reserve 8 vCPU, 16 GiB RAM and 80 GiB free disk, subject to owner approval and measurement. |
| Test target | Synthetic or explicitly authorized, reachable from both probe zones; no public or production target implied. |

These allocations are planning estimates, not measured capacity commitments. The infrastructure owner must confirm sizing, limits, snapshots, VM ownership and expiry before provisioning.

The network plan has three separately filtered paths: (1) named administrator to guest management interfaces; (2) Orion central to each probe on the approved HTTPS control port (default 9443), initiated only by central; and (3) each probe to its zone's explicitly authorized synthetic target(s), plus approved DNS/NTP/package mirrors. Assign probe 1 and probe 2 to distinct test VLANs/subnets so the same target can be observed from two zones. Deny routes from both guests to production and existing VM-Integrations services. No inbound control connection from a probe, unrestricted egress, shared folder, host Docker socket or persistent host mount is allowed.

Use named administrator accounts with key-based maintenance access and an audit trail. The service account remains `orion-probe`; it receives no sudo, Docker access or administrative login. Never clone a configured probe VM: provision each identity and one-time pairing independently after cloning.

## Approval and preflight

Before provisioning either guest, the environment owner must record in LST-62:

- Separate hypervisor host/platform (already installed and managed), exact disposable VM names/IDs, owner, expiry and destruction authority.
- Debian 13 image source, image version and verified SHA-256; per-VM and host CPU/RAM/disk limits; storage/snapshot capacity and rollback method.
- Two isolated zone networks/subnets, assigned addresses, routing/firewall policy, DNS/NTP, administrator access path and exact permitted egress. Deny routes to production, VM-Integrations and existing Orion services. Permit only required package retrieval and explicitly authorized test target(s).
- Central service address/identity and exact control port for the central-to-probe path, if an authenticated multi-probe test is in scope.
- Confirmation that synthetic test data only will be used, and that no real connector credentials or production certificates enter the lab.
- A named independent security reviewer and the review scope below.

Stop before provisioning if any item is missing. Do not infer access from the availability of VM-Integrations or its Docker daemon.

## Provisioning sequence

1. On the approved, separate hypervisor host, verify the owner-approved Debian 13 image source, published signature/digest and SHA-256. Record them in LST-62.
2. Create a clean base guest with approved limits and isolated management networking. Verify Debian 13, systemd PID 1 and guest cgroup v2; take an approved snapshot.
3. Clone the clean base once, before installing Orion or provisioning any identity. Assign distinct hostnames, IPs and zone VLANs/subnets. Confirm the two test egress policies and no production route.
4. On both guests, use named administrator access and apply only approved base OS updates. Record package versions and each VM's image/configuration fingerprint.
5. Stage a reviewed Orion Probe `.deb`, detached signature, explicit approved public keyring and expected SHA-256 in `/root/orion-probe-lab` (root-owned, mode 0700). The helper requires signature verification; it does not create, choose or trust a signing key. If the LST-43 signer/keyring has not been approved, stop before installation.
6. Stage a root-owned mode-0600 `config.json` and synthetic lab-only PKI files named `tls.crt`, `tls.key`, `orion-client-ca.pem`, `server-ca.pem`, `test-client.crt` and `test-client.key`. Private keys must be mode 0600; certificate/CA files must not be group/world writable. Give each VM a separate probe certificate, one-time pairing hash and short-lived pairing code. The plaintext pairing code is entered only at the helper's hidden prompt and is never saved by the helper.
7. Run the helper's `preflight`, `install`, `configure` and `validate` commands below. It is guest-only, refuses containers, and requires a marker created by the approved VM operator plus an explicit confirmation variable for every mutation.
8. For the two-zone test, register and pair probes separately through the approved Orion central service, then run only a synthetic authorized target test. Require central-initiated control, record each probe/zone/source/time and confirm there is no production route. If central PKI or control connectivity is not approved/configured, record the multi-probe portion as NOT RUN.
9. Capture command exit codes, package/systemd versions and redacted journal output only. Never capture private keys, credentials, environment dumps or secret file contents. Obtain the independent security review before destroying the VMs.
10. Export sanitized evidence and hashes, run the helper's `cleanup` on each guest, then destroy only the two named guests and their test-only disks/snapshots through the approved hypervisor workflow. Record destruction results; do not remove the clean base image unless the owner explicitly requests it.

## Orion Probe acceptance sequence

Do not run these commands until the infrastructure plan, guest identity, network policy and signing keyring are approved and recorded in LST-62. On **each disposable guest separately**, verify its VM ID through the approved hypervisor console before creating the marker. Stage the reviewed helper as `/root/native-debian13-lab.sh` (root-owned, mode 0700), then stage `orion-probe.deb`, its `.asc` signature, `approved-keyring.gpg`, `config.json` and the six lab-only PKI files above under `/root/orion-probe-lab` (root-owned, mode 0700). The config must be mode 0600; private keys must be mode 0600; certificate/CA files must not be group/world writable. The package signature and SHA-256 must come from the approved release process. The config must contain only that guest's assigned IP, authorized synthetic target CIDRs, and one-time pairing hash/expiry; do not copy credentials between clones.

After confirming you are on the disposable Debian 13 guest, create its explicit marker and run the read-only preflight:

```sh
( umask 077; set -C; printf '%s\n' 'ORION_DISPOSABLE_DEBIAN13_LAB=1' > /etc/orion-probe-native-lab )
install -d -o root -g root -m 0700 /root/orion-probe-lab
chmod 0700 /root/native-debian13-lab.sh
/root/native-debian13-lab.sh preflight
sha256sum /root/orion-probe-lab/orion-probe.deb
dpkg-deb --info /root/orion-probe-lab/orion-probe.deb
dpkg-deb --contents /root/orion-probe-lab/orion-probe.deb
ORION_LAB_CONFIRM=I_AM_ON_THE_DISPOSABLE_ORION_DEBIAN13_LAB \
  /root/native-debian13-lab.sh install \
  /root/orion-probe-lab/orion-probe.deb EXPECTED_SHA256 \
  /root/orion-probe-lab/orion-probe.deb.asc \
  /root/orion-probe-lab/approved-keyring.gpg
ORION_LAB_CONFIRM=I_AM_ON_THE_DISPOSABLE_ORION_DEBIAN13_LAB \
  /root/native-debian13-lab.sh configure /root/orion-probe-lab/config.json
systemctl is-enabled orion-probe.service
ORION_LAB_CONFIRM=I_AM_ON_THE_DISPOSABLE_ORION_DEBIAN13_LAB \
  /root/native-debian13-lab.sh validate
journalctl -u orion-probe.service --since '-10 minutes' --no-pager
```

The helper verifies the artifact signature and hash before installing; refuses an already-installed package, pre-existing service account, config or state; validates config paths/scope/worker limits; and uses `systemd` only after confirming Debian 13, systemd PID 1, guest cgroup v2, hypervisor guest detection and the explicit marker. Its `validate` operation checks start, non-root service identity, unit hardening, mTLS rejection/acceptance, single-use pairing, authenticated health, stop and restart. Curl ignores proxy environment variables and is limited to direct HTTPS for validation requests. It leaves the service active after validation for the separate synthetic target test; record each result only after observing the command and expected state. Do not copy raw config, certificates, pairing code, bearer token, environment or unredacted logs into Jira.

If the test needs rollback to a prior package, stage that exact signed prior artifact, detached signature and approved keyring under the protected input directory, then run:

```sh
ORION_LAB_CONFIRM=I_AM_ON_THE_DISPOSABLE_ORION_DEBIAN13_LAB \
  /root/native-debian13-lab.sh rollback \
  /root/orion-probe-lab/orion-probe-previous.deb PREVIOUS_SHA256 \
  /root/orion-probe-lab/orion-probe-previous.deb.asc \
  /root/orion-probe-lab/approved-keyring.gpg
```

Confirm the restored package version, active service and health endpoint using the same redaction rules. The rollback preserves config and probe state. If rollback cannot be validated, stop the service and revert the approved guest snapshot; do not restore an unverified artifact.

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

- If preflight or systemd validation fails before package installation: make no package/config changes, preserve sanitized diagnostics and stop; destroy only the named disposable VM and test-only disks/snapshots through the approved hypervisor process.
- If package installation or service checks fail: collect status/journal output with sensitive values removed, run the helper `cleanup`, verify the package/service/account/config/state are absent, then revert the approved guest snapshot or destroy the disposable VM.
- If network isolation is uncertain, disconnect the lab NIC at the hypervisor before further commands.
- Never delete or alter the retained Docker lab, VM-Integrations services, persistent volumes or any non-lab resource.

To remove Orion Probe and staged test material after evidence export, run on the named lab guest only:

```sh
ORION_LAB_CONFIRM=I_AM_ON_THE_DISPOSABLE_ORION_DEBIAN13_LAB \
  /root/native-debian13-lab.sh cleanup
rm -f /root/native-debian13-lab.sh
```

Then destroy the two named guests and only their test disks/snapshots using the separately approved hypervisor console/API. The helper does not destroy VMs, networks or the clean Debian base image.

## Validation status as of 2026-12-03

- PASS: historical Docker PID 1 failure and retained laboratory are documented in LST-40; prior read-only host checks found no local virtualization engine/KVM on VM-Integrations. Per the owner's latest decision, no further Docker systemd PID 1 attempt is permitted.
- PASS: runbook covers separate hypervisor, a clean Debian 13 base plus two distinct-zone probe guests, resource/network/security prerequisites, guest-only install/configure/validate/rollback/cleanup helper, evidence handling and VM destruction boundary.
- NOT RUN: helper against a native Debian 13 VM, package lifecycle, runtime security tests, two-zone/central integration, cleanup/destruction and independent review. A separately managed hypervisor, two guest allocations, approved network plan, signed package/keyring and reviewer are not yet available.
- NOT RUN: systemd PID 1 in Docker; this path is explicitly stopped.
- No production or main branch changes were made.
