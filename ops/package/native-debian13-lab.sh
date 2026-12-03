#!/usr/bin/env bash
# Lifecycle helper for an owner-approved, disposable native Debian 13 VM only.
set -Eeuo pipefail
IFS=$'\n\t'

readonly LAB_MARKER=/etc/orion-probe-native-lab
readonly LAB_INPUT_DIR=/root/orion-probe-lab
readonly CONFIRM_VALUE=I_AM_ON_THE_DISPOSABLE_ORION_DEBIAN13_LAB

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage:
  native-debian13-lab.sh preflight
  native-debian13-lab.sh install PACKAGE.deb SHA256 PACKAGE.deb.asc KEYRING.gpg
  native-debian13-lab.sh configure config.json
  native-debian13-lab.sh validate
  native-debian13-lab.sh rollback PREVIOUS.deb SHA256 PREVIOUS.deb.asc KEYRING.gpg
  native-debian13-lab.sh cleanup

Mutating operations require root and:
  ORION_LAB_CONFIRM=I_AM_ON_THE_DISPOSABLE_ORION_DEBIAN13_LAB

Inputs must be root-owned files in /root/orion-probe-lab (mode 0700 directory).
The script does not provision VMs, networks, certificates, or signing keys.
EOF
}

require_root() {
    [[ "$(id -u)" -eq 0 ]] || fail "run as root inside the disposable Debian 13 guest"
}

require_confirmation() {
    [[ "${ORION_LAB_CONFIRM:-}" == "$CONFIRM_VALUE" ]] ||
        fail "explicit disposable-lab confirmation environment variable is required"
}

require_marker() {
    [[ -f "$LAB_MARKER" && ! -L "$LAB_MARKER" ]] ||
        fail "missing lab marker; do not run on an unmarked system"
    [[ "$(stat -c '%u' "$LAB_MARKER")" == 0 ]] || fail "lab marker must be root-owned"
    grep -qx 'ORION_DISPOSABLE_DEBIAN13_LAB=1' "$LAB_MARKER" ||
        fail "lab marker does not identify an Orion disposable guest"
}

require_input_dir() {
    [[ -d "$LAB_INPUT_DIR" && ! -L "$LAB_INPUT_DIR" ]] ||
        fail "missing protected input directory $LAB_INPUT_DIR"
    [[ "$(stat -c '%u:%a' "$LAB_INPUT_DIR")" == '0:700' ]] ||
        fail "input directory must be root-owned with mode 0700"
}

input_file() {
    local path=$1 resolved
    [[ "$path" == /* ]] || fail "lab input paths must be absolute"
    [[ -f "$path" && ! -L "$path" ]] || fail "required lab input is unavailable"
    resolved=$(realpath -e -- "$path") || fail "cannot resolve lab input"
    [[ "$resolved" == "$LAB_INPUT_DIR"/* ]] || fail "lab input must be inside $LAB_INPUT_DIR"
    [[ "$(stat -c '%u' "$resolved")" == 0 ]] || fail "lab inputs must be root-owned"
    printf '%s\n' "$resolved"
}

check_native_guest() {
    local os_id os_version pid1 virtualizer cgroup_fs
    # shellcheck disable=SC1091
    . /etc/os-release
    os_id=${ID:-}
    os_version=${VERSION_ID:-}
    [[ "$os_id" == debian && "$os_version" == 13 ]] || fail "requires Debian 13"
    pid1=$(ps -p 1 -o comm= | xargs)
    [[ "$pid1" == systemd ]] || fail "PID 1 is not systemd; container validation is prohibited"
    if systemd-detect-virt --quiet --container; then
        fail "container runtimes are prohibited for this acceptance"
    fi
    virtualizer=$(systemd-detect-virt 2>/dev/null || true)
    [[ -n "$virtualizer" && "$virtualizer" != none ]] ||
        fail "must run as a guest on the separately approved hypervisor"
    cgroup_fs=$(findmnt -n -o FSTYPE /sys/fs/cgroup 2>/dev/null || true)
    [[ "$cgroup_fs" == cgroup2 ]] || fail "guest cgroup v2 mount was not found"
    command -v systemctl >/dev/null || fail "systemctl is unavailable"
    require_marker
}

preflight() {
    local virtualizer
    check_native_guest
    virtualizer=$(systemd-detect-virt 2>/dev/null || true)
    printf 'PASS: Debian 13 guest, systemd PID 1, cgroup v2, hypervisor=%s, lab marker verified\n' "$virtualizer"
    printf 'NOT RUN: package installation, service lifecycle, network reachability, and cleanup\n'
}

verify_signed_package() {
    local package_arg=$1 expected_sha=$2 signature_arg=$3 keyring_arg=$4
    local package signature keyring actual package_name
    [[ "$expected_sha" =~ ^[[:xdigit:]]{64}$ ]] || fail "expected SHA-256 must contain 64 hex digits"
    package=$(input_file "$package_arg")
    signature=$(input_file "$signature_arg")
    keyring=$(input_file "$keyring_arg")
    actual=$(sha256sum -- "$package" | awk '{print $1}')
    [[ "${actual,,}" == "${expected_sha,,}" ]] || fail "package SHA-256 mismatch"
    gpgv --keyring "$keyring" "$signature" "$package" >/dev/null 2>&1 ||
        fail "package signature verification failed"
    package_name=$(dpkg-deb -f "$package" Package)
    [[ "$package_name" == orion-probe ]] || fail "artifact is not the Orion Probe package"
    printf '%s\n' "$package"
}

install_package() {
    local package
    require_root
    require_confirmation
    check_native_guest
    require_input_dir
    [[ "$#" -eq 4 ]] || { usage >&2; exit 2; }
    package=$(verify_signed_package "$1" "$2" "$3" "$4")
    if dpkg-query -W -f='${db:Status-Status}' orion-probe 2>/dev/null | grep -qx installed; then
        fail "Orion Probe is already installed; use rollback or cleanup explicitly"
    fi
    ! getent passwd orion-probe >/dev/null || fail "service account already exists on this guest"
    ! getent group orion-probe >/dev/null || fail "service group already exists on this guest"
    [[ ! -e /etc/orion-probe && ! -e /var/lib/orion-probe ]] ||
        fail "probe configuration/state already exists on this guest"
    apt-get install -y --no-install-recommends "$package"
    printf 'PASS: signed Orion Probe package installed; service remains stopped until configure/validate\n'
}

validate_config() {
    local config=$1
    python3 - "$config" <<'PY'
import ipaddress
import json
import sys
import time

with open(sys.argv[1], "rb") as stream:
    data = json.load(stream)
def require(condition, message):
    if not condition:
        raise SystemExit(message)

require(isinstance(data, dict), "configuration must be a JSON object")
required = {
    "listen_address", "port", "certificate_file", "private_key_file",
    "client_ca_file", "state_dir", "allowed_networks", "token_hash",
    "pairing_code_hash", "pairing_expires_at",
}
allowed = required | {"workers", "allow_l2_discovery"}
require(not (set(data) - allowed), "configuration has unsupported fields")
require(required <= set(data), "configuration is missing required fields")
require(isinstance(data["listen_address"], str), "listen address must be IPv4")
ipaddress.IPv4Address(data["listen_address"])
require(type(data["port"]) is int and 1 <= data["port"] <= 65535,
        "port must be an integer from 1 to 65535")
for key, expected in (
    ("state_dir", "/var/lib/orion-probe"),
    ("certificate_file", "/etc/orion-probe/tls.crt"),
    ("private_key_file", "/etc/orion-probe/tls.key"),
    ("client_ca_file", "/etc/orion-probe/orion-client-ca.pem"),
):
    require(data[key] == expected, f"{key} must use the package-managed lab path")
require(isinstance(data["allowed_networks"], list)
        and 0 < len(data["allowed_networks"]) <= 64,
        "allowed_networks must contain 1 to 64 lab networks")
for network in data["allowed_networks"]:
    ipaddress.ip_network(network, strict=False)
require(type(data.get("workers", 2)) is int and 1 <= data.get("workers", 2) <= 8,
        "workers must be an integer from 1 to 8")
pairing = data["pairing_code_hash"]
require(isinstance(pairing, str) and len(pairing) == 64
        and all(char in "0123456789abcdef" for char in pairing),
        "pairing_code_hash must be a lowercase SHA-256 digest")
require(data["token_hash"] == "", "initial lab config must not contain a token")
require(type(data["pairing_expires_at"]) is int
        and data["pairing_expires_at"] > int(time.time()),
        "pairing code must have a future expiry")
require(data.get("allow_l2_discovery", False) is False,
        "L2 discovery must remain disabled in this lab recipe")
print("PASS: configuration shape and one-time lab pairing policy")
PY
}

configure_probe() {
    local config tls_cert tls_key client_ca server_ca test_client_cert test_client_key
    require_root
    require_confirmation
    check_native_guest
    require_input_dir
    [[ "$#" -eq 1 ]] || { usage >&2; exit 2; }
    config=$(input_file "$1")
    tls_cert=$(input_file "$LAB_INPUT_DIR/tls.crt")
    tls_key=$(input_file "$LAB_INPUT_DIR/tls.key")
    client_ca=$(input_file "$LAB_INPUT_DIR/orion-client-ca.pem")
    server_ca=$(input_file "$LAB_INPUT_DIR/server-ca.pem")
    test_client_cert=$(input_file "$LAB_INPUT_DIR/test-client.crt")
    test_client_key=$(input_file "$LAB_INPUT_DIR/test-client.key")
    id orion-probe >/dev/null 2>&1 || fail "install the signed Orion Probe package first"
    [[ ! -e /etc/orion-probe/config.json ]] || fail "refusing to overwrite an existing probe configuration"
    [[ ! -e /etc/orion-probe/tls.crt && ! -e /etc/orion-probe/tls.key && ! -e /etc/orion-probe/orion-client-ca.pem ]] ||
        fail "refusing to overwrite existing probe identity files"
    [[ "$(stat -c '%a' "$config")" == 600 ]] || fail "staged config must be mode 0600"
    [[ $(( 8#$(stat -c '%a' "$tls_key") & 8#077 )) -eq 0 ]] ||
        fail "staged TLS private key has unsafe permissions"
    [[ $(( 8#$(stat -c '%a' "$tls_cert") & 8#022 )) -eq 0 ]] || fail "staged TLS certificate has unsafe permissions"
    [[ $(( 8#$(stat -c '%a' "$client_ca") & 8#022 )) -eq 0 ]] || fail "staged client CA has unsafe permissions"
    validate_config "$config"
    openssl x509 -in "$tls_cert" -noout >/dev/null 2>&1 || fail "probe TLS certificate is invalid"
    openssl pkey -in "$tls_key" -noout >/dev/null 2>&1 || fail "probe TLS private key is invalid"
    openssl x509 -in "$server_ca" -noout >/dev/null 2>&1 ||
        fail "test server CA certificate is invalid"
    openssl x509 -in "$test_client_cert" -noout >/dev/null 2>&1 ||
        fail "test client certificate is invalid"
    openssl pkey -in "$test_client_key" -noout >/dev/null 2>&1 ||
        fail "test client private key is invalid"
    [[ $(( 8#$(stat -c '%a' "$test_client_key") & 8#077 )) -eq 0 ]] ||
        fail "test client private key has unsafe permissions"
    install -o orion-probe -g orion-probe -m 0644 "$tls_cert" /etc/orion-probe/tls.crt
    install -o orion-probe -g orion-probe -m 0600 "$tls_key" /etc/orion-probe/tls.key
    install -o orion-probe -g orion-probe -m 0644 "$client_ca" /etc/orion-probe/orion-client-ca.pem
    install -o orion-probe -g orion-probe -m 0600 "$config" /etc/orion-probe/config.json
    systemctl daemon-reload
    systemctl enable orion-probe.service >/dev/null
    printf 'PASS: lab-only config and mTLS files installed with service-owned permissions\n'
}

curl_code() {
    local output=$1; shift
    curl --silent --show-error --noproxy '*' --proto '=https' \
        --connect-timeout 3 --max-time 8 \
        --output "$output" --write-out '%{http_code}' "$@"
}

validate_probe() {
    local address port url work pairing_code pair_status token_header health_status pid service_uid
    require_root
    require_confirmation
    check_native_guest
    [[ -f /etc/orion-probe/config.json ]] || fail "configure the probe first"
    work=$(mktemp -d /run/orion-probe-lab.XXXXXX)
    chmod 0700 "$work"
    token_header="$work/authorization.header"
    trap 'systemctl stop orion-probe.service >/dev/null 2>&1 || true; rm -rf -- "$work"' ERR EXIT
    read -r address port < <(python3 -c 'import json; d=json.load(open("/etc/orion-probe/config.json")); print(d["listen_address"], d["port"])')
    url="https://${address}:${port}/v1/health"
    systemctl start orion-probe.service
    systemctl is-active --quiet orion-probe.service || fail "service did not start"
    [[ "$(systemctl show -p User --value orion-probe.service)" == orion-probe ]] || fail "unit is not running as orion-probe"
    [[ "$(systemctl show -p NoNewPrivileges --value orion-probe.service)" == yes ]] || fail "NoNewPrivileges is not enabled"
    [[ "$(systemctl show -p ProtectSystem --value orion-probe.service)" == strict ]] || fail "ProtectSystem is not strict"
    [[ "$(systemctl show -p ProtectHome --value orion-probe.service)" == yes ]] || fail "ProtectHome is not enabled"
    [[ -z "$(systemctl show -p CapabilityBoundingSet --value orion-probe.service)" ]] ||
        fail "unit has an unexpected capability bounding set"
    [[ -z "$(systemctl show -p AmbientCapabilities --value orion-probe.service)" ]] ||
        fail "unit has unexpected ambient capabilities"
    [[ "$(systemctl show -p Restart --value orion-probe.service)" == on-failure ]] ||
        fail "unit restart policy is not on-failure"
    [[ "$(systemctl show -p LimitNOFILE --value orion-probe.service)" == 4096 ]] ||
        fail "unit file descriptor limit differs from the reviewed unit"
    pid=$(systemctl show -p MainPID --value orion-probe.service)
    service_uid=$(id -u orion-probe)
    [[ "$pid" -gt 1 && "$(ps -o uid= -p "$pid" | xargs)" == "$service_uid" ]] ||
        fail "probe process does not run as the unprivileged service account"
    printf 'PASS: start, systemd hardening, and non-privileged service account\n'

    # A missing client certificate must fail at the TLS handshake. A valid lab
    # client certificate must reach the HTTP auth layer and receive 401 first.
    local valid_status
    valid_status=$(curl_code "$work/valid-client.body" --cacert "$LAB_INPUT_DIR/server-ca.pem" \
        --cert "$LAB_INPUT_DIR/test-client.crt" --key "$LAB_INPUT_DIR/test-client.key" "$url") ||
        fail "mutual-TLS handshake with the lab client identity failed"
    [[ "$valid_status" == 401 ]] || fail "unauthenticated mTLS health request returned an unexpected status"
    if curl_code "$work/no-client.body" --cacert "$LAB_INPUT_DIR/server-ca.pem" "$url" \
        >"$work/no-client.status" 2>"$work/no-client.error"; then
        fail "probe accepted a TLS client without a certificate"
    fi
    printf 'PASS: mutual TLS required before HTTP authorization\n'

    read -r -s -p 'Enter the one-time synthetic lab pairing code (input hidden): ' pairing_code
    printf '\n'
    [[ "$pairing_code" =~ ^[A-Za-z0-9_-]{32,128}$ ]] || fail "lab pairing code format is invalid"
    pair_status=$(printf '{"pairing_code":"%s"}' "$pairing_code" | curl_code "$work/pair.json" \
        --cacert "$LAB_INPUT_DIR/server-ca.pem" --cert "$LAB_INPUT_DIR/test-client.crt" \
        --key "$LAB_INPUT_DIR/test-client.key" --header 'Content-Type: application/json' \
        --data-binary @- "https://${address}:${port}/v1/pair") || fail "one-time lab pairing request failed"
    [[ "$pair_status" == 200 ]] || fail "one-time lab pairing was rejected"
    local reused_status
    reused_status=$(printf '{"pairing_code":"%s"}' "$pairing_code" | curl_code "$work/reused-pair.json" \
        --cacert "$LAB_INPUT_DIR/server-ca.pem" --cert "$LAB_INPUT_DIR/test-client.crt" \
        --key "$LAB_INPUT_DIR/test-client.key" --header 'Content-Type: application/json' \
        --data-binary @- "https://${address}:${port}/v1/pair") || fail "second lab pairing request failed at TLS/HTTP transport"
    unset pairing_code
    [[ "$reused_status" == 401 ]] || fail "one-time pairing code was accepted more than once"
    python3 - "$work/pair.json" "$token_header" <<'PY'
import json
import os
import sys
token = json.load(open(sys.argv[1])).get("token")
if not isinstance(token, str) or not token:
    raise SystemExit("pair response did not contain a token")
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as stream:
    stream.write("Authorization: Bearer " + token + "\n")
PY
    health_status=$(curl_code "$work/health.json" --cacert "$LAB_INPUT_DIR/server-ca.pem" \
        --cert "$LAB_INPUT_DIR/test-client.crt" --key "$LAB_INPUT_DIR/test-client.key" \
        --header @"$token_header" "$url") || fail "authenticated mTLS health request failed"
    [[ "$health_status" == 200 ]] || fail "authenticated health endpoint returned an unexpected status"
    printf 'PASS: one-time pairing and authenticated health request\n'

    systemctl stop orion-probe.service
    ! systemctl is-active --quiet orion-probe.service || fail "service did not stop"
    systemctl start orion-probe.service
    systemctl is-active --quiet orion-probe.service || fail "service did not restart from stopped state"
    systemctl restart orion-probe.service
    systemctl is-active --quiet orion-probe.service || fail "service restart failed"
    printf 'PASS: stop, start, and restart\n'
    printf 'NOT RUN: central-to-probe registration, second-use pairing via central API, multi-zone scans, Debian upgrade/rollback\n'
    trap - ERR EXIT
    rm -rf -- "$work"
}

rollback_package() {
    local package
    require_root
    require_confirmation
    check_native_guest
    require_input_dir
    [[ "$#" -eq 4 ]] || { usage >&2; exit 2; }
    package=$(verify_signed_package "$1" "$2" "$3" "$4")
    systemctl stop orion-probe.service
    apt-get install -y --allow-downgrades --no-install-recommends "$package"
    systemctl start orion-probe.service
    systemctl is-active --quiet orion-probe.service || fail "previous signed version did not start"
    printf 'PASS: previous signed package restored; probe state/config preserved\n'
}

cleanup_lab() {
    require_root
    require_confirmation
    check_native_guest
    if [[ -e "$LAB_INPUT_DIR" ]]; then require_input_dir; fi
    systemctl stop orion-probe.service 2>/dev/null || true
    systemctl disable orion-probe.service 2>/dev/null || true
    if dpkg-query -W -f='${db:Status-Status}' orion-probe 2>/dev/null | grep -qx installed; then
        apt-get purge -y orion-probe
    fi
    rm -rf -- /etc/orion-probe /var/lib/orion-probe "$LAB_INPUT_DIR"
    if getent passwd orion-probe >/dev/null; then
        deluser --system orion-probe
    fi
    if getent group orion-probe >/dev/null; then
        delgroup --system orion-probe
    fi
    systemctl daemon-reload
    if dpkg-query -W -f='${db:Status-Status}' orion-probe 2>/dev/null | grep -qx installed; then
        fail "package remains installed after purge"
    fi
    [[ ! -e /etc/orion-probe && ! -e /var/lib/orion-probe ]] || fail "probe files remain after cleanup"
    printf 'PASS: Orion Probe package, lab config, test identity, state and service account removed\n'
    printf 'NEXT: destroy only this disposable VM and its test disk/snapshot on the approved hypervisor\n'
}

main() {
    local action=${1:-}
    [[ -n "$action" ]] || { usage >&2; exit 2; }
    shift || true
    case "$action" in
        --help|-h) usage ;;
        preflight) [[ "$#" -eq 0 ]] || { usage >&2; exit 2; }; preflight ;;
        install) install_package "$@" ;;
        configure) configure_probe "$@" ;;
        validate) [[ "$#" -eq 0 ]] || { usage >&2; exit 2; }; validate_probe ;;
        rollback) rollback_package "$@" ;;
        cleanup) [[ "$#" -eq 0 ]] || { usage >&2; exit 2; }; cleanup_lab ;;
        *) usage >&2; exit 2 ;;
    esac
}

main "$@"
