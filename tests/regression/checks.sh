#!/usr/bin/env bash
# Standalone complementary TLS check: the existing scan artifacts remain stable except for the expected PKI identity finding
# on endpoints whose hostname/SAN check fails. The detailed complementary check is also reported in Markdown/HTML.
# A third scan goes through STARTTLS (IMAP, POP3, LDAP, FTP, PostgreSQL, XMPP) on their standard ports. Needs Docker; run from the repo root
# (on the VM: ops/dev/vm.sh "bash tests/regression/checks.sh").
set -euo pipefail
run_id="$(openssl rand -hex 16)"
regression_image="orion-regression-$run_id"
lab_image="orion-lab-$run_id"
network="orion-regress2-$run_id"
lab_container="regress2-lab-$run_id"
output_dir=".regression-checks-$run_id"
export REGRESSION_OUT="$output_dir"
cleanup() {
  local exit_code=$?
  trap - EXIT
  docker rm -f "$lab_container" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  docker image rm "$regression_image" "$lab_image" >/dev/null 2>&1 || true
  if [ -n "${KEEP:-}" ]; then
    printf 'Retained regression exports: %s\n' "$output_dir"
  else
    rm -rf -- "$output_dir"
  fi
  exit "$exit_code"
}
trap cleanup EXIT
docker build -q -t "$regression_image" -f ops/docker/backend.Dockerfile --build-arg WITH_DEV=true . >/dev/null
docker build -q -t "$lab_image" -f tests/lab/lab-tls.Dockerfile . >/dev/null
docker network create "$network" >/dev/null
# KEEP=1 keeps this run's uniquely named exports directory for inspection.
docker run -d --rm --name "$lab_container" --network "$network" --network-alias lab-tls "$lab_image" >/dev/null
# wait until the lab really answers (a fixed sleep could let the first scan race the services)
for _ in $(seq 1 40); do
  docker run --rm --network "$network" "$regression_image" python -c "import socket; [socket.create_connection(('lab-tls', p), 2).close() for p in (443, 587, 143, 5269, 8460)]" >/dev/null 2>&1 && break
  sleep 1
done
mkdir -p "$output_dir/plain" "$output_dir/checks" "$output_dir/smtp_plain" "$output_dir/smtp_checks" "$output_dir/starttls"; chmod 777 "$output_dir"/*
run() { # run <report> <outdir>
  docker run --rm --network "$network" -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/app" -v "$PWD/tests/regression/config:/app/config:ro" \
    -v "$PWD/$output_dir/$2:/out" -w /app -e PYTHONPATH=/app "$regression_image" python tls_scan.py --config config/config_checks.yaml --report "$1" >/dev/null 2>&1
}
run lab_plain plain
run lab_checks checks
run smtp_plain smtp_plain
run smtp_checks smtp_checks
run starttls_checks starttls
python3 - <<'PY'
import os, pathlib, re, sys
root = pathlib.Path(os.environ["REGRESSION_OUT"])
def read(kind, name, rel): return (root / kind / name / rel).read_text(errors="replace")
def norm(text, name):
    text = text.replace(name, "<NAME>")
    text = re.sub(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?", "<TS>", text)
    text = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<UUID>", text)
    text = re.sub(r"(tls-scan|orion)-pki-[a-z0-9_]+", "<PKI-TMP>", text)
    text = re.sub(r"(?i)(duration[^\n|]*?)\d+(\.\d+)?", r"\1<N>", text)
    # the identity check settles "Hostname validation" / "SAN validation" for the endpoints where it ran: the only intended difference
    text = re.sub(r"(Checks Not Tested \| )\d+", r"\1<N>", text)
    return re.sub(r"\d+ days?", "<N> days", text)
fail = False
def compare(kind_a, name_a, kind_b, name_b, label):
    global fail
    for rel in ("csv/{n}.csv", "csv/{n}_findings.csv", "cbom/{n}.cbom.json"):
        if label == "direct TLS" and rel.endswith("_findings.csv"):
            import csv
            def findings(kind, name):
                with (root / kind / name / "csv" / f"{name}_findings.csv").open(newline="", encoding="utf-8") as stream:
                    return list(csv.DictReader(stream))
            old_rows = findings(kind_a, name_a)
            new_rows = findings(kind_b, name_b)
            old_mismatch = [row for row in old_rows if row.get("Finding ID") == "CERTIFICATE_NAME_MISMATCH"]
            new_mismatch = [row for row in new_rows if row.get("Finding ID") == "CERTIFICATE_NAME_MISMATCH"]
            old_core = [row for row in old_rows if row.get("Finding ID") != "CERTIFICATE_NAME_MISMATCH"]
            new_core = [row for row in new_rows if row.get("Finding ID") != "CERTIFICATE_NAME_MISMATCH"]
            ports = set(re.findall(r":(\\d+)/tcp", new_mismatch[0].get("Affected Endpoints", ""))) if len(new_mismatch) == 1 else set()
            expected_identity = (
                not old_mismatch and len(new_mismatch) == 1
                and new_mismatch[0].get("Severity") == "high"
                and new_mismatch[0].get("Status") == "KO"
                and ports == {"8444", "8452"}
            )
            core_same = old_core == new_core
            print(("identical: " if core_same else "DIFFERENT: ") + label + " historical findings CSV")
            print(("expected PKI mismatch: " if expected_identity else "unexpected PKI mismatch: ") + "CERTIFICATE_NAME_MISMATCH on ports 8444 and 8452")
            fail |= not core_same or not expected_identity
            continue
        a, b = norm(read(kind_a, name_a, rel.format(n=name_a)), name_a), norm(read(kind_b, name_b, rel.format(n=name_b)), name_b)
        print(("identical: " if a == b else "DIFFERENT: ") + label + " " + rel); fail |= a != b
def section_of(markdown):
    return re.search(r"\n## Complementary TLS Checks\n.*?(?=\n## |\Z)", markdown, re.S)
compare("plain", "lab_plain", "checks", "lab_checks", "direct TLS")
compare("smtp_plain", "smtp_plain", "smtp_checks", "smtp_checks", "SMTP")
for plain_kind, plain, checks_kind, checked, label in (("plain", "lab_plain", "checks", "lab_checks", "direct TLS"), ("smtp_plain", "smtp_plain", "smtp_checks", "smtp_checks", "SMTP")):
    md_plain = norm(read(plain_kind, plain, f"markdown/{plain}.md"), plain)
    md_checks = norm(read(checks_kind, checked, f"markdown/{checked}.md"), checked)
    section = section_of(md_checks)
    stripped = md_checks.replace(section.group(0), "", 1) if section else md_checks
    if label == "direct TLS":
        identity_finding = "### Certificate Name Mismatch" in stripped and "CERTIFICATE_NAME_MISMATCH" in stripped
        no_old_identity = "CERTIFICATE_NAME_MISMATCH" not in md_plain
        print("direct TLS markdown includes only the expected PKI mismatch finding:", identity_finding and no_old_identity)
        fail |= not identity_finding or not no_old_identity
    else:
        print(("identical: " if stripped == md_plain else "DIFFERENT: ") + label + " markdown without the new section"); fail |= stripped != md_plain
    print(label + " markdown has the section:", bool(section)); fail |= not section
    html = read(checks_kind, checked, f"html/{checked}.html")
    has = 'report-chapter" id="tlschecks"' in html
    plain_html = read(plain_kind, plain, f"html/{plain}.html")
    plain_has = 'report-chapter" id="tlschecks"' in plain_html
    print(label + " html has the section:", has, "| plain html has none:", not plain_has)
    fail |= not has or plain_has
    if label == "direct TLS":
        html_identity = "CERTIFICATE_NAME_MISMATCH" in html
        print("direct TLS HTML includes the expected PKI mismatch finding:", html_identity)
        fail |= not html_identity
    if section and label == "direct TLS":
        print("\n".join(l[:200] for l in section.group(0).splitlines()[:60]))
starttls = section_of(read("starttls", "starttls_checks", "markdown/starttls_checks.md"))
text = starttls.group(0) if starttls else ""
for check in ("starttls_imap", "starttls_pop3", "starttls_ldap", "starttls_ftp", "starttls_postgres", "starttls_xmpp"):
    label = {"starttls_imap": "IMAP STARTTLS", "starttls_pop3": "POP3 STLS", "starttls_ldap": "LDAP StartTLS", "starttls_ftp": "FTP AUTH TLS", "starttls_postgres": "PostgreSQL SSLRequest", "starttls_xmpp": "XMPP STARTTLS", "starttls_xmpp_server": "XMPP server-to-server STARTTLS"}[check]
    ok = bool(re.search(r"\|[^\n]*" + re.escape(label) + r"[^\n]*\| PASS \|", text))
    print(("STARTTLS ok: " if ok else "STARTTLS MISSING: ") + label); fail |= not ok
sys.exit(1 if fail else 0)
PY
