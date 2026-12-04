#!/usr/bin/env bash
# Compare the baseline engine (tree in .regression-base, e.g. `git archive <commit> tls_scanner tls_scan.py`) with
# the current one on the lab, using the same YAML configuration; every exported artefact must be identical once
# timestamps / ids / temp-dir names are normalised. Needs Docker. Run from the repository root.
set -euo pipefail
run_id="$(openssl rand -hex 16)"
regression_image="orion-regression-$run_id"
lab_image="orion-lab-$run_id"
network="orion-regress-$run_id"
lab_container="regress-lab-$run_id"
output_dir=".regression-out-$run_id"
export REGRESSION_OUT="$output_dir"
cleanup() {
  local exit_code=$?
  trap - EXIT
  docker rm -f "$lab_container" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  docker image rm "$regression_image" "$lab_image" >/dev/null 2>&1 || true
  rm -rf -- "$output_dir"
  exit "$exit_code"
}
trap cleanup EXIT
docker build -q -t "$regression_image" -f ops/docker/backend.Dockerfile --build-arg WITH_DEV=true . >/dev/null
docker build -q -t "$lab_image" -f tests/lab/lab-tls.Dockerfile . >/dev/null
docker network create "$network" >/dev/null
docker run -d --rm --name "$lab_container" --network "$network" --network-alias lab-tls "$lab_image" >/dev/null
sleep 4
mkdir -p "$output_dir/base" "$output_dir/new"; chmod 777 "$output_dir/base" "$output_dir/new"
run() { # run <tree> <outdir>
  docker run --rm --network "$network" -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD/$1:/app" -v "$PWD/tests/regression/config:/app/config:ro" \
    -v "$PWD/$output_dir/$2:/out" -w /app -e PYTHONPATH=/app "$regression_image" python tls_scan.py --config config/config.yaml --report lab_regression >/dev/null
}
run .regression-base base
run . new
python3 - <<'PY'
import json, os, pathlib, re, sys
out = pathlib.Path(os.environ["REGRESSION_OUT"])
def norm(text):
    text = re.sub(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?", "<TS>", text)
    text = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<UUID>", text)
    text = re.sub(r"\d{4}-\d\d-\d\d-\d{6}", "<STAMP>", text)
    text = re.sub(r"(tls-scan|orion)-pki-[a-z0-9_]+", "<PKI-TMP>", text)
    text = re.sub(r"(?i)(duration[^\n|]*?)\d+(\.\d+)?", r"\1<N>", text)
    text = re.sub(r"\d+ days?", "<N> days", text)
    return text
# Orion rebranding (LST-29): the product name in the reports is the only intended difference with an older baseline;
# it is applied to the baseline text so that every other byte must still match.
REBRANDING = (("TLS Scan Dashboard", "Orion TLS Dashboard"), ("TLS Scan Public Web PKI", "Orion Public Web PKI"),
              ("bundled with TLS Scan.", "bundled with Orion."), ('aria-hidden="true">TS</div>', 'aria-hidden="true">O</div>'),
              ("Trust. Visibility. Stronger TLS.", "Discover. Map. Secure."), ("TLS Scan by LCIT", "Orion by LCIT"),
              ("| TLS Scan |", "| Orion |"), ("<strong>TLS Scan</strong>", "<strong>Orion</strong>"))
def rebrand(text):
    for old, new in REBRANDING:
        text = text.replace(old, new)
    return text
def files(root):
    return {str(p.relative_to(root)): p for p in sorted(root.rglob("*")) if p.is_file() and "assets" not in p.parts}
base, new = files(out / "base"), files(out / "new")
fail = False
def names(d):
    return {re.sub(r"\d{4}-\d\d-\d\d-\d{6}", "<STAMP>", k) for k in d}
if names(base) != names(new):
    print("FILE SET DIFFERS:", names(base) ^ names(new)); fail = True
by_norm = lambda d: {re.sub(r"\d{4}-\d\d-\d\d-\d{6}", "<STAMP>", k): v for k, v in d.items()}
b, n = by_norm(base), by_norm(new)
for k in sorted(set(b) & set(n)):
    x, y = norm(rebrand(b[k].read_text(errors="replace"))), norm(n[k].read_text(errors="replace"))
    if x != y:
        import difflib
        print("DIFF in", k); print("\n".join(l[:240] for l in list(difflib.unified_diff(x.splitlines(), y.splitlines(), lineterm="", n=0))[:12])); fail = True
    else:
        print("identical:", k)
print("assets copied:", sorted({str(p.relative_to(out/'new')) for p in (out/'new').rglob('assets/**/*') if p.is_file()}) == sorted({str(p.relative_to(out/'base')) for p in (out/'base').rglob('assets/**/*') if p.is_file()}))
sys.exit(1 if fail else 0)
PY
