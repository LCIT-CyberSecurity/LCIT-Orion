# Results API (V1, read-only)

A JSON API to consult scan results, documented in **Swagger UI** at `https://<server>:<port>/swagger` (the trailing-slash form works too).

- **Authentication**: the Orion session. Sign in to the WebUI in the same browser, then open `/swagger`; *Try it out* sends your session cookie. This API is for in-browser use; for scripts and tools with a personal API key see the [external API](../integrations/external-api.md) (`/api/v1`). Without a session, `/swagger`, its OpenAPI document (`/swagger/openapi.json`) and every `/api/results` route answer `401`.
- **Roles**: AUDITOR, USER, OPERATOR and ADMIN can list and read scans, endpoints, findings and reports. Comparison needs USER or higher (as in the WebUI). Rights are those of the internal API; nothing is widened.
- **Read-only**: only `GET`. The Swagger document describes `/api/results` only; launch, cancel, delete and administration operations stay internal to the WebUI and are not documented.
- **Swagger UI is served locally** (no CDN) under a strict Content-Security-Policy.

| Endpoint | Purpose |
|---|---|
| `GET /api/results` | List scans (filters: `status`, `definition_id`, `si`, `tag`, `mine`, `requested_by`, `started_after/before`, `finished_after/before`; `limit` 1-200, `offset`) |
| `GET /api/results/{run_id}` | Scan detail: summary, profile, policy versions, errors, checks not performed, reports |
| `GET /api/results/{run_id}/endpoints` | TLS endpoints: versions, cipher suites, grade, compliance, certificate (filters: `compliance_status`, `severity`, `q`) |
| `GET /api/results/{run_id}/findings` | Findings with evidence and remediation (filters: `severity`, `category`, `status`, `endpoint_id`) |
| `GET /api/results/{run_id}/compare?with_run=` | New / fixed / persistent / not retested findings, endpoint changes |
| `GET /api/results/{run_id}/reports` | Available reports with their recorded SHA-256 |
| `GET /api/results/{run_id}/reports/{format}` | Download (`html`, `md`, `csv`, `findings_csv`, `cbom`, `metadata`); SHA-256 verified, HTML sandboxed |

The authenticated WebUI endpoint `GET /api/certificate-inventory` provides a cross-run view of leaf certificate metadata already stored on completed or partial scans. It supports `q`, `validity=expired|7|30|90`, `mine`, `si`, and bounded `limit`/`offset` pagination. Fingerprints are used to group observations; certificates without fingerprints stay separate. Each returned certificate includes its source endpoints and runs. The endpoint never returns PEM or private key material, and reports when its bounded source window was truncated.

The authenticated WebUI endpoint `GET /api/crypto-posture` also accepts `result=compliant|non_compliant|indeterminate`, optionally with `protocol=tls|ssh|ipsec`. It filters by each protocol's persisted verdict; `indeterminate` TLS rows include only missing, `error`, or `not_tested` compliance states, and no score is shared across protocols.

The authenticated `GET /api/finding-worklist` groups persisted finding observations across the latest 500 accessible completed or partial runs by finding ID, category, and affected endpoint. It supports bounded pagination, text, severity, category, status, `mine`, and SI filters. Each group retains source run links and the individual observed status, evidence, and remediation (bounded to 50 sources and 2,000/1,000 characters respectively). Severity filters apply to the aggregate maximum severity while occurrence counts retain all source observations. The API never infers resolution from a missing observation; inspect source runs to assess the underlying records. `source_truncated` indicates when the bounded run/source window was exceeded.

The WebUI **Findings** worklist is a read-only view over this endpoint. It exposes the recorded status and source evidence/recommendation, links to the originating run, and does not add assignment, acknowledgement, or resolution state. Values are rendered as text and remain scoped by the API's auditor RBAC.

Inventory filters can be saved in the current browser under an account-specific key. Versioned storage is validated on read and is limited to 20 named views (80-character names). Views contain only existing inventory tab, tag, information-system, ownership, and DNS-provenance filters; free-text search, session data, credentials, and tokens are not stored. Clearing browser storage removes these local-only views.

`GET /api/consolidated-report?run_ids=<uuid>&run_ids=<uuid>&format=json|csv` exports observations for 1–50 explicitly selected runs. Every run is authorized through the normal auditor result scope; inaccessible selections return the same not-found response. Pages are capped at 1,000 rows and offset 9,000. The response retains run status, time and identity per observation, exposes truncation, and does not synthesize a current state across runs. Endpoint TLS rows and finding rows are capped at 5,000 each. CSV cells are protected against spreadsheet formulas; evidence/recommendation text is length-bounded, and certificate PEM/key material is excluded.

Dashboard PKI coverage uses the same latest completed/partial run per accessible scan definition as the existing posture summary (up to 200 source runs). Its denominator is distinct TLS endpoint rows in that basis. It counts certificate metadata observed versus not observed in the source row and separately reports recorded public/private/untrusted/not-tested/error trust classifications; missing classification is not trusted. Partial and over-30-day basis runs are shown separately, with the oldest/latest observation times and links to examples. SSH endpoints are outside this TLS denominator, and no live state is inferred.

The **Crypto posture** view expands persisted configuration fields for each run: TLS supported versions/cipher suites and recorded certificate key/signature properties; SSH advertised algorithm categories, host-key algorithm names and fingerprints; IPsec/IKE version, exchange and proposal. Fields are bounded and secret-like keys are removed from nested SSH metadata. The view labels them as source observations: supported/advertised does not prove negotiation, and missing values are shown as not recorded rather than inferred absent.

Data semantics: values are those collected by the engine. Anything not collected is `null` (for instance the certificate start of validity, which the engine does not store, or `summary` on a scan that has no results). A finding on an endpoint that was not tested again is `not_retested`, never `fixed`.

Notes: the internal `/api/docs` and `/api/openapi.json` are no longer published; `/swagger` is the only API documentation. Behind Nginx, `/swagger` is proxied to the API (see `ops/docker/nginx/default.conf`).

Endpoints also expose `tls_checks` (complementary TLS checks, empty when the profile did not enable any), separate from the grade and
the findings: see [Complementary TLS checks](tls-checks.md).
