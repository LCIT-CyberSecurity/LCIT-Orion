# User guide (WebUI)

For optional QUIC / HTTP/3 scans and interpretation limits, see [QUIC / HTTP/3](quic-http3.md).
For optional ICMP and local-link host reachability observations, see [Host reachability observations](host-discovery.md).

## Roles (global, not per SI)
| Role | Can |
|---|---|
| AUDITOR | see dashboard, runs, reports; download reports; filter by SI / sub-SI / tag. Nothing else. |
| USER | + create/manage **own** targets, groups, definitions, schedules; launch and cancel own scans; compare runs; consult policies/profiles |
| OPERATOR | + see/cancel/delete every scan, edit any definition/target/schedule, manage policies, profiles, report templates, SI and tags, see failed runs |
| ADMIN | + users and roles, settings (retention, SMTP), audit log, diagnostics |

Everyone signed in can read shared results; only an object's owner (or an operator) can modify it.

## Typical flow
1. **Targets** → *New target*: FQDN, IP or CIDR, optional ports (`443,8443,9000-9010`), description,
   tags, SI/sub-SI. Importing: one `value;ports;description` per line. A target exists once and can be used by any
   number of definitions and groups. SI, sub-SI and tags only help you organise and filter.
   The target catalog searches after a short pause, applies its filters on the server, and shows a stable page at a time.
   The result count reflects all matching targets; clearing filters restores the full catalog. Filtering is read-only and
   never starts a scan or edits a target. Export preserves the historical text format by default; CSV and JSON are also
   available. Export uses the active filters across all pages. CSV is UTF-8/RFC 4180 and prefixes spreadsheet formula
   cells with an apostrophe; JSON represents missing DNS provenance as `null`. Export files can contain internal target
   names, descriptions and DNS metadata, so store and share them according to your data-handling rules.
   The **Observed services** tab lists bounded, paginated TCP/UDP service observations already persisted by scans,
   with asset, port, product/version, state, source and observation time. Explicit target and source-run identifiers
   link to their existing target and scan views; rows without those identifiers remain unlinked. Filters do not start a scan; filtered or
   missing observations do not establish that a service is absent. A partial-source notice is shown when the
   underlying inventory observation cap is reached.
   Confidence is shown per observation. Expand **Conflicting properties** to compare recorded values with their
   source, method, time and confidence. Values attached through an ambiguous identity are flagged separately and
   are not combined into a conflict claim; an unknown confidence stays unknown.
   **Crypto posture** lists protocol-specific TLS, SSH and IPsec observations from existing runs. Each protocol keeps
   its own grade/verdict and status; the page does not calculate a combined score. A protocol disabled in a run is
   marked **not tested**, while an enabled protocol with no stored result is marked **no observation recorded**—neither
   label implies that a service is absent. The observed-result filter matches each protocol's own persisted verdict;
   it does not turn an indeterminate or untested state into compliance. Results link to their source scan and are bounded/paginated.
   CSV and JSON exports use the current text/protocol/port filters and are bounded to 1,000 observations. JSON includes
   the filter values and truncation state; CSV reports the total and truncation state in `X-Orion-Export-Total` and
   `X-Orion-Export-Truncated` headers. CSV formula-leading text is neutralized.
   Use the eye action on a target row for its technical details, aliases, groups, zones and bounded observations.
   Ambiguous identities, unknown confidence and incomplete evidence remain explicit; the dialog links to scan history
   for existing run evidence and does not merge records by address or expose target descriptions.
2. **Scans → Scans → New scan**: pick targets/groups, a *technical profile* (how to scan), one or more
   *policies* (what is acceptable; the latest published version is used), a report template, tags and SI. Optional
   mail-security checks are disabled by default; details and limits are described in [Mail security checks](mail-security.md).
3. **Run**. The run page shows the current phase (*port discovery*, *TLS analysis*, *evaluating compliance*,
   *generating reports*), elapsed time and — only when reliable — hosts processed. No fake percentage.
   The Scans page also has a compact activity panel, collapsed by default, that summarizes concurrent runs and
   recent persisted phase/target events. Open it to follow activity or link to a run; it refreshes with the existing
   run list and does not launch scans. When counters are not available, Orion says so instead of estimating progress.
4. **Cancel** your own scan any time: unstarted hosts are skipped and listed, results gathered so far are kept
   (*cancelled*, never counted as compliant).
5. **Scans → History**: search run names and recorded endpoints, then combine status, date, definition, tag,
   information system and ownership filters. Results are filtered and paginated by the server; the URL can be
   bookmarked or shared. Endpoint matches refer only to persisted observations, so no match does not establish
   that a target is absent. The run detail includes an observed-coverage table sourced only from that run’s immutable
   plan and persisted evidence; timeouts, silence, skipped checks and disabled controls are not compliance verdicts.
   Reports use the same search filters and add a format filter. Open an execution to review endpoints with grade/compliance/TLS versions/certificate,
   findings with evidence and remediation, errors, and *checks not performed* (never shown as compliant).
   Use the search field on the run page to find text across that run's central results; matching rows retain their
   complete evidence. The search stays in the browser and does not add a request or include remote probe results.
   **Scans → Reports** lists generated reports; open HTML or download the available formats (HTML / Markdown / CSV / CBOM).
6. **Compare with previous**: new / fixed / persistent findings, TLS version, cipher suite and certificate changes.

See [Certificate expiry queue](certificates.md) to review recent observed certificate expiry and open source scan evidence.
   A target that was not re-tested is listed as *not re-tested*, **never as fixed**. Warnings tell you when the
   scope, profile or policy versions differ.
7. **Schedules**: once, daily, weekly, monthly, or cron (≥ 5 min). Scheduled scans use the latest published policy
   versions. See next run, last result, and the history (including skipped occurrences and why).
   The scheduled task's name opens its **scan definition** (targets, profile, policies…) in the usual edit dialog; frequency,
   time zone and activation stay in *Schedules*. Its targets and groups, listed underneath, open their own record. A DNS
   discovery is configured in the schedule itself and has no other screen.

## Links between screens
Business references open the record they name instead of being plain text: a scheduled task or a definition name in
*Scans → Reports* opens the scan definition; a target or group opens it in *Targets*. A link only opens a record —
nothing is changed until you save — and the usual rights apply: a record you may not edit is shown read-only with a
message, and a deleted or inaccessible one is reported as such. Links can be bookmarked or shared
(`/scans?tab=scans&definition=…`, `/targets?target=…`, `/targets?group=…`); closing the dialog or the browser's Back
button returns to where you came from.

## Equivalent scans are shared
If someone already runs an identical scan (same effective targets/ports, profile, policy versions), your request
attaches to it — you will find the result in *My scans* and get the notification — without extra network load. You
gain no right to modify the other user's definitions or schedules. After it finishes, run again for fresh data.

## Complementary TLS checks
If the profile enables them, the scan detail page has a **Complementary TLS checks** table (identity of the certificate, OCSP
stapling, compression, renegotiation, TLS_FALLBACK_SCSV, Extended Master Secret, ECDHE/FFDHE groups). It is separate from the
findings: these results do not change the grade or the compliance status. `NOT_TESTED` / `INCONCLUSIVE` mean *unknown*, not
*passed*. See [Complementary TLS checks](tls-checks.md).

## Preferences
Language (FR/EN/DE; browser language by default, your choice wins and is stored on your profile), light/dark/system,
palette, e-mail notification events, local password change.

## What "no TLS service" means
A target with no TLS on the scanned ports yields a *completed* run with zero endpoints and an explicit notice. It
is neither an execution error nor a compliance result.

## API and MCP access

Two optional, **read-only** accesses let your own tools consult scan results with the rights of your account: the **external REST API** (`/api/v1`, for scripts and dashboards) and the **MCP server** (`/mcp`, for AI assistants that speak the Model Context Protocol). They never launch or change anything.

* **Is my account allowed?** Open *Preferences → API and MCP access*. For each service you see whether the administrator enabled it, whether **your account** is authorised, and the state of your key. If something is missing the page says so and the *Generate* button stays disabled: ask an administrator (*Administration → Users*). Being an administrator does not grant it automatically.
* **Create a key**: click *Generate a key*. The key is shown **once** in a dialog: click *Copy* and store it in your secret manager. It is valid 90 days; there is one key per service. *Regenerate* replaces it (the old one stops working at once); *Revoke* removes it.
* **Use it**: REST keys start with `orion_pat_`, MCP keys with `orion_mcp_`; they are not interchangeable.
  ```bash
  curl -H "Authorization: Bearer orion_pat_…" https://<server>:<port>/api/v1/scans?limit=5
  ```
  The interactive documentation is at `/api/v1/docs` (while the API is enabled). For MCP, add the server URL `https://<server>:<port>/mcp` and the header `Authorization: Bearer orion_mcp_…` in your MCP client; ask for example *"list the latest scans"* or *"which endpoints of scan <id> are non-compliant?"*.
* **What you can read**: scans, their TLS endpoints, findings, compliance statistics and (USER role or higher) comparisons, exactly as in the WebUI. Role changes apply immediately.
* **Usual messages**: `401 Authentication required` = missing, expired or revoked key, service disabled or account not authorised (generate a new key or ask an administrator); `403` = your role cannot do this (comparison needs USER); `404` = unknown scan; `429` = too many requests, wait a minute.

Details: [external API](../integrations/external-api.md) · [MCP server](../integrations/mcp.md). Targets can also be created from a DNS discovery (see below).

## DNS discovery (OPERATOR and ADMIN)

*Targets → DNS discovery*: enter a domain you are authorised to query and confirm it. Orion looks up the domain's name servers and asks each one, once, for a **zone transfer (AXFR)** of that domain. If a server accepts, the host names (A, AAAA, CNAME) are listed so you can tick the ones to add as targets (grouped under the domain name); an accepted transfer is also reported as a DNS weakness. Refusal is the normal, safe answer: then add names yourself or import a list. Nothing is guessed or brute-forced; loopback, link-local and multicast servers are never queried; each request is audited.

## Network exposure map

The **Scanning → Exposure map** explores information systems, explicitly associated network zones, topology records and real TLS scan results. Operators can organize zones and declare devices/links; scanner results are never fabricated and opening the map does not send traffic. See the [Network Exposure Map guide](network-map.md) for provenance, permissions and API details.

## Search observed services

In **Targets → Observed services**, combine the text search with TCP/UDP protocol, port, observed operating system, technology, observation state, and information-system filters. Results are read from stored observations and remain paginated with a fixed maximum page size. A partial-results notice is shown when source records exceed the bounded catalog window. An empty result only means that no matching observation is currently available; it does not prove that the service or technology is absent.

## Several targets at once

In **Targets → New target**, enter one IPv4 or IPv6 address, hostname or CIDR network per row. Use **Add a row** for up to 50 entries. Each entry becomes a separate target with the same label, ports, description, tags and SI selections. The form shows the result for each row. Correct failed rows and save again; successfully created rows are retained and skipped on retry. A CIDR stays a single network target. Saving creates no group or scan.


See also: [Exclusions](exclusions.md) (what a scan must never touch), [Trust authorities](trust-authorities.md), [DNS discovery](dns-discovery.md).
