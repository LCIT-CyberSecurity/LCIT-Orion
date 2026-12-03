# Remote probe exposure architecture (LST-44)

Status: proposal and partial integration. This document describes the target UX and the smallest extension of Orion's existing scan, inventory, map and report surfaces. Real two-zone acceptance remains gated on a usable LST-40 probe environment.

## Product boundaries

- A probe result is an observation from one probe, zone, target, time and run. It is not a topology edge.
- Preserve source evidence and the existing cryptographic grade. Reachability and cryptographic quality are separate dimensions.
- A timeout, filtered response, offline probe, partial run or untested protocol never means that a service is absent.
- Reuse the current inventory, host detail, NetworkMap and report flow. Do not add a primary navigation entry or a second scan engine.
- This PR adds remote observations to the existing host detail returned to NetworkMap. It does not claim complete time comparison, authenticated multi-zone UX or a complete report matrix.

## Existing data and aggregation

Use stored `RemoteProbeTask`, `RemoteProbeEvent`, and `ScanRun` evidence. Keep event payloads as the source record. The display row is a projection with:

| Field | Meaning |
| --- | --- |
| target, protocol, port, engine | Exact requested target and measured service/protocol |
| probe, zone | Observation origin; retain both even when multiple probes share a zone |
| state, limitation | Observed/closed/filtered/timeout/error/not-tested/unknown with a human-readable caveat |
| observed_at, run | Evidence age and linkable execution identity |
| DNS/address metadata | Preserve per-observation IPv4/IPv6 and resolution when present; never merge conflicting answers |

Aggregation must scope tasks to the requested inventory value and the task's requested targets. Do not attach an event to a target solely because DNS or an IP happens to match. For repeated runs, retain enough evidence to compare the latest result to its prior observation; do not overwrite raw task events. Cap page size and task lookback, and order deterministically.

## Text wireframes

### 1. Exposure matrix (existing scan results/report area)

```
Target / service       Internet · Probe A       DMZ · Probe B       LAN · Probe C
app.example.test:443   Observed · 2 min ago     Timeout · 1 min ago Unknown · not tested
TLS grade              A (same scan/profile)   A (same scan/profile) —
Change                 —                       Reachability differs; crypto grade unchanged
```

Rows are grouped by target and service. Each cell opens the underlying observation and run. State has a text label and icon; color is supplementary. Filters use existing SI/group/target controls plus probe, zone, protocol and time range. Default sort is oldest stale evidence first, then target.

### 2. Existing host detail

```
Host: app.example.test                    Last central scan: 10:20
Remote observations
Probe A · Internet   TCP/TLS 443   Observed   10:19   [view run]
Probe B · DMZ         TCP/TLS 443   Timeout    10:18   no conclusion about absence
```

Keep the remote section visible when no central TLS scan exists. Preserve the current host panel and back/close behavior. The current PR adds this section to NetworkMap host detail.

### 3. Existing NetworkMap and report

```
[Existing systems / zones / hosts map]       [Selected host detail]
  No probe observation creates a link.         Remote observations: 2
                                                Probe · zone · state · age
                                                Limitation / run link
```

Reports add an exposure-by-zone summary and a detailed evidence table using existing report formats. Every exported row includes run/probe/zone/time and limitation. Exported summaries must show unknown/partial counts separately from closed counts.

## Interaction, accessibility and RBAC

- Use existing shadcn/Radix controls, table patterns and TanStack data handling; do not add dependencies.
- Reuse existing route authorization and target/SI visibility filters before aggregating observations. Never rely on client-side filtering to enforce RBAC.
- Keyboard navigation must reach filters, cells, run links and the existing detail panel close control. State and freshness must be available as text, not color alone.
- Show a stale label derived from the observation time and an explicit threshold supplied by the product owner; do not invent a default threshold.
- Keep sorting, filtering and pagination deterministic. Empty, offline, partial and untested states each get distinct explanatory text.

## Acceptance and validation plan

1. After LST-40 supplies two probes in separate zones, create one authorized target and run the same profile from both probes; verify both raw observations remain traceable.
2. Verify the matrix, host panel, NetworkMap and report show both observations with correct zone, timestamp, DNS/address family and limitation.
3. Repeat with one probe offline, one timeout and one not-tested protocol; verify none render as closed or absent.
4. Verify a later run shows a change over time without changing the crypto grade when the crypto parameters are unchanged.
5. Verify user/operator/admin visibility and that unauthorized targets do not leak through counts, rows or exports.
6. Run backend API/report tests, frontend interaction/i18n/build tests and the isolated Orion Docker integration suite. Record skipped jobs separately.

## Decisions still needed

- Product owner defines the freshness threshold and whether the default comparison period is 24 hours, 7 days or user-selected.
- Product owner confirms the compact matrix's primary grouping when a target has multiple protocols and ports.
- Real two-zone, RBAC and report acceptance remains NOT RUN until the LST-40 environment can produce real probe observations.
