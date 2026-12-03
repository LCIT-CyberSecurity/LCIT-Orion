# Inventory performance check

## Reproduction

Run the bounded benchmark in the isolated Docker test project (the project has no published ports and its database
uses a disposable tmpfs):

```bash
ops/dev/test-stack.sh -s tests/backend/test_inventory_performance.py
```

The test inserts 5,000 synthetic targets and 5,000 synthetic service observations into one completed run. It measures
the existing service projection with SQLAlchemy query counting and Python `tracemalloc`, then measures the authenticated
HTTP endpoint. It verifies a 50-row page, the existing 1,000-observation response cap, bounded memory and time, and
removes the fixture rows in `finally`. The test stack itself removes only its isolated `orion-test` resources.

## Results on VM-Integrations

Environment: repository test stack, PostgreSQL 16 container, 5,000 synthetic assets/observations, page size 50.
Two runs against the same implementation produced:

| Run | Projection time (tracemalloc enabled) | API response | SQL statements | Python peak allocation |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 5.8836 s | 0.9497 s | 10 | 18.42 MiB |
| Repeat after review | 5.8984 s | 0.9101 s | 10 | 18.41 MiB |
| Combined backend validation | 8.0219 s | 1.3185 s | 10 | 18.41 MiB |

Both returned 50 rows from the 1,000-row capped service projection and signaled truncation. The measured SQL path has
10 statements for the full projection, with no per-row query growth. Projection time includes `tracemalloc` overhead;
the API timing does not. Memory excludes PostgreSQL and API-worker processes. Stack startup and image builds are excluded.
The third sample ran alongside the other inventory/API/security tests and shows the effect of test-run load. No production
code optimization was indicated or applied, so these post-profile runs validate the bounded implementation rather than
claiming a before/after speedup.

## Decision and limits

The repeated measurements are stable at this synthetic volume and show no N+1 query pattern or unbounded response.
The existing catalog caps assets, source runs, source observations, observations per asset, and response observations.
No additional index or schema change is justified by these measurements; service values live in JSON and portable
filtering on those values would require a separate data-model decision. Keep this benchmark when changing the inventory
projection or its filters. Larger production-like distributions, concurrency and PostgreSQL query plans remain outside
this isolated benchmark.
