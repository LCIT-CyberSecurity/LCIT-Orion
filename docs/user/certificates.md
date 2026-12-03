# Certificate expiry queue

The **Certificates** page groups certificate observations by fingerprint and defaults to certificates expired or expiring within 30 days. Choose expired, 7, 30, or 90 days, or all observed certificates. Search matches the recorded subject, issuer, or fingerprint. Each listed observation links to its source scan; repeated observations remain available under the certificate.

The queue reuses persisted scan results and does not trigger a scan or create a second notification channel. Trust status is shown only when the source run recorded it. Missing validity or trust evidence remains unknown. Certificates without a recorded fingerprint are kept separate rather than merged.

Expand **PKI evidence** to see the recorded leaf subject, issuer, chain-validation status, trust stores and trusted anchor. Orion does not reconstruct missing intermediates from subject/issuer names; a partial path is not represented as a validated chain. Store validation error details are omitted from this aggregate view.

The source query is deliberately bounded to the 500 newest completed or partial runs and 10,000 endpoint observations. The API returns a truncation flag when the limit is reached; older evidence can be opened from individual source scans. The endpoint is session-authenticated, uses the same visibility filter as scan results, and returns metadata only, never PEM or private keys.
