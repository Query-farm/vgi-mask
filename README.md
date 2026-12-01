<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">Format-Preserving Encryption, Tokenization & Redaction in DuckDB</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-mask/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-mask/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-mask/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-mask?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/mask/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-mask</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker that brings **format-preserving encryption**,
**deterministic tokenization**, and **partial redaction** of sensitive values to
DuckDB over Apache Arrow. The output **keeps the input's format**, so masked data
still looks like the real thing — a card number stays a Luhn-valid 16-digit
number, an SSN stays SSN-shaped, an email keeps its `@domain`.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/mask/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'mask' AS mask (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-mask'
);

-- Build a masked view of a customer table in one query: a joinable token
-- for the email (mask_token), display-safe email and card hints
-- (mask_redact), and a reversibly encrypted, still SSN-shaped SSN
-- (mask_fpe).
SELECT c.id, mask.main.mask_token(c.email, 'my-secret-key') AS customer_key,
  mask.main.mask_redact(c.email, 'email') AS email_display,
  mask.main.mask_redact(c.card, 'last4') AS card_display,
  mask.main.mask_fpe(c.ssn, 'ssn', 'my-secret-key') AS ssn_protected
FROM (
  VALUES (1, 'alice@example.com', '4012888888881881', '123-45-6789'),
  (2, 'bob@example.org', '5555555555554444', '987-65-4321')
) AS c(id, email, card, ssn)
ORDER BY c.id;

-- Format-preserving encrypt a credit-card number into another Luhn-valid
-- 16-digit card.
SELECT mask.main.mask_fpe('4012888888881881', 'card', 'my-secret-key');

-- Round-trip an SSN: mask_unfpe reverses mask_fpe under the same key and
-- profile.
SELECT mask.main.mask_unfpe(
  mask.main.mask_fpe('123-45-6789', 'ssn', 'k'),
  'ssn',
  'k'
);
```

## Documentation

- **[Orchard: Format-Preserving Encryption, Tokenization & Redaction](https://query.farm/products/orchard/connectors/mask/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/mask/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## Development

```sh
make test       # cargo unit/integration tests + SQL E2E
make test-unit  # cargo test --workspace
make test-sql   # build release worker + DuckDB sqllogictest suite (haybarn-unittest)
make lint       # clippy (deny warnings) + rustfmt --check
make fmt        # rustfmt the workspace
```

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
