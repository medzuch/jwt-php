# Medzuch JWT

[![CI](https://github.com/medzuch/jwt-php/actions/workflows/ci.yml/badge.svg)](https://github.com/medzuch/jwt-php/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PHP Version](https://img.shields.io/badge/php-8.3%20%7C%208.4%20%7C%208.5-blue)](https://www.php.net/releases/8.3/)

A standalone, modern JWT library for PHP 8.3, 8.4 and 8.5, built strictly to:

- **RFC 7519** — JSON Web Token
- **RFC 7515 / 7516 / 7517 / 7518** — JWS, JWE, JWK, JWA (underlying JOSE)
- **RFC 7797** — JWS Unencoded Payload Option (supported at the JWS layer; refused at the JWT layer per RFC 7519's update)
- **RFC 8725** — JWT Best Current Practices (BCP 225)

Framework-agnostic by design. Symfony integration lives in the separate
[`medzuch/jwt-bundle`](https://github.com/medzuch/jwt-bundle) package (in design; this library
also drops into a custom Symfony authenticator directly — see the [cookbook](docs/13-cookbook.md#6-the-core-library-inside-a-symfony-authenticator)).

## Status

**Stable — the public API is frozen as of v1.0.0.** From 1.0.0 the library
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) strictly: no
incompatible changes to the documented public surface within the 1.x line. What
is and isn't covered is spelled out in
[docs/04 — Public API Surface › Stability promise](docs/04-api-surface.md#stability-promise) —
in short, everything that document lists (and everything reachable from it not
marked `@internal`). Runs on **PHP 8.3, 8.4 and 8.5**; all three are covered by CI.

## Why another JWT library?

Most PHP JWT libraries predate **RFC 8725** and still encourage `alg`-driven verification — the
root cause of the algorithm-confusion attacks the BCP exists to stop. This library:

- Refuses `alg:none` and algorithm switching by construction (caller declares an allowlist).
- Binds every key to its algorithm (one key, one purpose — BCP §3.1).
- Treats `b64:false` as forbidden in JWTs (RFC 7519, updated by 7797).
- Separates JWS, JWT, and Profile layers so that an application-level "access token" is a single
  type with a single validator, not a permissive bag of claims.
- Ships with explicit typing (`typ` enforcement, `application/<x>+jwt`).
- Refuses unsafe defaults: no `jku`/`x5u` fetching, no compression in JWE, no password-as-HMAC-key.

See **[docs/](docs/)** for the full design, threat model, and per-RFC compliance notes.

## Quickstart (Docker)

```bash
make build                    # build the PHP 8.3 dev image (one-time, ~30s)
make up                       # start the container
make install                  # composer install
make test                     # run the suite
make qa                       # CS + PHPStan level 9 + tests
make qa-85                    # the same gate on PHP 8.5 (second container)
make qa-84                    # ...and on PHP 8.4 (third container)
```

The default dev image is the *floor* of the supported window (8.3), because that
is the version a change breaks by accident; `make qa-85` covers the ceiling and
`make qa-84` the minor in between.

Or without Docker, assuming PHP 8.3, 8.4 or 8.5 with `ext-sodium`, `ext-openssl`, `ext-mbstring`:

```bash
composer install
composer qa
```

## Documentation

- [01 — Architecture](docs/01-architecture.md)
- [02 — Threat Model](docs/02-threat-model.md)
- [03 — RFC Compliance Matrix](docs/03-rfc-compliance.md)
- [04 — Public API Surface](docs/04-api-surface.md)
- [05 — Phased Roadmap](docs/05-phased-roadmap.md)
- [06 — Development Environment](docs/06-development-environment.md)
- [07 — Testing Strategy](docs/07-testing-strategy.md)
- [08 — Coding Standards](docs/08-coding-standards.md)
- [09 — Symfony Bundle Plan](docs/09-symfony-bundle-plan.md)
- [10 — Security Policy](docs/10-security-policy.md)
- [11 — Glossary](docs/11-glossary.md)
- [12 — Decisions](docs/12-decisions.md)
- [13 — Cookbook](docs/13-cookbook.md)
- [14 — Performance](docs/14-performance.md)
- [15 — Sender-constrained tokens](docs/15-sender-constraining-plan.md) — proposal, not adopted

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/08-coding-standards.md](docs/08-coding-standards.md).

## Security

Security issues: **do not open a public issue**. See [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
