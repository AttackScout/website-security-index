# Changelog

All notable changes to the method and the code are documented in this file.
Daily data updates are not listed.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Daily measurement of a fixed panel of the 1,000 most popular domains (Tranco): DMARC, SPF, HTTPS, HSTS, CSP, TLS 1.3 and `security.txt`.
- Light requests only: two DNS TXT lookups and at most five `HEAD` requests per domain.
- Aggregates only: history in `data/history.csv`, chart in `chart.svg`, table in the README.

[Unreleased]: https://github.com/AttackScout/website-security-index/commits/main
