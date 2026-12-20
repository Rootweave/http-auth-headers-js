# Changelog

All notable changes to this project are documented here. The project follows
[Semantic Versioning](https://semver.org/).

## 0.1.0 - 2026-12-20

First release, a port of the Python package http-auth-headers 0.1.1.

- `parseChallenges()`, `parseCredentials()`, `parseAuthParams()`,
  `findChallenge()`: RFC 9110 section 11 parsing, strict by default, with a
  documented lenient mode.
- `buildChallenge()`, `buildChallenges()`, `buildCredentials()`.
- `encodeBasic()`, `decodeBasic()` (RFC 7617).
- Passes all 32 cases of the greenbytes httpauth test suite.
