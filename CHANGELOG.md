# Changelog

All notable changes to this project are documented here. The project follows
[Semantic Versioning](https://semver.org/).

## 0.1.1 - 2026-12-20

Same fixes as the Python package 0.1.2, from an independent review:

- Lenient mode threw for an unterminated quoted string ending in a backslash
  (`Basic realm="x\`); the backslash is now kept.
- Strict mode accepted a tab between the scheme and its parameters; RFC 9110
  allows only spaces there. Lenient mode still accepts the tab.
- `parseCredentials()` accepted list commas around the credentials
  (`, Basic abc,`) in strict mode; Authorization holds a single value.

## 0.1.0 - 2026-12-20

First release, a port of the Python package http-auth-headers 0.1.1.

- `parseChallenges()`, `parseCredentials()`, `parseAuthParams()`,
  `findChallenge()`: RFC 9110 section 11 parsing, strict by default, with a
  documented lenient mode.
- `buildChallenge()`, `buildChallenges()`, `buildCredentials()`.
- `encodeBasic()`, `decodeBasic()` (RFC 7617).
- Passes all 32 cases of the greenbytes httpauth test suite.
