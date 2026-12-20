# Changelog

All notable changes to this project are documented here. The project follows
[Semantic Versioning](https://semver.org/).

## 0.1.2 - 2026-12-20

Same code as 0.1.1, which was never published: the release workflow's publish
step passed the tarball as `dist/<file>.tgz`, which npm 12 reads as a GitHub
shorthand. The step now passes `./dist/<file>.tgz`.

## 0.1.1 - 2026-12-20 (not published)

Same fixes as the Python package 0.1.2, from an independent review:

- Lenient mode threw for an unterminated quoted string ending in a backslash
  (`Basic realm="x\`); the backslash is now kept.
- Strict mode accepted a tab between the scheme and its parameters; RFC 9110
  allows only spaces there. Lenient mode still accepts the tab.
- `parseCredentials()` accepted list commas around the credentials
  (`, Basic abc,`) in strict mode; Authorization holds a single value.

And from a second review of this package:

- Lenient parsing took quadratic time for long runs of spaces inside an
  unquoted value; it is linear now.
- `encodeBasic()` accepted a surrogate pair split between user-id and
  password and produced corrupted credentials; it now throws.
- `decodeBasic()` dropped a leading U+FEFF from the user-id; it is kept.
- `get()` and `findChallenge()` folded non-ASCII characters (the Kelvin sign
  matched `k`); case-insensitivity is now ASCII-only, as in RFC 9110.
- Builders and `encodeBasic()` throw `TypeError` for arguments of the wrong
  type (a `Map` or a string as `params` used to be misread).
- Documented that `String(challenge)` throws for non-ASCII values.

## 0.1.0 - 2026-12-20

First release, a port of the Python package http-auth-headers 0.1.1.

- `parseChallenges()`, `parseCredentials()`, `parseAuthParams()`,
  `findChallenge()`: RFC 9110 section 11 parsing, strict by default, with a
  documented lenient mode.
- `buildChallenge()`, `buildChallenges()`, `buildCredentials()`.
- `encodeBasic()`, `decodeBasic()` (RFC 7617).
- Passes all 32 cases of the greenbytes httpauth test suite.
