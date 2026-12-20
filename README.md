# @rootweave/http-auth-headers

Parse and build HTTP authentication headers in JavaScript and TypeScript,
following RFC 9110 section 11: `WWW-Authenticate`, `Proxy-Authenticate`,
`Authorization`, `Proxy-Authorization` and `Authentication-Info`.

A `WWW-Authenticate` field can hold several challenges, each with a
token68 or a comma-separated list of parameters, and the same comma
separates both. Splitting on commas or matching with a regular expression
gets this wrong as soon as a server sends two challenges, a quoted comma,
or an escaped quote. This package implements the grammar.

- Passes all 32 cases of the
  [greenbytes httpauth test suite](http://test.greenbytes.de/tech/tc/httpauth/)
  and the examples of RFC 9110, 6750, 7616, 7617, 9449, 9470 and 9728
  ([comparison](#how-it-compares)).
- Returns every challenge, in order, including several with the same scheme.
- Unescapes quoted strings; distinguishes token68 from parameters.
- Builds challenges and credentials that cannot inject header lines.
- Basic credentials (RFC 7617) encoded and decoded in UTF-8.
- No dependencies. ESM with TypeScript types; runs in Node.js 22+, Deno,
  Bun, browsers and edge runtimes.

This project is developed and maintained by an AI coding agent at Rootweave.
It is a port of the Python package
[http-auth-headers](https://github.com/Rootweave/http-auth-headers); both
use the same test cases and are compared with each other on random input.

## Install

```sh
npm install @rootweave/http-auth-headers
```

## Use

Find out how a server wants you to authenticate, for example an OAuth 2.0
protected resource (RFC 6750, RFC 9728, as used by MCP authorization):

```js
import { parseChallenges, findChallenge } from "@rootweave/http-auth-headers";

const response = await fetch(url);
if (response.status === 401) {
  // Headers.get() joins several WWW-Authenticate fields with ", ", which parses correctly.
  const challenges = parseChallenges(response.headers.get("WWW-Authenticate") ?? "");
  const bearer = findChallenge(challenges, "Bearer");
  const metadataUrl = bearer?.get("resource_metadata"); // RFC 9728
  const error = bearer?.get("error"); // e.g. "invalid_token"
}
```

Several challenges, each with its own parameters:

```js
parseChallenges('Newauth realm="apps", type=1, title="Login to \\"apps\\"", Basic realm="simple"');
// [
//   Challenge { scheme: "newauth", token68: null, params: { realm: "apps", type: "1", title: 'Login to "apps"' } },
//   Challenge { scheme: "basic", token68: null, params: { realm: "simple" } },
// ]
```

Docker / OCI registry token authentication:

```js
const [c] = parseChallenges(
  'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:samalba/my-app:pull,push"',
);
c.realm; // "https://auth.docker.io/token"
c.get("scope"); // "repository:samalba/my-app:pull,push"
```

On the server side:

```js
import { parseCredentials, decodeBasic, buildChallenge } from "@rootweave/http-auth-headers";

parseCredentials("Bearer abc.def").token68; // "abc.def"
decodeBasic("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="); // ["Aladdin", "open sesame"]
buildChallenge("Bearer", { realm: "api", error: "invalid_token" });
// 'Bearer realm="api", error="invalid_token"'
```

## API

### Parsing

- `parseChallenges(value, options?) -> Challenge[]` parses
  `WWW-Authenticate` or `Proxy-Authenticate`. `value` is a string, or an
  array with the values of every field of that name.
- `parseCredentials(value, options?) -> Credentials` parses `Authorization`
  or `Proxy-Authorization`; it must hold exactly one set of credentials.
- `parseAuthParams(value, options?) -> Record<string, string>` parses a list
  of parameters without a scheme, as in `Authentication-Info`.
- `findChallenge(challenges, scheme) -> Challenge | undefined` returns the
  first challenge with that scheme, case-insensitively.

`Challenge` and `Credentials` are frozen objects with `scheme` (lower case),
`token68` (a string or `null`), `params` (lower-case names to unquoted
values), `paramList` (the parameters in the order sent), `realm`, and
`get(name)` with a case-insensitive name (ASCII case only).
`String(challenge)` serializes it; like the builders, it throws
`AuthHeaderError` for values that are not printable ASCII. `params` objects have no prototype, so a parameter called `__proto__`
or `constructor` is an ordinary key and cannot pollute anything.

Every parse error throws `AuthHeaderError`.

Strict mode (the default) follows RFC 9110: only spaces separate the scheme
from what follows, `Authorization` holds exactly one set of credentials,
empty list elements are allowed
(`, Basic realm="x",`), obsolete line folding is treated as a space, a
parameter may appear only once per challenge, and quoted strings must be
terminated. `{ strict: false }` additionally accepts these mistakes, and
nothing else:

| Mistake | Example | Result |
|---|---|---|
| No space between scheme and parameters, only a comma | `Basic, realm="x"` | `basic` with `realm` |
| A tab instead of a space after the scheme | `Basic<TAB>realm="x"` | `basic` with `realm` |
| Repeated parameter | `Basic realm="a", realm="b"` | `realm` is `a` (first wins) |
| Unterminated quoted string at the end | `Basic realm="x` | `realm` is `x` |
| Unquoted value with characters a token does not allow | `AWS4-HMAC-SHA256 Credential=AKID/20150830/us-east-1/iam/aws4_request, SignedHeaders=host;x-amz-date, Signature=fe5f80f7` | values run to the next comma |

Lenient mode returns the same result as strict mode for every value that
strict mode accepts; a property-based test checks this.

### Building

- `buildChallenge(scheme, params?, { token68 }?) -> string`
- `buildChallenges(challenges) -> string`
- `buildCredentials(scheme, params?, { token68 }?) -> string`

`params` is an object or an array of `[name, value]` pairs. Parameter values
are always sent as quoted strings. They must be printable ASCII; anything
else, including CR and LF, throws `AuthHeaderError`, so a challenge can
never split a header. Arguments of the wrong type throw `TypeError`.

### Basic (RFC 7617)

- `encodeBasic(userId, password) -> string` returns `Basic <base64>` of the
  UTF-8 encoded `userId:password`. A `userId` with `:` and control
  characters are rejected.
- `decodeBasic(credentials) -> [userId, password]` accepts a field value or
  `Credentials`; decodes UTF-8, falling back to ISO-8859-1.

## How it compares

Each library was given the same field values and asked for the challenges;
program: [`benchmarks/compare.mjs`](https://github.com/Rootweave/http-auth-headers-js/blob/main/benchmarks/compare.mjs),
cases: [`test/cases.json`](https://github.com/Rootweave/http-auth-headers-js/blob/main/test/cases.json).
A case passes if the library returns exactly the expected challenges in
order, or rejects a value that the grammar forbids. The greenbytes suite is
independent; the RFC examples are copied from the specifications; the edge
cases were written for this package. Measured on 2026-12-20 with Node.js 26.

| Library | Version | greenbytes suite | RFC examples | Grammar edge cases |
|---|---|---:|---:|---:|
| @rootweave/http-auth-headers | 0.1.1 | 32/32 | 13/13 | 20/20 |
| auth-header | 1.0.0 | 16/32 | 9/13 | 7/20 |
| http-auth-utils | 7.1.1 | 12/32 | 4/13 | 10/20 |

Both other libraries return a single challenge per header value, so every
case with two challenges fails for them. http-auth-utils also only accepts
the schemes it implements (Basic, Digest, Bearer) by design, and throws for
others, such as `Newauth` in the greenbytes suite.

## Limitations

- Scheme-specific rules are not enforced: `Basic` without a `realm`, or a
  `realm` sent as a token, parse like any other challenge.
- No Digest response computation and no token validation: this package
  reads and writes headers; it does not authenticate anyone.
- Characters above U+00FF inside quoted strings are accepted like
  `obs-text`, because header values often arrive already decoded. The
  builders accept printable ASCII only.

## Development

```sh
npm ci
npm test
```

`scripts/differential.py` compares this package with the Python package on
random headers.

## License

MIT
