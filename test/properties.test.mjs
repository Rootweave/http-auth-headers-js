// Property-based tests: invariants that must hold for every input.
import assert from "node:assert/strict";
import { test } from "node:test";

import * as fc from "fast-check";

import {
  AuthHeaderError,
  buildChallenge,
  decodeBasic,
  encodeBasic,
  parseAuthParams,
  parseChallenges,
  parseCredentials,
} from "../dist/index.js";

const grammar = fc.string({
  unit: fc.constantFrom("a", "B", "0", "=", ",", " ", "\t", '"', "\\", "/", "+", "-", "'", "ä", "\x00", "\n"),
});
const printable = fc.string({ unit: fc.constantFrom(..." !\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~\t") });
const names = fc.stringMatching(/^[a-z][a-z0-9_-]{0,8}$/);
const schemes = fc.constantFrom("Basic", "Bearer", "Digest", "Negotiate", "DPoP", "x");

const challengeText = fc.oneof(
  schemes,
  fc.tuple(schemes, fc.stringMatching(/^[A-Za-z0-9+/]{1,12}={0,2}$/)).map(([s, t]) => `${s} ${t}`),
  fc
    .tuple(schemes, fc.dictionary(names, fc.oneof(printable, fc.stringMatching(/^[a-z0-9]{1,5}$/)), { maxKeys: 3 }))
    .map(([s, params]) => {
      const body = Object.entries(params)
        .map(([k, v]) => (/^[a-z0-9]+$/.test(v) ? `${k}=${v}` : `${k}="${v.replace(/[\\"]/g, (c) => "\\" + c)}"`))
        .join(", ");
      return body ? `${s} ${body}` : s;
    }),
);
const headers = fc
  .tuple(fc.array(challengeText, { maxLength: 3 }), fc.constantFrom(", ", ",", " , ", ",, "))
  .map(([parts, sep]) => parts.join(sep));
const anyText = fc.oneof(grammar, fc.string(), fc.string({ unit: "grapheme" }), headers);

const runs = { numRuns: 2000 };

test("parsers throw only AuthHeaderError", () => {
  fc.assert(
    fc.property(anyText, fc.boolean(), (value, strict) => {
      for (const parse of [parseChallenges, parseCredentials, parseAuthParams]) {
        try {
          parse(value, { strict });
        } catch (error) {
          if (!(error instanceof AuthHeaderError)) throw error;
        }
      }
    }),
    runs,
  );
});

test("lenient agrees with strict whenever strict succeeds", () => {
  fc.assert(
    fc.property(anyText, (value) => {
      let strict;
      try {
        strict = parseChallenges(value);
      } catch {
        return;
      }
      assert.deepEqual(parseChallenges(value, { strict: false }), strict);
      for (const c of strict) assert.ok(c.token68 === null || c.paramList.length === 0);
    }),
    runs,
  );
});

test("several fields parse like one joined field", () => {
  fc.assert(
    fc.property(fc.array(headers.filter((h) => h.length > 0), { maxLength: 3 }), (fields) => {
      assert.deepEqual(
        parseChallenges(fields),
        fields.flatMap((field) => parseChallenges(field)),
      );
    }),
    runs,
  );
});

test("built challenges parse back", () => {
  fc.assert(
    fc.property(schemes, fc.dictionary(names, printable, { maxKeys: 4 }), (scheme, params) => {
      const text = buildChallenge(scheme, params);
      const [challenge] = parseChallenges(text);
      assert.equal(challenge.scheme, scheme.toLowerCase());
      assert.deepEqual({ ...challenge.params }, { ...params });
      assert.deepEqual(parseChallenges(`${text}, ${text}`), [challenge, challenge]);
    }),
    runs,
  );
});

test("Basic round trips", () => {
  fc.assert(
    fc.property(fc.string().filter((s) => !s.includes(":")), fc.string(), (user, password) => {
      let header;
      try {
        header = encodeBasic(user, password);
      } catch (error) {
        if (!(error instanceof AuthHeaderError)) throw error;
        return;
      }
      assert.deepEqual(decodeBasic(header), [user, password]);
    }),
    { numRuns: 1000 },
  );
});
