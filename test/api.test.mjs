import assert from "node:assert/strict";
import { test } from "node:test";

import {
  AuthHeaderError,
  Challenge,
  Credentials,
  buildChallenge,
  buildChallenges,
  buildCredentials,
  decodeBasic,
  encodeBasic,
  findChallenge,
  parseAuthParams,
  parseChallenges,
  parseCredentials,
} from "../dist/index.js";

test("challenge accessors", () => {
  const [challenge] = parseChallenges('Bearer realm="api", Scope="a b", error=invalid_token');
  assert.ok(challenge instanceof Challenge);
  assert.equal(challenge.scheme, "bearer");
  assert.equal(challenge.realm, "api");
  assert.equal(challenge.get("SCOPE"), "a b");
  assert.equal(challenge.get("missing"), undefined);
  assert.equal(challenge.token68, null);
  assert.equal(String(challenge), 'bearer realm="api", scope="a b", error="invalid_token"');
  assert.ok(Object.isFrozen(challenge) && Object.isFrozen(challenge.params) && Object.isFrozen(challenge.paramList));
  assert.throws(() => {
    "use strict";
    challenge.params.realm = "x";
  }, TypeError);
});

test("parameter names cannot reach the prototype", () => {
  const [challenge] = parseChallenges('A __proto__="x", constructor="y", toString="z"');
  assert.equal(Object.getPrototypeOf(challenge.params), null);
  assert.equal(challenge.params.__proto__, "x");
  assert.equal(challenge.get("constructor"), "y");
  assert.equal(challenge.get("tostring"), "z");
  assert.equal(parseChallenges("A b=c")[0].get("constructor"), undefined);
  assert.equal(parseChallenges("A b=c")[0].get("hasOwnProperty"), undefined);
  assert.equal(Object.getPrototypeOf(parseAuthParams("__proto__=x")), null);
});

test("token68", () => {
  const [challenge] = parseChallenges("Negotiate abc+/=");
  assert.equal(challenge.token68, "abc+/=");
  assert.deepEqual({ ...challenge.params }, {});
  assert.equal(challenge.realm, undefined);
  assert.equal(String(challenge), "negotiate abc+/=");
});

test("findChallenge", () => {
  const challenges = parseChallenges('Newauth realm="a", Basic realm="b", Basic realm="c"');
  assert.equal(findChallenge(challenges, "BASIC")?.realm, "b");
  assert.equal(findChallenge(challenges, "bearer"), undefined);
});

test("multiple fields", () => {
  assert.deepEqual(parseChallenges(['Basic realm="a"', 'Bearer realm="b"']).map((c) => c.scheme), ["basic", "bearer"]);
  assert.deepEqual(parseChallenges([]), []);
  assert.throws(() => parseChallenges(42), TypeError);
  assert.throws(() => parseChallenges([1]), TypeError);
});

test("parseCredentials", () => {
  const credentials = parseCredentials("Bearer abc.def-ghi");
  assert.ok(credentials instanceof Credentials);
  assert.deepEqual([credentials.scheme, credentials.token68], ["bearer", "abc.def-ghi"]);
  const digest = parseCredentials('Digest username="Mufasa", realm="http-auth@example.org", nc=00000001, qop=auth');
  assert.equal(digest.get("username"), "Mufasa");
  assert.equal(digest.get("nc"), "00000001");
  assert.equal(String(parseCredentials("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")), "basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
  for (const bad of ["", "Basic a, Bearer b", "Basic a b", ", Basic abc", "Basic abc,", "Basic abc, ,", "=x"]) {
    assert.throws(() => parseCredentials(bad), AuthHeaderError, bad);
  }
  assert.equal(parseCredentials(", Basic abc,", { strict: false }).token68, "abc");
  assert.deepEqual({ ...parseCredentials("Digest a=b,, c=d").params }, { a: "b", c: "d" });
  assert.throws(() => parseCredentials(["Basic a"]), TypeError);
});

test("parseAuthParams", () => {
  assert.deepEqual({ ...parseAuthParams('nextnonce="abc", qop=auth, nc=00000001') }, {
    nextnonce: "abc",
    qop: "auth",
    nc: "00000001",
  });
  assert.deepEqual({ ...parseAuthParams("") }, {});
  assert.deepEqual({ ...parseAuthParams(", a=b ,") }, { a: "b" });
  for (const bad of ["a", "a=b c", "a=b, c", 'a="b']) {
    assert.throws(() => parseAuthParams(bad), AuthHeaderError);
  }
  assert.deepEqual({ ...parseAuthParams('a="b', { strict: false }) }, { a: "b" });
  assert.throws(() => parseAuthParams(null), TypeError);
});

test("lenient details", () => {
  assert.throws(() => parseChallenges("Basic realm=a\x00b", { strict: false }), AuthHeaderError);
  assert.equal(parseChallenges("Basic realm=a b\tc ", { strict: false })[0].realm, "a b\tc");
});

test("error messages", () => {
  assert.throws(() => parseChallenges('Basic realm="a" x'), /position/);
  assert.throws(() => parseChallenges('Basic realm="a\\'), /unterminated/);
  assert.equal(parseChallenges('Basic realm="x\\', { strict: false })[0].realm, "x\\");
  assert.throws(() => parseChallenges('Basic realm="a\\\x00"'), /quoted-pair/);
  const error = (() => {
    try {
      parseChallenges("=");
    } catch (e) {
      return e;
    }
  })();
  assert.ok(error instanceof AuthHeaderError && error instanceof Error);
  assert.equal(error.name, "AuthHeaderError");
});

test("build", () => {
  assert.equal(buildChallenge("Basic", { realm: "simple" }), 'Basic realm="simple"');
  assert.equal(buildChallenge("Basic", [["realm", "simple"], ["charset", "UTF-8"]]), 'Basic realm="simple", charset="UTF-8"');
  assert.equal(buildChallenge("Newauth"), "Newauth");
  assert.equal(buildChallenge("Negotiate", undefined, { token68: "abc==" }), "Negotiate abc==");
  assert.equal(buildChallenge("A", { t: 'say "hi"\\' }), 'A t="say \\"hi\\"\\\\"');
  assert.equal(buildChallenges(parseChallenges('Basic realm="a", Bearer')), 'basic realm="a", bearer');
  assert.equal(buildCredentials("Negotiate", undefined, { token68: "abc=" }), "Negotiate abc=");
});

test("build rejects", () => {
  const cases = [
    ["Bad scheme"],
    ["A", { "bad name": "x" }],
    ["A", [["a", "x"], ["A", "y"]]],
    ["A", { a: "x\r\nSet-Cookie: y" }],
    ["A", { a: "ä" }],
    ["A", undefined, { token68: "a b" }],
    ["A", undefined, { token68: "" }],
    ["A", { a: "b" }, { token68: "abc" }],
  ];
  for (const args of cases) {
    assert.throws(() => buildChallenge(...args), AuthHeaderError, JSON.stringify(args));
    assert.throws(() => buildCredentials(...args), AuthHeaderError, JSON.stringify(args));
  }
  assert.throws(() => buildChallenge("A", { a: 1 }), TypeError);
  assert.throws(() => buildChallenge(""), AuthHeaderError);
});

test("review fixes", () => {
  // Linear time for long whitespace runs in lenient values.
  const started = performance.now();
  parseChallenges("Foo a=b" + " ".repeat(100000) + "c", { strict: false });
  assert.ok(performance.now() - started < 1000);
  assert.equal(parseChallenges("Foo a=b \t ", { strict: false })[0].get("a"), "b");
  // Surrogates split across the arguments are rejected.
  assert.throws(() => encodeBasic("a\uD83D", "\uDE00"), AuthHeaderError);
  // A BOM is part of the user-id.
  assert.deepEqual(decodeBasic("Basic " + btoa("\xEF\xBB\xBFadmin:pw")), ["\uFEFFadmin", "pw"]);
  // ASCII-only case folding.
  const [c] = parseChallenges('Kerberos key="v"');
  assert.equal(c.get("KEY"), "v");
  assert.equal(c.get("\u212Aey"), undefined);
  assert.equal(findChallenge([c], "\u212Aerberos"), undefined);
  // Non-ASCII values parse but cannot be serialized.
  assert.throws(() => String(parseChallenges('Basic realm="\u00e4"')[0]), AuthHeaderError);
  // Wrong argument types.
  assert.throws(() => buildChallenge("Bearer", new Map([["realm", "x"]])), TypeError);
  assert.throws(() => buildChallenge("B", "abc"), TypeError);
  assert.throws(() => buildChallenge("B", [["a"]]), TypeError);
  assert.throws(() => buildChallenge(5), TypeError);
  assert.throws(() => buildChallenge("B", [[5, "x"]]), TypeError);
  assert.throws(() => encodeBasic(["a:b"], "pw"), TypeError);
  assert.throws(() => encodeBasic(5, "x"), TypeError);
  assert.equal(buildChallenge("B", Object.assign(Object.create(null), { a: "1" })), 'B a="1"');
});

test("Basic", () => {
  assert.equal(encodeBasic("Aladdin", "open sesame"), "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
  assert.deepEqual(decodeBasic("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="), ["Aladdin", "open sesame"]);
  assert.deepEqual(decodeBasic(parseCredentials("basic dGVzdDoxMjPCow==")), ["test", "123£"]);
  assert.deepEqual(decodeBasic(encodeBasic("ä", "p:w")), ["ä", "p:w"]);
  assert.deepEqual(decodeBasic("Basic " + btoa("\xe4:x")), ["ä", "x"]);
  assert.deepEqual(decodeBasic("Basic Og=="), ["", ""]);
  for (const bad of ["Bearer abc", "Basic", 'Basic realm="x"', "Basic !!!!", "Basic YWJj", "Basic YTpiAGM=", "Basic abc"]) {
    assert.throws(() => decodeBasic(bad), AuthHeaderError, bad);
  }
  for (const [user, password] of [["a:b", "c"], ["a\nb", "c"], ["a", "b\x00"], ["\ud800", "x"]]) {
    assert.throws(() => encodeBasic(user, password), AuthHeaderError);
  }
});
