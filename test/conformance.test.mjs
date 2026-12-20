// The shared test cases (test/cases.json, exported from the Python package):
// the greenbytes httpauth suite, RFC examples, and grammar edge cases.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { AuthHeaderError, parseChallenges, parseCredentials } from "../dist/index.js";

const data = JSON.parse(readFileSync(new URL("./cases.json", import.meta.url), "utf8"));

const simplify = (challenges) => challenges.map((c) => [c.scheme, c.token68, c.paramList.map((p) => [...p])]);
const input = (fields) => (fields.length === 1 ? fields[0] : fields);

test("the suite is complete", () => {
  assert.equal(data.cases.filter((c) => c.suite === "greenbytes").length, 32);
  assert.equal(new Set(data.cases.map((c) => c.id)).size, data.cases.length);
});

for (const c of data.cases) {
  test(`strict ${c.id}`, () => {
    if (c.expected === null) {
      assert.throws(() => parseChallenges(input(c.fields)), AuthHeaderError);
    } else {
      assert.deepEqual(simplify(parseChallenges(input(c.fields))), c.expected);
    }
  });

  test(`lenient ${c.id}`, () => {
    const expected = c.id in data.lenient ? data.lenient[c.id] : c.expected;
    if (expected === null) {
      assert.throws(() => parseChallenges(c.fields, { strict: false }), AuthHeaderError);
    } else {
      assert.deepEqual(simplify(parseChallenges(c.fields, { strict: false })), expected);
    }
  });

  test(`round trip ${c.id}`, () => {
    if (c.expected === null) return;
    let text;
    try {
      text = parseChallenges(c.fields).map(String).join(", ");
    } catch (error) {
      assert.ok(error instanceof AuthHeaderError);
      // Values outside printable ASCII cannot be serialized.
      assert.ok(c.fields.some((field) => /[^\t\x20-\x7e]/.test(field)));
      return;
    }
    assert.deepEqual(simplify(parseChallenges(text)), c.expected);
  });
}

test("AWS Signature Version 4 needs lenient mode", () => {
  assert.throws(() => parseCredentials(data.awsSigV4), AuthHeaderError);
  const credentials = parseCredentials(data.awsSigV4, { strict: false });
  assert.equal(credentials.scheme, "aws4-hmac-sha256");
  assert.deepEqual({ ...credentials.params }, {
    credential: "AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request",
    signedheaders: "content-type;host;x-amz-date",
    signature: "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
  });
});
