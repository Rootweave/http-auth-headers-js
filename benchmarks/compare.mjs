// Scores WWW-Authenticate parsers against the shared cases in ../test/cases.json.
// Run: cd benchmarks && npm install && npm run build --prefix .. && npm run compare
//
// A library passes a case if it returns exactly the expected challenges in
// order (scheme and parameter names compared case-insensitively, values
// exactly), or throws / returns nothing for a value the grammar forbids.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

import * as ours from "../dist/index.js";

const require = createRequire(import.meta.url);
const authHeader = require("auth-header");
const httpAuthUtils = await import("http-auth-utils");

const data = JSON.parse(readFileSync(new URL("../test/cases.json", import.meta.url), "utf8"));
const version = (name) => require(`${name}/package.json`).version;
const lower = (entries) => entries.map(([k, v]) => [k.toLowerCase(), Array.isArray(v) ? v.join(",") : v]);

const parsers = {
  "@rootweave/http-auth-headers": [
    JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version,
    (v) => ours.parseChallenges(v).map((c) => [c.scheme, c.token68, c.paramList.map((p) => [...p])]),
  ],
  "auth-header": [
    version("auth-header"),
    (v) => {
      const r = authHeader.parse(v);
      return [[r.scheme.toLowerCase(), r.token ?? null, lower(Object.entries(r.params ?? {}))]];
    },
  ],
  "http-auth-utils": [
    version("http-auth-utils"),
    (v) => {
      const r = httpAuthUtils.parseWWWAuthenticateHeader(v, undefined, { strict: false });
      return [[r.type.toLowerCase(), null, lower(Object.entries(r.data))]];
    },
  ],
};

const suites = { greenbytes: "greenbytes suite", rfc: "RFC examples", edge: "grammar edge cases" };
console.log(`| Library | Version | ${Object.values(suites).join(" | ")} |`);
console.log(`|---|---|${"---:|".repeat(Object.keys(suites).length)}`);
for (const [name, [ver, parse]] of Object.entries(parsers)) {
  const scores = Object.fromEntries(Object.keys(suites).map((s) => [s, [0, 0]]));
  for (const c of data.cases) {
    let got;
    try {
      got = parse(c.fields.join(", "));
    } catch {
      got = "ERR";
    }
    const ok =
      c.expected === null ? got === "ERR" || (Array.isArray(got) && got.length === 0) : JSON.stringify(got) === JSON.stringify(c.expected);
    scores[c.suite][0] += ok ? 1 : 0;
    scores[c.suite][1] += 1;
  }
  console.log(`| ${name} | ${ver} | ${Object.keys(suites).map((s) => `${scores[s][0]}/${scores[s][1]}`).join(" | ")} |`);
}
