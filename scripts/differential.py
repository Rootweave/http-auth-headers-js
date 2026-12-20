"""Compare this package with the Python package http-auth-headers on random headers.

Usage, from the repository root (after npm run build):
    uv run --no-project --with http-auth-headers python -I scripts/differential.py 20000
"""

import json
import random
import subprocess
import sys

from http_auth_headers import AuthHeaderError, parse_challenges

ATOMS = [
    "Basic", "Bearer", "Negotiate", "x", " ", "\t", ",", "=", '"', "\\", "realm", "a", "b", "abc==", "+/", "'",
    "ä", "\x00", "\n", "\r\n ", "1", "-", ".", "~", "€",
]


NODE = r"""
import { readFileSync } from "node:fs";
import { parseChallenges } from "./dist/index.js";
const headers = JSON.parse(readFileSync(0, "utf8"));
const out = headers.map((h) => [true, false].map((strict) => {
  try { return parseChallenges(h, { strict }).map((c) => [c.scheme, c.token68, c.paramList.map((p) => [...p])]); }
  catch (e) { if (e.name !== "AuthHeaderError") throw e; return "ERR"; }
}));
process.stdout.write(JSON.stringify(out));
"""


def python_result(value, strict):
    try:
        return [[c.scheme, c.token68, [list(p) for p in c.param_list]] for c in parse_challenges(value, strict=strict)]
    except AuthHeaderError:
        return "ERR"


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 10000
    rng = random.Random(9110)
    headers = ["".join(rng.choice(ATOMS) for _ in range(rng.randint(1, 16))) for _ in range(count)]
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", NODE], input=json.dumps(headers), capture_output=True, text=True, check=True
    )
    js = json.loads(proc.stdout)
    mismatches = 0
    for header, (js_strict, js_lenient) in zip(headers, js):
        for label, strict, got in (("strict", True, js_strict), ("lenient", False, js_lenient)):
            expected = python_result(header, strict)
            if expected != got:
                mismatches += 1
                if mismatches <= 10:
                    print(f"{label} {header!r}\n  python: {expected}\n  js:     {got}")
    print(f"{len(headers)} headers, {mismatches} mismatches")
    sys.exit(1 if mismatches else 0)


main()
