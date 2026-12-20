"""Write test/cases.json from the Python package's tests/cases.py.

Usage: python3 -I scripts/export_cases.py ../http-auth-headers/tests/cases.py
The cases are shared so that both implementations are held to the same
expectations.
"""

import importlib.util
import json
import pathlib
import sys

spec = importlib.util.spec_from_file_location("cases", sys.argv[1])
cases = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cases)
out = {
    "cases": [
        {"suite": suite, "id": case_id, "fields": fields, "expected": expected}
        for suite, items in (("greenbytes", cases.GREENBYTES), ("rfc", cases.RFC), ("edge", cases.EDGE))
        for case_id, fields, expected in items
    ],
    "lenient": cases.LENIENT,
    "awsSigV4": cases.AWS_SIGV4,
}
path = pathlib.Path(__file__).resolve().parent.parent / "test" / "cases.json"
path.write_text(json.dumps(out, indent=1, ensure_ascii=True) + "\n", encoding="utf-8")
print(len(out["cases"]), "cases")
