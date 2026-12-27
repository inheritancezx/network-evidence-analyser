"""Check a WQE7002 capstone decision record (pipeline-run.json).

Usage:
    pip install jsonschema==4.23.0
    python tools/check_output.py output/pipeline-run.json

The examiner uses the same checks for hidden pack H1. Passing this checker
shows that your output follows the contract; it does not show that your
analysis is correct.
"""
import json
import sys
from pathlib import Path

try:
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import best_match
except ImportError:  # pragma: no cover
    sys.exit("ERROR: install jsonschema first: pip install jsonschema==4.23.0")

SCHEMA = Path(__file__).resolve().parent.parent / "schemas" / "pipeline-run.schema.json"
RELEASE_FILE_COUNT = {1: 18, 2: 28}
RELEASE2_SECTIONS = ["flow", "vendor_audit", "response", "promotion"]


def collect_findings(node, found):
    """Collect every finding object (anything with finding_id and claim)."""
    if isinstance(node, dict):
        if "finding_id" in node and "claim" in node:
            found.append(node)
        for value in node.values():
            collect_findings(value, found)
    elif isinstance(node, list):
        for value in node:
            collect_findings(value, found)


def lookup(doc, dotted):
    node = doc
    for part in dotted.split("."):
        node = node[part]
    return node


def check(path):
    problems = []
    raw = Path(path).read_bytes()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [f"not valid UTF-8 JSON: {exc}"]

    validator = Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        while err.context:  # oneOf (completed / not_run): report the most specific cause
            completed = [e for e in err.context if e.relative_schema_path and e.relative_schema_path[0] == 0]
            err = best_match(completed or err.context)
        where = "/".join(str(p) for p in err.absolute_path) or "(root)"
        problems.append(f"schema: {where}: {err.message[:200]}")
    if problems:
        return problems

    canonical = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if raw.decode("utf-8") != canonical:
        problems.append("formatting: file is not written with indent=2, sort_keys=True, ensure_ascii=False and one trailing newline (Section 6.5)")

    release = doc["run"]["release"]
    if len(doc["run"]["evidence"]) != RELEASE_FILE_COUNT[release]:
        problems.append(f"run.evidence: expected {RELEASE_FILE_COUNT[release]} files for release {release}, found {len(doc['run']['evidence'])}")
    if release == 2:
        for name in RELEASE2_SECTIONS:
            if doc[name].get("status") != "completed":
                problems.append(f"{name}: must be completed in a release 2 run")

    findings = []
    collect_findings(doc, findings)
    ids = [f["finding_id"] for f in findings]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        problems.append(f"finding_id values are not unique: {', '.join(duplicates)}")

    resp = doc["response"]
    if resp.get("status") == "completed":
        plans = resp["plans"]
        counts = {
            "held_plans": sum(p["status"] == "held" for p in plans),
            "rejected_plans": sum(p["status"] == "rejected" for p in plans),
            "unresolved_conflicts": sum(c["resolution"] == "unresolved" for c in resp["conflicts"]),
        }
        for key, value in counts.items():
            if resp[key] != value:
                problems.append(f"response.{key} is {resp[key]} but the plans/conflicts give {value}")
        plan_ids = {p["plan_id"] for p in plans}
        for conflict in resp["conflicts"]:
            for pid in conflict["plan_ids"]:
                if pid not in plan_ids:
                    problems.append(f"conflict {conflict['conflict_id']} names unknown plan {pid}")
        known = set(ids)
        for case in resp["cases"]:
            for fid in case["finding_ids"]:
                if fid not in known:
                    problems.append(f"case {case['case_id']} names unknown finding {fid}")

    prom = doc["promotion"]
    if prom.get("status") == "completed":
        results = [r["result"] for r in prom["criteria_results"]]
        if prom["recommendation"] == "promote":
            if prom["failed_criterion"] is not None or any(r != "pass" for r in results):
                problems.append("promotion: 'promote' requires every criterion to pass and failed_criterion null")
        else:
            if results.count("fail") != 1:
                problems.append("promotion: exactly one criterion must fail (evaluation stops at the first failure)")
            else:
                i = results.index("fail")
                if prom["criteria_results"][i]["criterion_id"] != prom["failed_criterion"]:
                    problems.append("promotion: failed_criterion does not match the failing criterion")
                if any(r != "pass" for r in results[:i]) or any(r != "not_evaluated" for r in results[i + 1:]):
                    problems.append("promotion: criteria before the failure must pass and those after it must be not_evaluated")
    return problems


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python tools/check_output.py path/to/pipeline-run.json")
    problems = check(sys.argv[1])
    if problems:
        for p in problems:
            print(f"FAIL  {p}")
        sys.exit(1)
    print("OK    output follows the WQE7002 capstone contract")


if __name__ == "__main__":
    main()
