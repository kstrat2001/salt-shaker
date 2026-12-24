"""Regenerate the prompt and the suite command in workloads/salt-shaker.json.

The grader runs the suite command inside a copy of the result, where this folder does
not exist, so hidden/runner.mjs, the hidden checks and the original source travel inside
the command itself. After editing TASK.md or hidden/, run: python3 eval/build_workload.py
"""

import hashlib
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
hidden = (HERE / "hidden" / "hidden.test.js").read_text()
names = re.findall(r'^  it\("([^"]+)"', hidden, re.M)
assert len(names) == len(set(names)) == hidden.count("  it("), "every check needs a literal name of its own"
payload = {
    "hidden": hidden,
    "names": names,
    "sources": {p.relative_to(REPO).as_posix(): p.read_text() for p in sorted((REPO / "src").glob("*.ts"))},
    "tests": {
        p.relative_to(REPO).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted((REPO / "test").glob("*.test.ts"))
    },
}
runner = (HERE / "hidden" / "runner.mjs").read_text()
assert runner.count('"__EVAL__"') == 1
runner = runner.replace('"__EVAL__"', json.dumps(payload))
assert "DARKMUX_RUNNER" not in runner and "${REPORT}" not in runner
command = "node --input-type=module - ${REPORT} <<'DARKMUX_RUNNER'\n" + runner + "DARKMUX_RUNNER\n"

path = HERE / "workloads" / "salt-shaker.json"
doc = json.loads(path.read_text())
doc["workload"]["prompt"] = (REPO / "TASK.md").read_text()
grade = doc["workload"]["verify"]["grade"]
grade["suite"]["command"] = command
graded = [name for criterion in grade["criteria"] for name in criterion["tests"]]
missing = set(names) - set(graded)
assert not missing, f"checks that no criterion names: {sorted(missing)}"
path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
print(f"updated {path.name}: {len(names)} hidden checks, suite command is {len(command)} bytes")
