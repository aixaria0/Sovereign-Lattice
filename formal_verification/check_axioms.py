"""Check the Lean kernel's axiom reports, not source-text guesses."""
import re
import sys
from pathlib import Path

THEOREMS = {
    "GodelLobBFT." + name for name in (
        "quorum_intersection_size", "honest_quorum_intersection",
        "honest_prepare_unique", "honest_commit_implies_prepare",
        "actual_no_equivocation_across_views", "Multi_View_Safety",
    )
}
ALLOWED = {"propext", "Classical.choice", "Quot.sound"}
REPORT = re.compile(
    r"'([^']+)' (?:depends on axioms:\s*\[([^\]]*)\]|does not depend on any axioms)"
)

def check(log):
    seen = {}
    for name, deps in REPORT.findall(log):
        if name in seen:
            raise ValueError("duplicate report: " + name)
        seen[name] = {d.strip() for d in deps.split(",") if d.strip()}
    if set(seen) != THEOREMS:
        raise ValueError(f"report set mismatch: missing={THEOREMS-set(seen)}, extra={set(seen)-THEOREMS}")
    for name, deps in sorted(seen.items()):
        if deps - ALLOWED:
            raise ValueError(f"{name}: unexpected axioms {deps-ALLOWED}")
    return seen

def self_test():
    valid = "\n".join(f"'{name}' depends on axioms: [propext,\n Classical.choice, Quot.sound]" for name in sorted(THEOREMS))
    assert len(check(valid)) == 6
    empty = "\n".join(f"'{name}' does not depend on any axioms" for name in sorted(THEOREMS))
    assert all(not deps for deps in check(empty).values())
    for bad in (valid.replace("propext", "sorryAx", 1),
                valid.replace("propext", "Project.custom", 1),
                valid + "\n" + valid,
                valid.replace(sorted(THEOREMS)[0], "Other.theorem", 1),
                "", valid.split("\n", 1)[1]):
        try:
            check(bad)
        except ValueError:
            continue
        raise AssertionError("invalid report accepted")
    print("PASS: 8 axiom-report parser checks (synthetic fixtures)")

if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    else:
        if len(sys.argv) != 2:
            sys.exit("usage: check_axioms.py LEAN_LOG")
        try:
            for name, deps in sorted(check(Path(sys.argv[1]).read_text()).items()):
                print(f"{name}: {', '.join(sorted(deps)) or '(none)'}")
        except ValueError as exc:
            sys.exit(str(exc))
        print("PASS: all six audited theorem reports use only allowed foundational axioms")
