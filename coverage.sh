#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

python3 - <<'PY'
from __future__ import annotations

import dis
import pathlib
import trace
import types
import unittest


ROOT = pathlib.Path.cwd()
SOURCE_FILES = sorted([ROOT / "netool", *ROOT.glob("netool_app/*.py")])


def collect_executable_lines(code: types.CodeType) -> set[int]:
    lines = {lineno for _, lineno in dis.findlinestarts(code) if lineno is not None}
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            lines.update(collect_executable_lines(const))
    return lines


def executable_lines_for_file(path: pathlib.Path) -> set[int]:
    source = path.read_text(encoding="utf-8")
    code = compile(source, str(path), "exec")
    return {line for line in collect_executable_lines(code) if line > 0}


def run_tests() -> unittest.result.TestResult:
    suite = unittest.defaultTestLoader.discover("tests", pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=1)
    return runner.run(suite)


tracer = trace.Trace(count=True, trace=False)
result = tracer.runfunc(run_tests)
if not result.wasSuccessful():
    raise SystemExit(1)

counts = tracer.results().counts
rows: list[tuple[str, int, int, float]] = []
total_exec = 0
total_hit = 0

for path in SOURCE_FILES:
    executable = executable_lines_for_file(path)
    if not executable:
        continue
    hit = sum(1 for line in executable if counts.get((str(path), line), 0) > 0)
    total_exec += len(executable)
    total_hit += hit
    percent = (hit / len(executable) * 100) if executable else 100.0
    rows.append((path.relative_to(ROOT).as_posix(), len(executable), hit, percent))

name_width = max(len("Archivo"), *(len(name) for name, _, _, _ in rows))
exec_width = len("Ejecutables")
hit_width = len("Cubiertas")
pct_width = len("Coverage")

border = (
    "+"
    + "-" * (name_width + 2)
    + "+"
    + "-" * (exec_width + 2)
    + "+"
    + "-" * (hit_width + 2)
    + "+"
    + "-" * (pct_width + 2)
    + "+"
)

print()
print("Cobertura por archivo")
print(border)
print(
    f"| {'Archivo':<{name_width}} | {'Ejecutables':>{exec_width}} | {'Cubiertas':>{hit_width}} | {'Coverage':>{pct_width}} |"
)
print(border)
for name, executable_count, hit_count, percent in rows:
    print(
        f"| {name:<{name_width}} | {executable_count:>{exec_width}} | {hit_count:>{hit_width}} | {percent:>{pct_width}.1f}% |"
    )
print(border)

total_percent = (total_hit / total_exec * 100) if total_exec else 100.0
print(
    f"| {'TOTAL':<{name_width}} | {total_exec:>{exec_width}} | {total_hit:>{hit_width}} | {total_percent:>{pct_width}.1f}% |"
)
print(border)
PY
