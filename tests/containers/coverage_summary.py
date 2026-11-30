"""Summarize production-source coverage, excluding inline Rust test modules."""
import argparse
import json
import pathlib
import re

parser = argparse.ArgumentParser()
parser.add_argument("lcov", type=pathlib.Path)
parser.add_argument("--source-root", type=pathlib.Path, default=pathlib.Path("/work"))
parser.add_argument("--minimum-lines", type=float, default=0)
args = parser.parse_args()
files = []
for record in args.lcov.read_text().split("end_of_record"):
    filename = re.search(r"(?m)^SF:(.+)$", record)
    if not filename:
        continue
    path = pathlib.Path(filename.group(1))
    try:
        relative = path.relative_to(args.source_root)
    except ValueError:
        continue
    if relative.parts[0] != "src":
        continue
    source = path.read_text().splitlines()
    ignored = set()
    for index, line in enumerate(source):
        if line.strip() == "#[cfg(test)]" and index + 1 < len(source) and source[index + 1].startswith("mod "):
            end = index + 2
            while end < len(source) and source[end] != "}":
                end += 1
            ignored.update(range(index + 1, end + 2))
    counts = {}
    for line, count in re.findall(r"(?m)^DA:(\d+),(\d+)", record):
        line, count = int(line), int(count)
        if line not in ignored:
            counts[line] = max(counts.get(line, 0), count)
    covered = sum(count > 0 for count in counts.values())
    files.append({"file": relative.as_posix(), "covered_lines": covered, "executable_lines": len(counts),
                  "line_percent": round(100 * covered / len(counts), 2) if counts else 100,
                  "uncovered_lines": sorted(line for line, count in counts.items() if not count)})
covered = sum(file["covered_lines"] for file in files)
total = sum(file["executable_lines"] for file in files)
percent = 100 * covered / total if total else 0
if not total:
    raise SystemExit("No production source coverage was found")
report = {"scope": "src production code; inline #[cfg(test)] modules and dependency sources excluded",
          "covered_lines": covered, "executable_lines": total, "line_percent": round(percent, 2),
          "branch_coverage_measured": False, "files": files}
args.lcov.with_name("production-coverage.json").write_text(json.dumps(report, indent=2))
print(f"Production source line coverage: {covered}/{total} ({percent:.2f}%)")
for file in files:
    print(f"  {file['file']}: {file['line_percent']:.2f}%")
if percent < args.minimum_lines:
    raise SystemExit(f"Production line coverage is below {args.minimum_lines}%")
