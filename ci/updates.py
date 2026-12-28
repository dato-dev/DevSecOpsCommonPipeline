"""Цели обновления для видимых строк Summary. Исходные отчёты остаются в артефактах."""
import json
import sys
from collections import defaultdict

from packaging.version import Version
from semver import Version as SemVer


def parse(ecosystem, value):
    if ecosystem == "PyPI":
        return Version(value)
    if ecosystem in {"npm", "Go", "crates.io", "Packagist"}:
        return SemVer.parse(value.removeprefix("v"))
    raise ValueError(ecosystem)


def prerelease(version):
    if isinstance(version, Version):
        return version.is_prerelease
    return version.prerelease is not None


def affected(dep, candidate, version):
    """Проверяем и повторное открытие диапазона после первого исправления."""
    if any(version(v) == candidate for v in dep.get("excluded", [])):
        return True
    for events in dep.get("ranges", []):
        active = False
        for event in events:
            if "introduced" in event:
                start = event["introduced"]
                active = start == "0" or version(start) <= candidate
            elif "fixed" in event:
                if active and candidate < version(event["fixed"]):
                    return True
                active = False
            elif "last_affected" in event:
                if active and candidate <= version(event["last_affected"]):
                    return True
                active = False
            elif "limit" in event:
                if active:
                    return True
        if active:
            return True
    return False


def covers(group, candidate, version):
    for current, finding in group:
        dep = finding["dependency"]
        if affected(dep, candidate, version):
            return False
        fixes = [version(v) for v in dep.get("fixes", [])]
        if fixes and not any(current < v <= candidate and v.major == current.major for v in fixes):
            return False
    return True


def branch_target(members, version):
    paths = set()
    candidates = set()
    constraints = {}
    missing = defaultdict(list)
    for key, findings in members.items():
        required = set()
        blocked = False
        for current, finding in findings:
            dep = finding["dependency"]
            if not dep.get("manifests") and finding.get("file"):
                paths.add(finding["file"])
            if dep.get("status") in {"will_not_fix", "end_of_life", "fix_deferred"}:
                blocked = True
            for raw in dep.get("fixes", []):
                try:
                    fix = version(raw)
                except (AttributeError, TypeError, ValueError):
                    continue
                if fix.major == current.major and fix > current:
                    required.add(fix)
        if blocked:
            missing["без исправления"].append(key)
        elif not required:
            missing["нет данных"].append(key)
        else:
            candidates.update(required)
            constraints[key] = findings

    # Проверяем каждую цель по всем известным диапазонам пакета.
    target = None
    installed = [current for group in members.values() for current, _ in group]
    latest = max(installed)
    allow_preview = all(map(prerelease, installed))
    for candidate in sorted(candidates):
        if candidate <= latest or (prerelease(candidate) and not allow_preview):
            continue
        try:
            if all(covers(group, candidate, version) for group in constraints.values()):
                target = candidate
                break
        except (AttributeError, TypeError, ValueError):
            continue
    if not target and constraints:
        missing["нет данных"].extend(constraints)
    result = []
    if target:
        result.append(f"до {target}")
    if paths:
        result.append(", ".join(sorted(paths)))
    for reason, ids in sorted(missing.items()):
        if not ids:
            continue
        result.append(f"{reason}: {', '.join(sorted(ids))}")
    return " — ".join(result), bool(missing), target is not None


def recommend(row):
    ecosystem, _ = row["package"]

    def version(value):
        return parse(ecosystem, value)

    branches = defaultdict(lambda: defaultdict(list))
    unknown = []
    for key, issue in row["issues"].items():
        for finding in issue:
            try:
                current = version(finding["dependency"]["version"])
            except (AttributeError, TypeError, ValueError):
                unknown.append(key)
                continue
            branches[current.major][key].append((current, finding))

    targets = []
    partial = bool(unknown)
    has_target = False
    for major in sorted(branches):
        target, incomplete, available = branch_target(branches[major], version)
        partial |= incomplete
        has_target |= available
        targets.append(target)
    if unknown:
        targets.append("нет данных: " + ", ".join(sorted(set(unknown))))
    if not has_target:
        return "; ".join(targets)
    prefix = "Частично " if partial else "Обновить "
    return prefix + "; ".join(targets)


if __name__ == "__main__":
    report = json.load(sys.stdin)
    for row in report["rows"]:
        if "issues" in row:
            row["update"] = recommend(row)
            del row["issues"]
    json.dump(report, sys.stdout)
