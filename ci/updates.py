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


def fixes(dep, current, version):
    for raw in dep.get("fixes", []):
        try:
            fix = version(raw)
        except (AttributeError, TypeError, ValueError):
            continue
        if fix.major == current.major and fix > current:
            yield fix


def find_target(members, version):
    installed = [current for group in members.values() for current, _ in group]
    latest = max(installed)
    allow_preview = all(map(prerelease, installed))
    missing = defaultdict(list)
    minimums = {}
    candidates = set()
    for key, findings in members.items():
        required = []
        blocked = False
        for current, finding in findings:
            dep = finding["dependency"]
            if dep.get("status") == "will_not_fix":
                blocked = True
            options = set(fixes(dep, current, version))
            if options:
                required.append(min(options))
                candidates.update(options)
        if blocked:
            missing["без исправления"].append(key)
        elif not required:
            missing["нет данных"].append(key)
        else:
            minimums[key] = max(required)

    # Сначала проверяем пороги, затем исключения из всех отчётов, даже без fixed.
    rejected = {}
    for candidate in sorted(candidates):
        if not minimums or candidate < max(minimums.values()) or candidate <= latest:
            continue
        if prerelease(candidate) and not allow_preview:
            continue
        try:
            excluded = [key for key, group in members.items()
                        if any(affected(f["dependency"], candidate, version) for _, f in group)]
        except (AttributeError, TypeError, ValueError):
            continue
        if not excluded:
            return candidate, missing, {}, {}
        rejected = {"version": str(candidate), "ids": sorted(excluded)}
    return None, missing, rejected, {key: str(v) for key, v in minimums.items()}


def locations(findings):
    return sorted({f["file"] for f in findings
                    if f.get("file") and not f["dependency"].get("manifests")})


def branch_target(members, version):
    findings = [finding for group in members.values() for _, finding in group]
    if version is None:
        target, missing, rejected, fixes = None, {"нет данных": sorted(members)}, {}, {}
    else:
        target, missing, rejected, fixes = find_target(members, version)
    return {
        "installed": sorted({str(f["dependency"]["version"]) for f in findings
                             if f["dependency"].get("version")}),
        "target": str(target) if target else None,
        "ids": sorted(members),
        "paths": locations(findings),
        "missing": missing,
        "rejected": rejected,
        "fixes": fixes,
    }


def recommend(row):
    ecosystem, _ = row["package"]

    def version(value):
        return parse(ecosystem, value)

    branches = defaultdict(lambda: defaultdict(list))
    unknown = defaultdict(list)
    for key, issue in row["issues"].items():
        for finding in issue:
            try:
                current = version(finding["dependency"]["version"])
            except (AttributeError, TypeError, ValueError):
                unknown[key].append((None, finding))
                continue
            branches[current.major][key].append((current, finding))

    targets = [branch_target(branches[major], version) for major in sorted(branches)]
    if unknown:
        targets.append(branch_target(unknown, None))
    return targets


if __name__ == "__main__":
    report = json.load(sys.stdin)
    for row in report["rows"]:
        if "issues" in row:
            row["updates"] = recommend(row)
            row["aliases"] = {key: sorted({alias for f in group for alias in f["dependency"]["ids"]})
                              for key, group in row.pop("issues").items()}
    json.dump(report, sys.stdout)
