#!/usr/bin/env python3
"""Audit declared Lifox library-fusion coverage from executed test evidence."""

import argparse
import json
import re
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path, PurePosixPath

ID_PATTERN = re.compile(r"^(security|math)\.[a-z0-9_]+\.[a-z0-9_]+$")


def load_json(path, description):
    try:
        with open(path, encoding="utf-8") as handle:
            value = json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot read {description} {path}: {error}") from error
    if not isinstance(value, dict):
        raise ValueError(f"{description} must contain a JSON object")
    return value


def validate_manifest(manifest, source):
    if manifest.get("schema") != 1:
        raise ValueError("unsupported fusion manifest schema")
    if not isinstance(manifest.get("scope"), str) or not manifest["scope"].strip():
        raise ValueError("fusion manifest needs an explicit scope")
    items = manifest.get("items")
    if not isinstance(items, list) or not items:
        raise ValueError("fusion manifest needs a nonempty item list")

    identifiers = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("every fusion manifest item must be an object")
        for field in ("id", "library", "interface", "purpose"):
            if not isinstance(item.get(field), str) or not item[field].strip():
                raise ValueError(f"fusion item lacks a valid {field}")
        identifier = item["id"]
        if not ID_PATTERN.fullmatch(identifier):
            raise ValueError(f"invalid fusion item id: {identifier}")
        if identifier in identifiers:
            raise ValueError(f"duplicate fusion item id: {identifier}")
        identifiers.add(identifier)

        library = PurePosixPath(item["library"])
        if library.is_absolute() or ".." in library.parts:
            raise ValueError(f"unsafe library path for {identifier}")
        if not library.parts or library.parts[0] not in ("lib_math", "lib_security"):
            raise ValueError(f"library outside declared roots for {identifier}")
        if not (source / Path(*library.parts)).is_dir():
            raise ValueError(f"library source is missing for {identifier}: {library}")
    return items, identifiers


def validate_report(report, identifiers):
    if report.get("schema") != 1:
        raise ValueError("unsupported fusion report schema")
    if report.get("complete") is not True:
        raise ValueError("fusion report is incomplete; refusing stale evidence")
    results = report.get("results")
    if not isinstance(results, list):
        raise ValueError("fusion report results must be a list")

    seen = set()
    for result in results:
        if not isinstance(result, dict):
            raise ValueError("every fusion result must be an object")
        identifier = result.get("id")
        if not isinstance(identifier, str) or identifier not in identifiers:
            raise ValueError(f"fusion result is not in the declared manifest: {identifier}")
        if identifier in seen:
            raise ValueError(f"duplicate fusion result: {identifier}")
        seen.add(identifier)
        if type(result.get("passed")) is not bool:
            raise ValueError(f"invalid passed state for {identifier}")
        checks = result.get("checks")
        if type(checks) is not int or checks < 1:
            raise ValueError(f"no executed checks recorded for {identifier}")
        if not isinstance(result.get("error"), str):
            raise ValueError(f"invalid error evidence for {identifier}")
        if result["passed"] and result["error"]:
            raise ValueError(f"passing result has an error: {identifier}")
        if not result["passed"] and not result["error"]:
            raise ValueError(f"failed result lacks an error: {identifier}")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--minimum", default="30", help="minimum declared-surface percentage")
    args = parser.parse_args()

    try:
        minimum = Decimal(args.minimum)
        if not minimum.is_finite() or minimum < 0 or minimum > 100:
            raise ValueError("minimum coverage must be a finite number from 0 to 100")
        source = Path(args.source).resolve()
        manifest = load_json(args.manifest, "fusion manifest")
        items, identifiers = validate_manifest(manifest, source)
        report = load_json(args.report, "fusion report")
        results = validate_report(report, identifiers)
        failed = [item["id"] for item in results if not item["passed"]]
        if failed:
            raise ValueError("failed fusion interfaces: " + ", ".join(failed))

        passed = sum(item["passed"] for item in results)
        total = len(items)
        coverage = Decimal(passed) * Decimal(100) / Decimal(total)
        if coverage < minimum:
            raise ValueError(
                f"declared-surface coverage {passed}/{total} ({coverage:.2f}%) "
                f"is below the required {minimum}%"
            )
    except (ValueError, InvalidOperation) as error:
        print(f"LIFOX_FUSION_AUDIT=FAIL: {error}", file=sys.stderr)
        return 1

    print(
        f"LIFOX_FUSION_AUDIT=PASS scope=declared-verification-surface "
        f"passed={passed}/{total} coverage={coverage:.2f}% minimum={minimum}%"
    )
    print("Scope is host-side validation only; no ring-0 or whole-library coverage is implied.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
