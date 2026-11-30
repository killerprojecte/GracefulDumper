#!/usr/bin/env python3
"""Retrospective scoring of frozen reports; never imported by the locator engine.

Expected references contain functions: {symbol: integer_or_hex_RVA}, optionally
layout: {symbol: recursively_matched_constraints}. Layout constraints match row
fields first and decoded fields otherwise. Explicit reference_mismatches:
{symbol: reason} can document an unsafe old reference, but never excuse a wrong
unique result. No reference values, sample names or version dispatch live here.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


_METRICS = (
    "first_choice_correct", "top5_correct", "unique_correct", "wrong_unique",
    "ambiguous", "missed", "manual_migration", "reference_mismatch", "not_emitted",
)


def _rva(value: Any, context: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{context}: an RVA must be an integer or hexadecimal string")
    if isinstance(value, int):
        result = value
    elif isinstance(value, str):
        try:
            result = int(value, 16 if value.lower().startswith("0x") else 10)
        except ValueError as error:
            raise ValueError(f"{context}: invalid RVA {value!r}") from error
    else:
        raise ValueError(f"{context}: an RVA must be an integer or hexadecimal string")
    if result < 0:
        raise ValueError(f"{context}: an RVA must be nonnegative")
    return result


def _index(entries: Any, group: str) -> dict[str, dict]:
    if not isinstance(entries, list):
        raise ValueError(f"report.{group} must be a list")
    result = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("symbol"), str):
            raise ValueError(f"report.{group}: every entry needs a string symbol")
        symbol = entry["symbol"]
        if symbol in result:
            raise ValueError(f"report.{group}: duplicate symbol {symbol!r}")
        result[symbol] = entry
    return result


def _emission(entry: dict | None) -> str:
    if entry is None:
        return "not_emitted"
    source = entry.get("replacement_source")
    if (
        isinstance(source, str) and source.strip()
        and entry.get("status") == "unique_candidate"
        and entry.get("compatibility") == "manual_review"
    ):
        return "emitted"
    return "not_emitted"


def _function_item(symbol: str, reference: Any, entry: dict | None, mismatch: Any) -> dict:
    expected_rva = _rva(reference, f"expected.functions.{symbol}")
    status = entry.get("status", "not_found") if entry else "missing_entry"
    compatibility = entry.get("compatibility") if entry else None
    candidates = entry.get("candidates", []) if entry else []
    if not isinstance(candidates, list):
        raise ValueError(f"report.functions.{symbol}.candidates must be a list")
    addresses = []
    for index, candidate in enumerate(candidates):
        if not isinstance(candidate, dict) or "rva" not in candidate:
            raise ValueError(f"report.functions.{symbol}.candidates[{index}] needs an RVA")
        addresses.append(_rva(candidate["rva"], f"report.functions.{symbol}.candidates[{index}]"))
    declared_count = entry.get("candidate_count") if entry else None
    if declared_count is not None:
        declared_count = _rva(declared_count, f"report.functions.{symbol}.candidate_count")
    genuinely_unique = (
        status == "unique_candidate" and len(addresses) == 1
        and declared_count in (None, 1)
    )
    first_correct = bool(addresses) and addresses[0] == expected_rva
    invalid_unique = status == "unique_candidate" and not genuinely_unique
    emitted = _emission(entry)
    return {
        "symbol": symbol,
        "expected_rva": expected_rva,
        "expected_rva_hex": f"0x{expected_rva:X}",
        "candidate_rvas": addresses,
        "candidate_rvas_hex": [f"0x{rva:X}" for rva in addresses],
        "declared_candidate_count": declared_count,
        "status": status,
        "compatibility": compatibility,
        "genuinely_unique": genuinely_unique,
        "invalid_unique_claim": invalid_unique,
        "first_choice_correct": first_correct,
        "top5_correct": expected_rva in addresses[:5],
        "unique_correct": genuinely_unique and first_correct,
        "wrong_unique": genuinely_unique and not first_correct,
        "ambiguous": status == "ambiguous" or len(addresses) > 1
        or (declared_count is not None and declared_count > 1)
        or (invalid_unique and bool(addresses)),
        "missed": not addresses,
        "manual_migration": compatibility == "manual_migration",
        "reference_mismatch": bool(mismatch),
        "reference_mismatch_reason": str(mismatch) if mismatch else None,
        "not_emitted": emitted == "not_emitted",
        "emission_status": emitted,
        "reason": entry.get("reason", "") if entry else "Report has no entry for expected symbol",
        "candidates": copy.deepcopy(candidates),
    }


def _constraint_failures(actual: Any, expected: Any, path: str) -> list[str]:
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return [path + ": expected an object"]
        failures = []
        for key, value in expected.items():
            if key not in actual:
                failures.append(path + "." + key + ": missing")
            else:
                failures.extend(_constraint_failures(actual[key], value, path + "." + key))
        return failures
    if isinstance(expected, list):
        if not isinstance(actual, list) or len(actual) != len(expected):
            return [path + ": list length/type mismatch"]
        return [
            failure
            for index, value in enumerate(expected)
            for failure in _constraint_failures(actual[index], value, f"{path}[{index}]")
        ]
    # Normalize hex-vs-integer representations without reinterpreting arbitrary strings.
    if isinstance(expected, str) and expected.lower().startswith("0x"):
        try:
            expected = _rva(expected, path)
            actual = _rva(actual, path)
        except ValueError:
            return [path + ": value mismatch"]
    elif isinstance(expected, int) and not isinstance(expected, bool):
        if isinstance(actual, str):
            try:
                actual = _rva(actual, path)
            except ValueError:
                return [path + ": value mismatch"]
    if type(actual) is not type(expected) or actual != expected:
        return [path + ": value mismatch"]
    return []


def _layout_item(symbol: str, expected: Any, entry: dict | None) -> dict:
    if not isinstance(expected, dict) or not expected:
        raise ValueError(f"expected.layout.{symbol} must be a non-empty constraint object")
    failures = []
    if entry is None:
        failures = [symbol + ": missing report entry"]
    else:
        decoded = entry.get("decoded", {})
        for key, value in expected.items():
            if key in entry:
                actual = entry[key]
            elif isinstance(decoded, dict) and key in decoded:
                actual = decoded[key]
            else:
                failures.append(symbol + "." + key + ": missing")
                continue
            failures.extend(_constraint_failures(actual, value, symbol + "." + key))
    status = entry.get("status", "not_found") if entry else "missing_entry"
    matched = not failures
    emitted = _emission(entry)
    return {
        "symbol": symbol,
        "expected": copy.deepcopy(expected),
        "decoded": copy.deepcopy(entry.get("decoded")) if entry else None,
        "status": status,
        "compatibility": entry.get("compatibility") if entry else None,
        "constraints_match": matched,
        "unique_correct": status == "unique_candidate" and matched,
        "wrong_unique": status == "unique_candidate" and not matched,
        "ambiguous": status == "ambiguous",
        "missed": entry is None or status in ("not_found", "unsupported"),
        "manual_migration": bool(entry and entry.get("compatibility") == "manual_migration"),
        "not_emitted": emitted == "not_emitted",
        "emission_status": emitted,
        "failures": failures,
    }


def _summary(items: list[dict], metrics: tuple[str, ...]) -> dict:
    return {"total": len(items), **{key: sum(bool(row[key]) for row in items) for key in metrics}}


def score_report(report: dict, expected: dict) -> dict:
    """Compare already-frozen observations to references without mutating either.

    Candidate ordering is taken literally from the report, not re-ranked by score.
    First/Top5 correctness is candidate recall, not a directly usable result.
    Unique correctness is address/semantic correctness, never an ABI guarantee.
    Missing means no function candidate (or absent layout/unsupported layout).
    """
    if not isinstance(report, dict) or not isinstance(expected, dict):
        raise ValueError("report and expected must be JSON objects")
    references = expected.get("functions")
    layout_references = expected.get("layout", {})
    mismatches = expected.get("reference_mismatches", {})
    if not isinstance(references, dict):
        raise ValueError("expected.functions must be an object")
    if not isinstance(layout_references, dict) or not isinstance(mismatches, dict):
        raise ValueError("expected.layout and expected.reference_mismatches must be objects")
    functions = _index(report.get("functions", []), "functions")
    layout = _index(report.get("layout", []), "layout")
    items = [
        _function_item(symbol, reference, functions.get(symbol), mismatches.get(symbol))
        for symbol, reference in references.items()
    ]
    layout_items = [
        _layout_item(symbol, reference, layout.get(symbol))
        for symbol, reference in layout_references.items()
    ]
    return {
        "schema_version": 1,
        "evaluation": {
            "mode": "retrospective_not_blind",
            "blind_test": False,
            "notice": "Both supplied samples are retrospective evaluations, not blind tests.",
            "candidate_order": "as_reported; never re-ranked using expected answers",
            "reference_mismatch_policy": "Annotation only; alternative addresses are never accepted or forgiven.",
            "abi_policy": "Address/semantic matches do not certify ABI safety; manual migration is counted separately.",
        },
        "input": copy.deepcopy(report.get("input", {})),
        "summary": _summary(items, _METRICS),
        "functions": items,
        "layout": {
            "summary": _summary(layout_items, (
                "constraints_match", "unique_correct", "wrong_unique", "ambiguous",
                "missed", "manual_migration", "not_emitted",
            )),
            "items": layout_items,
        },
        "unscored_report_functions": [symbol for symbol in functions if symbol not in references],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="冻结定位报告的事后回溯评分；不是盲测，不参与定位。")
    parser.add_argument("--report", required=True, type=Path, help="已冻结的 report.json")
    parser.add_argument("--expected", required=True, type=Path, help="评分用参考答案 JSON；不传给定位引擎")
    parser.add_argument("--out", type=Path, help="可选评分 JSON；省略时输出到标准输出")
    args = parser.parse_args(argv)
    try:
        if args.out is not None:
            resolved = args.out.resolve()
            if args.out.is_symlink() or resolved in {args.report.resolve(), args.expected.resolve()}:
                raise ValueError("评分输出不能覆盖报告或参考答案")
            if args.out.exists() and any(
                args.out.samefile(path) for path in (args.report, args.expected) if path.exists()
            ):
                raise ValueError("评分输出不能通过硬链接覆盖报告或参考答案")
        # Freeze all report bytes and parse observations BEFORE reading any answer.
        frozen = args.report.read_bytes()
        report = json.loads(frozen)
        frozen_sha256 = hashlib.sha256(frozen).hexdigest()
        expected = json.loads(args.expected.read_bytes())
        result = score_report(report, expected)
        result["evaluation"]["frozen_report_sha256"] = frozen_sha256
        result["evaluation"]["report_frozen_before_expected_read"] = True
        content = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        if args.out is None:
            print(content, end="")
        else:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(content, encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.exit(2, f"评分失败：{error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
