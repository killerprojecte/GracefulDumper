"""Answer-free synthetic tests for the standalone retrospective scorer."""

from __future__ import annotations

import ast
import contextlib
import copy
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.score_locator import main, score_report


_ROOT = Path(__file__).resolve().parents[2]


def _entry(symbol, addresses, status="unique_candidate", compatibility="manual_review", **extra):
    result = {
        "symbol": symbol,
        "status": status,
        "compatibility": compatibility,
        "candidates": [{"rva": rva, "score": 0.1 + index / 100} for index, rva in enumerate(addresses)],
        "replacement_source": f"fn {symbol}() {{}}" if status == "unique_candidate" and compatibility == "manual_review" else None,
        "reason": "synthetic evidence only",
    }
    result.update(extra)
    return result


class ScoreTests(unittest.TestCase):
    def test_twenty_six_rows_metrics_and_no_unearned_unique_success(self):
        answers = {f"symbol_{index}": 0x1000 + index * 0x20 for index in range(26)}
        entries = [_entry(symbol, [rva]) for symbol, rva in answers.items()]
        entries[1] = _entry("symbol_1", [answers["symbol_1"], 7], "ambiguous")
        entries[2] = _entry("symbol_2", [7, answers["symbol_2"]], "ambiguous")
        entries[3] = _entry("symbol_3", [7])
        entries[4] = _entry("symbol_4", [], "not_found")
        entries[6] = _entry("symbol_6", [answers["symbol_6"]], compatibility="manual_migration")
        entries[7] = _entry("symbol_7", [answers["symbol_7"], 7])
        entries[8] = _entry("symbol_8", [answers["symbol_8"]], candidate_count=5)
        entries[9] = _entry("symbol_9", [1, 2, 3, 4, 5, answers["symbol_9"]], "ambiguous")
        entries[10] = _entry("symbol_10", [], "unsupported")
        entries[11] = _entry("symbol_11", [])
        del entries[5]
        report = {"functions": entries, "layout": [], "input": {"sha256": "synthetic"}}
        expected = {"functions": answers, "reference_mismatches": {"symbol_3": "Old reference needs ABI revalidation"}}
        before_report, before_expected = copy.deepcopy(report), copy.deepcopy(expected)
        score = score_report(report, expected)
        self.assertEqual(score["summary"]["total"], 26)
        for name, count in {
            "first_choice_correct": 19, "top5_correct": 20, "unique_correct": 16,
            "wrong_unique": 1, "ambiguous": 5, "missed": 4,
            "manual_migration": 1, "reference_mismatch": 1,
        }.items():
            self.assertEqual(score["summary"][name], count, name)
        rows = {row["symbol"]: row for row in score["functions"]}
        for name in ("symbol_1", "symbol_2", "symbol_7", "symbol_8"):
            self.assertTrue(rows[name]["top5_correct"])
            self.assertFalse(rows[name]["unique_correct"])
        self.assertTrue(rows["symbol_7"]["invalid_unique_claim"])
        self.assertTrue(rows["symbol_8"]["invalid_unique_claim"])
        self.assertEqual(rows["symbol_5"]["status"], "missing_entry")
        self.assertFalse(rows["symbol_9"]["top5_correct"])
        self.assertTrue(rows["symbol_6"]["unique_correct"])
        self.assertTrue(rows["symbol_6"]["manual_migration"])
        self.assertEqual(rows["symbol_6"]["emission_status"], "not_emitted")
        self.assertTrue(rows["symbol_3"]["reference_mismatch"])
        self.assertTrue(rows["symbol_3"]["wrong_unique"])
        self.assertEqual(report, before_report)
        self.assertEqual(expected, before_expected)

    def test_hex_reference_and_candidate_values_are_normalized(self):
        score = score_report(
            {"functions": [_entry("hex_symbol", ["0x00AbCD"])], "layout": []},
            {"functions": {"hex_symbol": "0xabcd"}},
        )
        self.assertTrue(score["functions"][0]["unique_correct"])
        self.assertEqual(score["functions"][0]["expected_rva"], 43981)
        self.assertEqual(score["functions"][0]["candidate_rvas_hex"], ["0xABCD"])

    def test_candidate_order_is_not_sorted_using_scores_or_expected(self):
        entry = _entry("ordered", [10, 20], "ambiguous")
        entry["candidates"][0]["score"] = 0.01
        entry["candidates"][1]["score"] = 0.99
        score = score_report({"functions": [entry]}, {"functions": {"ordered": 20}})
        row = score["functions"][0]
        self.assertFalse(row["first_choice_correct"])
        self.assertTrue(row["top5_correct"])
        self.assertFalse(row["unique_correct"])
        self.assertEqual(row["candidate_rvas"], [10, 20])

    def test_reference_annotation_never_forgives_a_different_unique_address(self):
        report = {"functions": [_entry("resolver", [77], compatibility="manual_migration")]}
        reference = {"functions": {"resolver": 88}, "reference_mismatches": {"resolver": "Unsafe historical mapping"}}
        row = score_report(report, reference)["functions"][0]
        self.assertTrue(row["reference_mismatch"])
        self.assertTrue(row["wrong_unique"])
        self.assertFalse(row["unique_correct"])
        self.assertEqual(row["emission_status"], "not_emitted")
        self.assertFalse(score_report(report, {"functions": {"resolver": 88}})["functions"][0]["reference_mismatch"])

    def test_none_source_is_not_emitted_despite_unique_correct_address(self):
        score = score_report(
            {"functions": [_entry("no_code", [16], replacement_source=None)]},
            {"functions": {"no_code": 16}},
        )
        row = score["functions"][0]
        self.assertTrue(row["unique_correct"])
        self.assertTrue(row["not_emitted"])
        self.assertEqual(row["emission_status"], "not_emitted")
        self.assertEqual(score["summary"]["not_emitted"], 1)

    def test_related_initializing_wrapper_is_not_a_target_candidate(self):
        entry = _entry(
            "resolver", [0x1234], candidate_count=1, role="internal_resolver",
            related_candidates=[{"rva": 0x5678, "role": "initializing_wrapper"}],
        )
        score = score_report({"functions": [entry]}, {"functions": {"resolver": 0x1234}})
        row = score["functions"][0]
        self.assertTrue(row["unique_correct"])
        self.assertFalse(row["ambiguous"])
        self.assertEqual(row["candidate_rvas"], [0x1234])
        wrapper_reference = score_report(
            {"functions": [entry]}, {"functions": {"resolver": 0x5678}},
        )["functions"][0]
        self.assertTrue(wrapper_reference["wrong_unique"])
        self.assertFalse(wrapper_reference["top5_correct"])

    def test_only_related_wrapper_is_still_a_missed_internal_resolver(self):
        entry = _entry(
            "resolver", [], status="not_found", candidate_count=0,
            related_candidates=[{"rva": 0x5678, "role": "initializing_wrapper"}],
        )
        row = score_report({"functions": [entry]}, {"functions": {"resolver": 0x5678}})["functions"][0]
        self.assertTrue(row["missed"])
        self.assertFalse(row["top5_correct"])
        self.assertTrue(row["not_emitted"])

    def test_duplicate_or_zero_declared_count_does_not_establish_unique(self):
        report = {"functions": [
            _entry("duplicates", [1, 1]),
            _entry("count_zero", [2], candidate_count=0),
        ]}
        score = score_report(report, {"functions": {"duplicates": 1, "count_zero": 2}})
        self.assertEqual(score["summary"]["unique_correct"], 0)
        self.assertTrue(all(row["invalid_unique_claim"] for row in score["functions"]))

    def test_layout_constraints_match_decoded_or_explicit_fields_recursively(self):
        report = {"functions": [], "layout": [
            _entry("field", [1], decoded={"offset": 24, "expression": {"width": 8, "unused": True}}),
            _entry("ambiguous_field", [2, 3], "ambiguous", decoded={"offset": 24}),
            _entry("wrong", [4], decoded={"offset": 9}),
            _entry("migration", [], "unsupported", "manual_migration"),
        ]}
        expected = {"functions": {}, "layout": {
            "field": {"offset": "0x18", "expression": {"width": 8}, "status": "unique_candidate"},
            "ambiguous_field": {"decoded": {"offset": 24}},
            "wrong": {"offset": 24},
            "migration": {"offset": 24},
            "absent": {"offset": 24},
        }}
        score = score_report(report, expected)
        self.assertEqual(score["layout"]["summary"], {
            "total": 5, "constraints_match": 2, "unique_correct": 1, "wrong_unique": 1,
            "ambiguous": 1, "missed": 2, "manual_migration": 1, "not_emitted": 3,
        })
        rows = {row["symbol"]: row for row in score["layout"]["items"]}
        self.assertTrue(rows["ambiguous_field"]["constraints_match"])
        self.assertFalse(rows["ambiguous_field"]["unique_correct"])
        self.assertEqual(rows["wrong"]["failures"], ["wrong.offset: value mismatch"])
        self.assertEqual(report["layout"][0]["decoded"]["offset"], 24)

    def test_layout_lists_types_and_numeric_representation(self):
        report = {"functions": [], "layout": [
            _entry("row", [1], decoded={"values": ["0x10", 32], "width": True}),
        ]}
        expected = {"functions": {}, "layout": {"row": {"values": [16, "0x20"], "width": 1}}}
        row = score_report(report, expected)["layout"]["items"][0]
        self.assertEqual(row["failures"], ["row.width: value mismatch"])

    def test_unreferenced_report_functions_are_not_silently_added_to_denominator(self):
        report = {"functions": [_entry("known", [1]), _entry("extra", [2])]}
        score = score_report(report, {"functions": {"known": 1}})
        self.assertEqual(score["summary"]["total"], 1)
        self.assertEqual(score["unscored_report_functions"], ["extra"])
        self.assertFalse(score["evaluation"]["blind_test"])
        self.assertEqual(score["evaluation"]["mode"], "retrospective_not_blind")
        self.assertIn("Both", score["evaluation"]["notice"])

    def test_invalid_references_and_duplicate_symbols_fail_explicitly(self):
        for invalid in (True, -1, 2.5, "not-an-rva", None):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                score_report({"functions": []}, {"functions": {"bad": invalid}})
        for expected in ({}, {"functions": []}, {"functions": {}, "layout": {"x": {}}}):
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                score_report({"functions": []}, expected)
        with self.assertRaises(ValueError):
            score_report({"functions": [_entry("same", [1]), _entry("same", [1])]}, {"functions": {"same": 1}})

    def test_cli_freezes_and_parses_report_before_reading_expected(self):
        report_bytes = json.dumps({"functions": [_entry("frozen", [17])]}).encode()
        expected_bytes = json.dumps({"functions": {"frozen": 17}}).encode()
        events = []
        real_loads = json.loads

        def read_bytes(path):
            events.append("read:" + path.name)
            return report_bytes if path.name == "report.json" else expected_bytes

        def load_json(content):
            events.append("parse:report" if content == report_bytes else "parse:expected")
            return real_loads(content)

        output = io.StringIO()
        with mock.patch.object(Path, "read_bytes", read_bytes), mock.patch("tools.score_locator.json.loads", side_effect=load_json), contextlib.redirect_stdout(output):
            self.assertEqual(main(["--report", "report.json", "--expected", "expected.json"]), 0)
        self.assertEqual(events, ["read:report.json", "parse:report", "read:expected.json", "parse:expected"])
        score = real_loads(output.getvalue())
        self.assertEqual(score["evaluation"]["frozen_report_sha256"], hashlib.sha256(report_bytes).hexdigest())
        self.assertTrue(score["evaluation"]["report_frozen_before_expected_read"])

    def test_standalone_cli_outputs_json_without_modifying_either_input(self):
        with tempfile.TemporaryDirectory(prefix="zzz-score-test-") as temporary:
            root = Path(temporary)
            report_path, expected_path = root / "report.json", root / "expected.json"
            out = root / "scores" / "score.json"
            report_path.write_text(json.dumps({"functions": [_entry("cli", [33])]}), encoding="utf-8")
            expected_path.write_text(json.dumps({"functions": {"cli": "0x21"}}), encoding="utf-8")
            before = report_path.read_bytes(), expected_path.read_bytes()
            run = subprocess.run([
                sys.executable, "-B", str(_ROOT / "tools" / "score_locator.py"),
                "--report", str(report_path), "--expected", str(expected_path), "--out", str(out),
            ], capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stdout, "")
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["summary"]["unique_correct"], 1)
            self.assertEqual((report_path.read_bytes(), expected_path.read_bytes()), before)
            for protected in (report_path, expected_path):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                    main(["--report", str(report_path), "--expected", str(expected_path), "--out", str(protected)])
                self.assertEqual(caught.exception.code, 2)
            self.assertEqual((report_path.read_bytes(), expected_path.read_bytes()), before)

    def test_engine_and_analysis_cli_do_not_import_scoring_module(self):
        paths = [_ROOT / "tools" / "zzz_locator.py"] + list((_ROOT / "tools" / "zzz_locator").glob("*.py"))
        for path in paths:
            with self.subTest(path=path):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                imported = []
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        imported.extend(alias.name for alias in node.names)
                    elif isinstance(node, ast.ImportFrom):
                        imported.append(node.module or "")
                        imported.extend(alias.name for alias in node.names)
                self.assertFalse(any("score_locator" in name.split(".") for name in imported))
        scorer = ast.parse((_ROOT / "tools" / "score_locator.py").read_text(encoding="utf-8"))
        self.assertFalse(any(
            isinstance(node, ast.ImportFrom) and node.module and "zzz_locator" in node.module
            for node in ast.walk(scorer)
        ))


if __name__ == "__main__":
    unittest.main()
