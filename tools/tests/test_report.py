"""Synthetic, binary-independent tests for safe locator report rendering."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from tools.zzz_locator.report import write_report


def _entry(symbol: str, source: str | None = None, **overrides) -> dict:
    entry = {
        "symbol": symbol,
        "target_file": "il2cpp/src/ffi.rs",
        "status": "unique_candidate",
        "compatibility": "manual_review",
        "candidates": [
            {
                "rva": 0x1234,
                "score": 0.99,
                "evidence": ["instruction shape", "cross-reference"],
                "section": ".text",
                "file_offset": 0x634,
                "extra": {"preserved": True},
            }
        ],
        "replacement_source": source,
        "evidence": ["multiple independent signatures"],
        "reason": "Unique independently checked candidate",
    }
    entry.update(overrides)
    return entry


def _report() -> dict:
    return {
        "schema_version": 1,
        "input": {
            "path": "GameAssembly.dll",
            "sha256": "0123456789abcdef" * 4,
            "size": 0x800000,
            "image_base": 0x180000000,
            "image_size": 0x900000,
        },
        "analysis": {"seconds": 1.25, "warnings": ["Validate ABI manually"]},
        "functions": [
            _entry(
                "il2cpp_domain_get",
                'il2cpp_import! {\n    fn il2cpp_domain_get() -> *mut Il2CppDomain = 0x1234;\n}',
            )
        ],
        "layout": [
            _entry("FIELD_OFFSET", "const FIELD_OFFSET: usize = 0x20;"),
            _entry(
                "read_field",
                "pub unsafe fn read_field(ptr: *const u8) -> u8 {\n    unsafe { *ptr.add(FIELD_OFFSET) }\n}",
            ),
        ],
        "protocol": [
            _entry(
                f"PROTO_{index}",
                f'pub const PROTO_{index}: &str = "message_{index}";',
                target_file="dumper/src/proto_names.rs",
            )
            for index in range(6)
        ],
    }


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="zzz-report-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.destination = self.root / "reports" / "sample"
        self.report = _report()

    def generate(self):
        return write_report(self.report, self.destination)

    def test_fixed_artifact_paths_and_directory_creation(self):
        paths = self.generate()
        self.assertEqual(
            [path.name for path in paths],
            ["report.json", "report.html", "ffi.replace.rs", "proto-names.replace.rs"],
        )
        self.assertTrue(all(path.is_file() for path in paths))
        self.assertEqual(set(self.destination.iterdir()), set(paths))
        self.assertEqual(write_report(self.report, str(self.destination)), paths)

    def test_json_preserves_input_target_candidates_and_original_object(self):
        before = copy.deepcopy(self.report)
        self.generate()
        restored = json.loads((self.destination / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(restored, before)
        self.assertEqual(self.report, before)
        self.assertIsNot(restored["functions"][0], before["functions"][0])

    def test_rust_contains_complete_blocks_in_function_then_layout_order(self):
        self.generate()
        rust = (self.destination / "ffi.replace.rs").read_text(encoding="utf-8")
        entries = self.report["functions"] + self.report["layout"]
        positions = []
        for entry in entries:
            self.assertIn(entry["replacement_source"], rust)
            positions.append(rust.index(entry["replacement_source"]))
            self.assertIn("// target_file: " + entry["target_file"], rust)
            self.assertIn("// symbol: " + entry["symbol"], rust)
        self.assertEqual(sorted(positions), positions)
        self.assertIn(self.report["input"]["sha256"], rust)
        self.assertIn("// candidate[0]:", rust)
        self.assertIn("file_offset", rust)
        self.assertIn("// status: unique_candidate", rust)
        self.assertIn("// evidence: multiple independent signatures", rust)
        self.assertIn("NEVER overwrite a whole source file", rust)
        self.assertIn("does NOT establish ABI", rust)

    def test_all_six_protocol_entries_are_listed_and_full_constants_retained(self):
        self.report["protocol"][3].update(
            replacement_source=None, status="not_found", reason="No protocol name recovered"
        )
        self.generate()
        rust = (self.destination / "proto-names.replace.rs").read_text(encoding="utf-8")
        for index, entry in enumerate(self.report["protocol"]):
            self.assertIn(f"// symbol: PROTO_{index}\n", rust)
            if index == 3:
                self.assertIn("// UNRESOLVED: PROTO_3 No protocol name recovered", rust)
                self.assertNotIn("pub const PROTO_3", rust)
                self.assertNotIn('= "";', rust)
            else:
                self.assertIn(entry["replacement_source"], rust)

    def test_all_disallowed_sources_are_null_with_diagnostics_and_comment_only(self):
        self.report["functions"] = [
            _entry("ambiguous", "fn guessed_ambiguous() {}", status="ambiguous"),
            _entry("not_found", "fn guessed_missing() {}", status="not_found"),
            _entry("unsupported", "fn guessed_unsupported() {}", status="unsupported"),
            _entry("migration", "fn guessed_migration() {}", compatibility="manual_migration"),
            _entry("bad_abi", "fn guessed_bad_abi() {}", compatibility="unsupported"),
            _entry("no_source", None),
            _entry("blank", " \n\t"),
            _entry("wrong_type", 1234),
        ]
        self.report["layout"] = [
            _entry("LAYOUT_GUESS", "const GUESSED: usize = 1;", status="ambiguous")
        ]
        self.report["protocol"] = [
            _entry("PROTOCOL_GUESS", 'const GUESSED: &str = "oops";', status="ambiguous")
        ]
        original = copy.deepcopy(self.report)
        self.generate()
        restored = json.loads((self.destination / "report.json").read_text(encoding="utf-8"))
        for group in ("functions", "layout", "protocol"):
            for entry, initial in zip(restored[group], original[group]):
                self.assertIsNone(entry["replacement_source"])
                self.assertEqual(entry["candidates"], initial["candidates"])
                self.assertEqual(entry["reason"], initial["reason"])
                if initial["replacement_source"] is not None:
                    self.assertIn("Suppressed replacement_source", entry["replacement_diagnostics"][-1])
        for name in ("ffi.replace.rs", "proto-names.replace.rs"):
            text = (self.destination / name).read_text(encoding="utf-8")
            self.assertTrue(all(not line.strip() or line.startswith("//") for line in text.splitlines()))
            self.assertNotIn("fn guessed", text)
            self.assertNotIn("const GUESSED", text)
        self.assertEqual(self.report, original)

    def test_no_selection_is_synthesized_from_the_highest_scoring_candidate(self):
        entry = _entry("ambiguous", None, status="ambiguous")
        entry["candidates"].append(dict(entry["candidates"][0], score=1.0, rva=0x9999))
        self.report["functions"] = [entry]
        self.report["layout"] = []
        self.generate()
        text = (self.destination / "ffi.replace.rs").read_text(encoding="utf-8")
        self.assertIn("// UNRESOLVED: ambiguous", text)
        self.assertIn("// candidate[1]:", text)
        self.assertTrue(all(not line.strip() or line.startswith("//") for line in text.splitlines()))

    def test_internal_resolver_and_related_wrapper_have_distinct_report_roles(self):
        source = (
            'pub unsafe fn resolver(ty: *const u8) -> *const u8 {\n'
            '    type Native = unsafe extern "fastcall" fn(*const u8, bool) -> *const u8;\n'
            '    std::mem::transmute::<usize, Native>(base() + 0x1234)(ty, true)\n'
            '}'
        )
        entry = _entry(
            "resolver", source, candidate_count=1, role="internal_resolver",
            abi={"second_argument": True, "evidence": ["reachable tailcall consumes DL"]},
            related_candidates=[{
                "rva": 0x9999, "role": "initializing_wrapper", "resolver_rva": 0x1234,
                "evidence": ["sets DL then initializes the returned class"],
            }],
        )
        self.report["functions"] = [entry]
        self.generate()
        restored = json.loads((self.destination / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(restored["functions"][0], entry)
        self.assertEqual(len(restored["functions"][0]["candidates"]), 1)
        rust = (self.destination / "ffi.replace.rs").read_text(encoding="utf-8")
        self.assertIn(source, rust)
        self.assertIn('// role: "internal_resolver"', rust)
        self.assertIn("// abi:", rust)
        self.assertIn("// related_candidate[0]:", rust)
        self.assertNotIn("// candidate[1]:", rust)
        self.assertIn("initializing_wrapper", rust)
        self.assertIn("reachable tailcall consumes DL", rust)
        document = (self.destination / "report.html").read_text(encoding="utf-8")
        self.assertIn("internal_resolver", document)
        self.assertIn("initializing_wrapper", document)
        self.assertIn("second_argument", document)

    def test_related_wrapper_does_not_authorize_unverified_resolver_source(self):
        self.report["functions"] = [_entry(
            "resolver", "fn must_not_be_emitted() {}", compatibility="manual_migration",
            role="internal_resolver", abi={"status": "unproven"},
            related_candidates=[{"rva": 0x9999, "role": "initializing_wrapper"}],
        )]
        self.generate()
        rust = (self.destination / "ffi.replace.rs").read_text(encoding="utf-8")
        self.assertIn("// UNRESOLVED: resolver", rust)
        self.assertNotIn("fn must_not_be_emitted", rust)
        self.assertIn("initializing_wrapper", rust)

    def test_html_escapes_all_external_fields_and_is_static_self_contained(self):
        payload = '</pre><script>alert("x")</script><img src=x onerror="boom">&\''
        entry = self.report["functions"][0]
        for field in ("symbol", "target_file", "reason"):
            entry[field] = payload
        entry["evidence"] = [payload]
        entry["candidates"][0]["section"] = payload
        entry["candidates"][0]["evidence"] = [payload]
        entry["replacement_source"] = "// " + payload
        self.report["input"]["path"] = payload
        self.report["analysis"]["warnings"] = [payload]
        self.generate()
        document = (self.destination / "report.html").read_text(encoding="utf-8")
        self.assertNotIn(payload, document)
        self.assertNotIn("<script", document)
        self.assertNotIn("<img", document)
        self.assertNotIn("<link", document)
        self.assertNotIn("<iframe", document)
        self.assertIn("&lt;script&gt;", document)
        self.assertIn("&quot;", document)
        self.assertIn("&#x27;", document)
        self.assertIn("&amp;", document)
        self.assertIn("Content-Security-Policy", document)

    def test_rust_metadata_cannot_inject_code_via_line_or_unicode_controls(self):
        payload = "name\r\nfn injected() {}\t\u2028fn unicode_injected() {}\u2029\x85\x00\u202e"
        entry = _entry(payload, None, status="not_found", target_file=payload, reason=payload)
        entry["evidence"] = [payload]
        entry["candidates"][0]["section"] = payload
        entry["role"] = payload
        entry["abi"] = {"evidence": payload}
        entry["related_candidates"] = [{"role": payload, "evidence": [payload]}]
        self.report["input"]["sha256"] = payload
        self.report["functions"] = [entry]
        self.report["layout"] = []
        self.report["protocol"] = [copy.deepcopy(entry)]
        self.generate()
        for name in ("ffi.replace.rs", "proto-names.replace.rs"):
            text = (self.destination / name).read_text(encoding="utf-8")
            self.assertTrue(all(not line.strip() or line.startswith("//") for line in text.splitlines()))
            for forbidden in ("\r", "\t", "\u2028", "\u2029", "\x85", "\x00", "\u202e"):
                self.assertNotIn(forbidden, text)
            self.assertIn("\\x0a", text)
            self.assertIn("\\u2028", text)

    def test_target_source_file_and_input_binary_are_not_modified(self):
        source = self.root / "ffi.rs"
        binary = self.root / "GameAssembly.dll"
        source.write_bytes(b"// original source\r\n")
        binary.write_bytes(b"MZ\x00test-binary")
        self.report["input"]["path"] = str(binary)
        self.report["functions"][0]["target_file"] = str(source)
        self.generate()
        self.assertEqual(source.read_bytes(), b"// original source\r\n")
        self.assertEqual(binary.read_bytes(), b"MZ\x00test-binary")

    def test_rejects_existing_source_tree_and_child_output(self):
        source_dir = self.root / "il2cpp" / "src"
        source_dir.mkdir(parents=True)
        for destination in (source_dir, source_dir / "generated-report"):
            with self.subTest(destination=destination), self.assertRaises(ValueError):
                write_report(self.report, destination)
        self.assertFalse((source_dir / "report.json").exists())
        self.assertFalse((source_dir / "generated-report").exists())

    def test_rejects_directory_containing_source_files(self):
        destination = self.root / "implementation"
        destination.mkdir()
        source = destination / "ffi.rs"
        source.write_text("// original", encoding="utf-8")
        with self.assertRaises(ValueError):
            write_report(self.report, destination)
        self.assertEqual(list(destination.iterdir()), [source])

    def test_rejects_output_that_aliases_target_or_input(self):
        for field in ("target", "input"):
            with self.subTest(field=field):
                report = _report()
                protected = self.destination / "report.json"
                if field == "target":
                    report["functions"][0]["target_file"] = str(protected)
                else:
                    report["input"]["path"] = str(protected)
                with self.assertRaises(ValueError):
                    write_report(report, self.destination)
        self.assertFalse(self.destination.exists())

    def test_rejects_output_file_symlink_without_touching_source(self):
        self.destination.mkdir(parents=True)
        source = self.root / "original.rs"
        source.write_text("// must stay unchanged", encoding="utf-8")
        alias = self.destination / "ffi.replace.rs"
        try:
            alias.symlink_to(source)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symlinks unavailable: {error}")
        with self.assertRaises(ValueError):
            self.generate()
        self.assertEqual(source.read_text(encoding="utf-8"), "// must stay unchanged")
        self.assertFalse((self.destination / "report.json").exists())

    def test_regenerating_hardlinked_artifact_does_not_modify_other_file(self):
        self.destination.mkdir(parents=True)
        source = self.root / "original.rs"
        source.write_bytes(b"// original source must not be truncated\n")
        alias = self.destination / "ffi.replace.rs"
        try:
            alias.hardlink_to(source)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Hard links unavailable: {error}")
        self.generate()
        self.assertEqual(source.read_bytes(), b"// original source must not be truncated\n")
        self.assertIn("FFI/layout", alias.read_text(encoding="utf-8"))
        self.assertFalse(alias.samefile(source))
        self.assertFalse(list(self.destination.glob(".zzz-report-*")))

    def test_rejects_non_directory_and_directory_instead_of_output_file(self):
        file_destination = self.root / "not-a-directory"
        file_destination.write_text("untouched", encoding="utf-8")
        with self.assertRaises(ValueError):
            write_report(self.report, file_destination)
        self.destination.mkdir(parents=True)
        (self.destination / "report.html").mkdir()
        with self.assertRaises(ValueError):
            self.generate()
        self.assertFalse((self.destination / "report.json").exists())


if __name__ == "__main__":
    unittest.main()
