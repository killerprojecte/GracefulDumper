"""Synthetic x64 tests: no game files, process access, dumps or existing FFI."""
from __future__ import annotations

import copy
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from tools.zzz_locator.semantics import (
    LAYOUT_CHECKLIST, PROTOCOL_SYMBOLS, extract_layout, protocol_items,
    summarize_accessor,
)


class SyntheticImage:
    def __init__(self, functions: dict[int, str]):
        self.functions = {rva: bytes.fromhex(data) for rva, data in functions.items()}
        self.image_base = 0x180000000
        self.image_size = 0x10000
        self.exports = {}
        self.sections = ()

    def read(self, rva, size):
        for start, data in self.functions.items():
            if start <= rva and rva + size <= start + len(data):
                return data[rva - start:rva - start + size]
        raise ValueError("unbacked synthetic bytes")

    def is_executable(self, rva):
        return any(start <= rva < start + len(data) for start, data in self.functions.items())

    def section_at(self, rva):
        return None

    def function_bounds(self, rva):
        return next(((start, start + len(data)) for start, data in self.functions.items()
                     if start <= rva < start + len(data)), None)


def function(symbol, rva, status="unique_candidate"):
    return {"symbol": symbol, "status": status, "compatibility": "manual_review",
            "candidates": [{"rva": rva}], "evidence": []}


def by_symbol(layout):
    return {row["symbol"].removeprefix("il2cpp_"): row for row in layout}


def unwrap(expression):
    while expression["kind"] in ("zero_extend", "truncate"):
        expression = expression["value"]
    return expression


class AccessorTests(unittest.TestCase):
    def test_pointer_load(self):
        image = SyntheticImage({0x100: "48 8b 41 38 c3"})
        summary = summarize_accessor(image, 0x100)
        self.assertEqual(summary["status"], "decoded")
        self.assertEqual(summary["expression"]["offset"], 0x38)
        self.assertEqual(summary["expression"]["width"], 8)
        self.assertEqual(summary["evidence"][0]["rva"], 0x100)
        self.assertEqual(summary["evidence"][0]["bytes"], "488b4138")

    def test_xor_and_byte_count_are_decoded_from_instructions(self):
        image = SyntheticImage({0x100: "8b 41 28 35 78 56 34 12 c3", 0x200: "0f b6 41 17 c3"})
        expr = unwrap(summarize_accessor(image, 0x100)["expression"])
        self.assertEqual(expr["kind"], "binary")
        self.assertEqual(expr["op"], "xor")
        self.assertEqual(expr["constant"], 0x12345678)
        row = by_symbol(extract_layout(image, [function("method_get_param_count", 0x200)]))["method_get_arg_count"]
        self.assertEqual(row["status"], "unique_candidate")
        self.assertIn("u8", row["replacement_source"])
        self.assertIn("-> usize", row["replacement_source"])

    def test_zero_extend_keeps_original_word_width(self):
        summary = summarize_accessor(SyntheticImage({0x100: "0f b7 41 26 c3"}), 0x100)
        self.assertEqual(summary["status"], "decoded")
        self.assertEqual(unwrap(summary["expression"])["width"], 2)

    def test_branch_call_partial_write_and_unsupported_fail_closed(self):
        for code in ("74 01 c3 c3", "e8 00 00 00 00 c3", "b0 07 c3", "48 f7 e1 c3", "48 8b 04 91 c3"):
            with self.subTest(code=code):
                self.assertEqual(summarize_accessor(SyntheticImage({0x100: code}), 0x100)["status"], "unsupported")

    def test_missing_or_truncated_return_is_unsupported(self):
        for code in ("48 8b 41 38", "48 8b", "c2 08 00"):
            self.assertEqual(summarize_accessor(SyntheticImage({0x100: code}), 0x100)["status"], "unsupported")

    def test_no_read_outside_declared_function(self):
        image = SyntheticImage({0x100: "48 8b 41 38", 0x104: "c3"})
        self.assertEqual(summarize_accessor(image, 0x100)["status"], "unsupported")

    def test_no_stitching_across_adjacent_sections_without_unwind(self):
        class AdjacentSections(SyntheticImage):
            def function_bounds(self, rva):
                return None

            def section_at(self, rva):
                return "text_a" if rva < 0x104 else "text_b"

        image = AdjacentSections({0x100: "48 8b 41 38", 0x104: "c3"})
        self.assertEqual(summarize_accessor(image, 0x100)["status"], "unsupported")

    def test_negative_displacement_and_rotate(self):
        summary = summarize_accessor(SyntheticImage({0x100: "8b 41 f8 c1 c8 09 c3"}), 0x100)
        expr = unwrap(summary["expression"])
        self.assertEqual(expr["op"], "ror")
        self.assertEqual(unwrap(expr["value"])["offset"], -8)

    def test_second_argument_is_explicit_not_relabelled(self):
        summary = summarize_accessor(SyntheticImage({0x100: "48 8b 42 10 c3"}), 0x100)
        self.assertEqual(summary["expression"]["base"]["index"], 1)
        row = by_symbol(extract_layout(SyntheticImage({0x100: "48 8b 42 10 c3"}), [function("class_get_name", 0x100)]))["class_get_name"]
        self.assertEqual(row["status"], "unsupported")


class LayoutTests(unittest.TestCase):
    def test_empty_input_has_complete_explicit_checklist(self):
        rows = extract_layout(SyntheticImage({}), [])
        self.assertEqual({row["symbol"].removeprefix("il2cpp_") for row in rows}, set(LAYOUT_CHECKLIST))
        for row in rows:
            self.assertEqual(row["status"], "unsupported")
            self.assertIsNone(row["replacement_source"])
            self.assertTrue(row["reason"])
            self.assertEqual(row["target_file"], "il2cpp/src/ffi.rs")
        self.assertIn("class_get_type_defition", LAYOUT_CHECKLIST)
        self.assertIn("method_get_arg_type", LAYOUT_CHECKLIST)
        self.assertIn("generic_class_get_generic_container", LAYOUT_CHECKLIST)

    def test_only_unique_function_roots_are_used(self):
        image = SyntheticImage({0x100: "48 8b 41 38 c3"})
        for status in ("ambiguous", "not_found", "unsupported"):
            row = by_symbol(extract_layout(image, [function("class_get_name", 0x100, status)]))["class_get_name"]
            self.assertIsNone(row["replacement_source"])
        root = function("class_get_name", 0x100)
        root["candidates"].append({"rva": 0x100})
        self.assertIsNone(by_symbol(extract_layout(image, [root]))["class_get_name"]["replacement_source"])

    def test_unknown_symbol_does_not_guess_api(self):
        image = SyntheticImage({0x100: "48 8b 41 38 c3"})
        self.assertTrue(all(row["replacement_source"] is None for row in extract_layout(image, [function("something_class_nameish", 0x100)])))

    def test_conflicting_api_offsets_are_ambiguous(self):
        image = SyntheticImage({0x100: "8b 41 24 c3", 0x200: "8b 41 28 c3"})
        rows = extract_layout(image, [function("class_get_token", 0x100), function("class_get_type_token", 0x200)])
        row = by_symbol(rows)["class_get_token"]
        self.assertEqual(row["status"], "ambiguous")
        self.assertIsNone(row["replacement_source"])

    def test_attribute_requires_matching_runtime_static_test(self):
        image = SyntheticImage({0x100: "0f b7 41 26 c3", 0x200: "f6 41 26 10 74 00 c3", 0x300: "f6 41 27 10 c3"})
        getter = function("method_get_flags", 0x100)
        row = by_symbol(extract_layout(image, [getter]))["method_get_attrs"]
        self.assertEqual(row["status"], "unsupported")
        row = by_symbol(extract_layout(image, [getter, function("runtimeinvoke", 0x200)]))["method_get_attrs"]
        self.assertEqual(row["status"], "unique_candidate")
        self.assertEqual(row["decoded"], {"offset": 0x26, "width": 2, "static_mask": 16})
        self.assertIn("-> u32", row["replacement_source"])
        self.assertGreaterEqual(len(row["evidence"]), 3)
        mismatch = by_symbol(extract_layout(image, [getter, function("runtimeinvoke", 0x300)]))["method_get_attrs"]
        self.assertIsNone(mismatch["replacement_source"])

    def test_attribute_does_not_use_clobbered_alias(self):
        # XCHG writes its second operand too. RBX must not retain MethodInfo provenance.
        image = SyntheticImage({0x100: "0f b7 41 26 c3", 0x200: "48 89 cb 48 87 d3 f6 43 26 10 c3"})
        rows = extract_layout(image, [function("method_get_flags", 0x100), function("runtimeinvoke", 0x200)])
        self.assertEqual(by_symbol(rows)["method_get_attrs"]["status"], "unsupported")

    def test_runtimeinvoke_member_passed_to_known_class_init(self):
        image = SyntheticImage({0x200: "48 89 cb 48 8b 4b 30 e8 f4 00 00 00 c3", 0x300: "c3"})
        roots = [function("il2cpp_runtime_invoke", 0x200), function("il2cpp_vm_class_init", 0x300)]
        row = by_symbol(extract_layout(image, roots))["method_get_class"]
        self.assertEqual(row["status"], "unique_candidate")
        self.assertEqual(row["decoded"]["offset"], 0x30)
        self.assertIn("pub unsafe fn il2cpp_method_get_class", row["replacement_source"])
        self.assertIn("-> *const u8", row["replacement_source"])
        # A merely nearby unknown call must not establish declaring-class identity.
        roots[1]["status"] = "ambiguous"
        self.assertIsNone(by_symbol(extract_layout(image, roots))["method_get_class"]["replacement_source"])

    def test_runtimeinvoke_class_member_conflict_suppresses_code(self):
        image = SyntheticImage({0x100: "48 8b 41 38 c3", 0x200: "48 89 cb 48 8b 4b 30 e8 f4 00 00 00 c3", 0x300: "c3"})
        roots = [function("method_get_class", 0x100), function("runtime_invoke", 0x200), function("class_init", 0x300)]
        row = by_symbol(extract_layout(image, roots))["method_get_class"]
        self.assertEqual(row["status"], "ambiguous")
        self.assertIsNone(row["replacement_source"])

    def test_indirect_call_target_is_not_assumed_method_pointer(self):
        image = SyntheticImage({0x100: "48 8b 41 38 ff d0 c3"})
        row = by_symbol(extract_layout(image, [function("runtimeinvoke", 0x100)]))["method_get_address"]
        self.assertEqual(row["status"], "unsupported")
        self.assertIsNone(row["replacement_source"])

    def test_actual_rule_names_integrate_vm_alias_and_shift_bound(self):
        from tools.zzz_locator.rules import RULES
        roots = [function(rule.symbol, 0x100 + index * 0x100) for index, rule in enumerate(RULES)]
        rv = {root["symbol"]: root["candidates"][0]["rva"] for root in roots}
        functions = {address: "c3" for address in rv.values()}
        functions[rv["il2cpp_vm_class_init_methods"]] = (
            "48 89 ce 48 85 c9 74 1f 48 83 c2 08 "
            "0f b7 46 32 48 c1 e0 03 48 03 46 60 48 39 c2 73 00 c3")
        rows = by_symbol(extract_layout(SyntheticImage(functions), roots))
        self.assertGreaterEqual(len(roots), 26)
        self.assertEqual(rows["class_get_methods"]["status"], "unique_candidate")
        self.assertEqual(rows["class_get_methods"]["decoded"],
                         {"table_offset": 0x60, "count_offset": 0x32, "count_width": 2})
        self.assertIn("proof_kind", rows["class_get_methods"]["candidates"][0])

    def test_shift_bound_requires_64bit_scale_and_pointer_stride(self):
        for code in (
            "48 89 ce 48 83 c2 04 0f b7 46 32 48 c1 e0 03 48 03 46 60 48 39 c2 c3",
            "48 89 ce 48 83 c2 08 0f b7 46 32 48 c1 e0 02 48 03 46 60 48 39 c2 c3",
            "48 89 ce 48 83 c2 08 0f b7 46 32 c1 e0 03 48 03 46 60 48 39 c2 c3",
        ):
            rows = by_symbol(extract_layout(SyntheticImage({0x100: code}), [function("il2cpp_vm_class_init_methods", 0x100)]))
            self.assertIsNone(rows["class_get_methods"]["replacement_source"])

    def test_method_pointer_requires_complete_invoker_argument_provenance(self):
        code = ("48 89 cf 48 89 d3 4c 89 c6 4d 85 c9 74 00 "
                "48 8b 4f 20 48 89 fa 49 89 d8 49 89 f1 ff 57 40 c3")
        image = SyntheticImage({0x100: code})
        rows = by_symbol(extract_layout(image, [function("il2cpp_runtime_invoke", 0x100)]))
        row = rows["method_get_address"]
        self.assertEqual(row["status"], "unique_candidate")
        self.assertEqual(row["decoded"]["offset"], 0x20)
        self.assertEqual(row["candidates"][0]["invoker_offset"], 0x40)
        self.assertIn("32isize", row["replacement_source"])
        self.assertNotIn("64isize", row["replacement_source"])
        wrong = code.replace("49 89 f1", "49 89 f9")
        row = by_symbol(extract_layout(SyntheticImage({0x100: wrong}), [function("il2cpp_runtime_invoke", 0x100)]))["method_get_address"]
        self.assertIsNone(row["replacement_source"])

    def test_seventeenth_invoker_conflict_cannot_be_hidden_by_display_limits(self):
        setup = "48 89 cf 48 89 d3 4c 89 c6 "
        invoke = "48 8b 4f 20 48 89 fa 49 89 d8 49 89 f1 ff 57 40 "
        conflicting = invoke.replace("48 8b 4f 20", "48 8b 4f 28")
        # The second case also puts the conflicting pointer load after the old
        # 48-memory-use limit, independently of the old 16-call limit.
        for padding in ("", "48 8b 47 60 " * 20):
            with self.subTest(padded=bool(padding)):
                code = setup + invoke * 16 + padding + conflicting + "c3"
                self.assertLess(len(bytes.fromhex(code)), 4096)
                image = SyntheticImage({0x100: code})
                row = by_symbol(extract_layout(image, [function("il2cpp_runtime_invoke", 0x100)]))["method_get_address"]
                self.assertEqual(row["status"], "ambiguous")
                self.assertIsNone(row["replacement_source"])
                self.assertEqual({item["offset"] for item in row["candidates"]}, {0x20, 0x28})
                self.assertEqual(len(row["candidates"]), 17)
                context = row["decoded_context"]["runtimeinvoke"][0]
                self.assertEqual(len(context["calls"]), 16)
                self.assertEqual(context["display_omitted"]["calls"], 1)
                if padding:
                    self.assertGreater(context["display_omitted"]["memory_uses"], 0)
                    self.assertEqual(len(context["memory_uses"]), 48)

    def test_method_table_and_count_share_index_provenance(self):
        # R8=class.methods, EAX=u16 class.method_count, compare EDX with EAX,
        # read table[RDX]. Every displacement comes from this synthetic code.
        image = SyntheticImage({0x100: "4c 8b 41 58 0f b7 41 2a 39 c2 49 8b 04 d0 c3"})
        row = by_symbol(extract_layout(image, [function("class_initmethods", 0x100)]))["class_get_methods"]
        self.assertEqual(row["status"], "unique_candidate")
        self.assertEqual(row["decoded"], {"table_offset": 0x58, "count_offset": 0x2a, "count_width": 2})
        self.assertIn("count: &mut usize", row["replacement_source"])
        self.assertIn("il2cpp_class_get_methods", row["replacement_source"])

    def test_unrelated_count_or_overwritten_index_not_paired(self):
        for code in (
            "4c 8b 41 58 0f b7 41 2a 39 c3 49 8b 04 d0 c3",  # compare EBX, use RDX
            "4c 8b 41 58 0f b7 41 2a 39 c2 ba 07 00 00 00 49 8b 04 d0 c3",  # overwrite index
            "4c 8b 41 58 8b 41 2a 39 c2 49 8b 04 d0 c3",  # wrong count width
            "4c 8b 41 58 45 89 c0 0f b7 41 2a 39 c2 49 8b 04 d0 c3",  # truncate table pointer
        ):
            row = by_symbol(extract_layout(SyntheticImage({0x100: code}), [function("class_initmethods", 0x100)]))["class_get_methods"]
            self.assertIsNone(row["replacement_source"])

    def test_getstring_rip_references_are_never_named_globals(self):
        image = SyntheticImage({0x100: "48 8b 05 20 00 00 00 c3"})
        root = function("getstring", 0x100)
        original = copy.deepcopy(root)
        rows = by_symbol(extract_layout(image, [root]))
        for name in ("GLOBAL_METADATA_HEADER", "GLOBAL_METADATA", "ptr_base"):
            self.assertEqual(rows[name]["status"], "unsupported")
            self.assertIsNone(rows[name]["replacement_source"])
            self.assertEqual(rows[name]["decoded"]["context_symbol"], "GLOBAL_METADATA")
        self.assertEqual(rows["GLOBAL_METADATA"]["candidates"][0]["rva"], 0x127)
        self.assertEqual(rows["GLOBAL_METADATA_HEADER"]["candidates"], [])
        self.assertEqual(rows["ptr_base"]["candidates"], [])
        self.assertEqual(root, original)

    def test_metadata_rip_context_is_bounded_and_not_copied_to_protocol(self):
        image = SyntheticImage({0x100: "48 8b 05 20 00 00 00 " * 40 + "c3"})
        functions = [function("metadatacache_getstringfromindex", 0x100)]
        rows = extract_layout(image, functions)
        global_row = by_symbol(rows)["GLOBAL_METADATA"]
        self.assertEqual(len(global_row["candidates"]), 32)
        protocol = protocol_items(functions, rows)
        self.assertEqual(str({"layout": rows, "protocol": protocol}).count("unclassified_rip_reference"), 32)
        self.assertTrue(all("getstring_context" not in row["decoded"] for row in protocol))

    def test_field_xor_getter_keeps_instruction_constants(self):
        image = SyntheticImage({0x100: "8b 41 1c 35 78 56 34 12 c3"})
        row = by_symbol(extract_layout(image, [function("field_get_token", 0x100)]))["field_get_token"]
        self.assertEqual(row["status"], "unique_candidate")
        self.assertIn("305419896u32", row["replacement_source"])
        self.assertIn("28isize", row["replacement_source"])

    def test_protocol_identifiers_all_require_metadata(self):
        image = SyntheticImage({0x100: "48 8b 05 20 00 00 00 c3"})
        functions = [function("metadatacache_getstringfromindex", 0x100)]
        rows = protocol_items(functions, extract_layout(image, functions))
        self.assertEqual(tuple(row["symbol"] for row in rows), PROTOCOL_SYMBOLS)
        for row in rows:
            self.assertEqual(row["status"], "unsupported")
            self.assertEqual(row["reason"], "needs_metadata_analysis")
            self.assertEqual(row["target_file"], "proto-gen/src/lib.rs")
            self.assertEqual(row["decoded"]["getstring_entry_rvas"], [0x100])
            self.assertIsNone(row["replacement_source"])

    @unittest.skipUnless(shutil.which("rustc"), "rustc is not installed")
    def test_generated_blocks_compile_without_project_context(self):
        image = SyntheticImage({
            0x100: "48 8b 41 38 c3", 0x200: "8b 41 1c 35 78 56 34 12 c3",
            0x300: "0f b7 41 26 c3",
            0x400: "48 89 cf 48 89 d3 4c 89 c6 f6 47 26 10 74 00 48 8b 4f 20 48 89 fa 49 89 d8 49 89 f1 ff 57 40 c3",
            0x500: "4c 8b 41 58 0f b7 41 2a 39 c2 49 8b 04 d0 c3",
            0x600: "0f b6 41 17 c3", 0x700: "8b 41 14 c1 e8 03 83 e0 07 c3",
        })
        functions = [function(name, rva) for name, rva in (
            ("class_get_name", 0x100), ("field_get_token", 0x200),
            ("method_get_flags", 0x300), ("runtimeinvoke", 0x400),
            ("class_initmethods", 0x500), ("method_get_param_count", 0x600),
            ("type_get_attrs", 0x700),
        )]
        sources = [row["replacement_source"] for row in extract_layout(image, functions)
                   if row["replacement_source"]]
        self.assertGreaterEqual(len(sources), 6)
        with tempfile.TemporaryDirectory(prefix="zzz-semantics-") as directory:
            path = Path(directory) / "synthetic.rs"
            path.write_text("#![deny(unsafe_op_in_unsafe_fn)]\n" + "\n\n".join(sources), encoding="utf-8")
            result = subprocess.run(["rustc", "--edition=2021", "--crate-type=lib", "--emit=metadata",
                                     str(path), "-o", str(Path(directory) / "synthetic.rmeta")],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
