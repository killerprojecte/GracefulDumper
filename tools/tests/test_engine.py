import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import capstone
from zzz_locator.engine import Analyzer, compile_pattern, normalized_instructions, scan_pattern
from zzz_locator.rules import RULES


class FakeImage:
    def __init__(self, code, start=0x1000, executable=True, bounds=None):
        self.data = bytes(code)
        self.start = start
        self.section = SimpleNamespace(rva=start, raw_size=len(code), name='.code', executable=executable)
        self.bounds = bounds

    def section_at(self, rva):
        return self.section if self.start <= rva < self.start + len(self.data) else None

    def read(self, rva, size):
        offset = rva - self.start
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise ValueError('out of bounds')
        return self.data[offset:offset + size]

    def is_executable(self, rva):
        return self.section_at(rva) is not None and self.section.executable

    def function_bounds(self, rva):
        return self.bounds

    def rva_to_offset(self, rva):
        return rva - self.start


class PatternTests(unittest.TestCase):
    def test_wildcards_include_line_break_and_zero(self):
        p = compile_pattern('48 8B ?? ?? C3')
        self.assertEqual(scan_pattern(b'\0\x48\x8b\x0a\0\xc3', p), ([1], False))

    def test_literal_regex_metacharacters(self):
        self.assertEqual(scan_pattern(b'\x24\x5b\xff\x5d', compile_pattern('24 5B ?? 5D')), ([0], False))

    def test_anchor_offset_and_truncated_instruction(self):
        p = compile_pattern('?? ?? 48 89 C1 C3')
        self.assertEqual(scan_pattern(b'\x48\x89\xc1\xc3', p), ([], False))
        self.assertEqual(scan_pattern(b'\0\0\x48\x89\xc1\xc3', p), ([0], False))

    def test_duplicate_candidates_are_not_uniqueness(self):
        hits, exhausted = scan_pattern(b'\xc3\xc3', compile_pattern('C3'))
        self.assertEqual(hits, [0, 1])
        self.assertFalse(exhausted)

    def test_budget_exhaustion_explicit(self):
        self.assertTrue(scan_pattern(b'\xc3' * 10, compile_pattern('C3'), limit=2)[1])
        self.assertTrue(scan_pattern(b'\xc3' * 30, compile_pattern('C3 C3 C3 C3 C3 C3 C3 C3 ?? 00'), anchor_limit=2)[1])
        self.assertFalse(scan_pattern(b'\xc3' * 30, compile_pattern('C3 ?? 00'), anchor_limit=2)[1])

    def test_bad_and_all_wildcard_patterns(self):
        for pattern in ('', '?? ??', 'GG', '4', '.*'):
            with self.assertRaises(ValueError):
                compile_pattern(pattern)

    def test_rule_inventory_has_26_distinct_imports(self):
        self.assertEqual(len(RULES), 26)
        self.assertEqual(len({r.symbol for r in RULES}), 26)
        for rule in RULES:
            self.assertTrue(rule.signature.startswith(rule.symbol + '('))
            for pattern in rule.patterns:
                compile_pattern(pattern)


class EvidenceTests(unittest.TestCase):
    def test_middle_of_unwind_function_rejected(self):
        image = FakeImage(b'\xcc' * 64, bounds=(0x1000, 0x1040))
        self.assertTrue(Analyzer(image).entry_valid(0x1000))
        self.assertFalse(Analyzer(image).entry_valid(0x1010))

    def test_leaf_requires_alignment_and_padding(self):
        analyzer = Analyzer(FakeImage(b'\xcc' * 32 + b'\x48\x89\xc8\xc3'))
        self.assertTrue(analyzer.entry_valid(0x1020))
        self.assertFalse(analyzer.entry_valid(0x1021))
        self.assertFalse(Analyzer(FakeImage(b'\0' * 32 + b'\xc3')).entry_valid(0x1020))

    def test_non_executable_rejected(self):
        self.assertFalse(Analyzer(FakeImage(b'\xc3', executable=False)).entry_valid(0x1000))

    def test_template_cannot_cross_function_boundary(self):
        image = FakeImage(bytes.fromhex('48 89 C8 C3 90 90'), bounds=(0x1000, 0x1004))
        a = Analyzer(image)
        self.assertTrue(a.template_valid(0x1000, 4))
        self.assertFalse(a.template_valid(0x1000, 6))
        self.assertFalse(a.template_valid(0x1000, 2))

    def test_leaf_template_cannot_enter_following_function_or_quarantine(self):
        template = bytes.fromhex('48 83 EC 28 48 8B 05 00 00 00 00 48 85 C0 74 00 48 83 C4 28 C3')
        image = FakeImage(b'\xcc' * 16 + template + b'\xcc' * 32, start=0xFF0)
        image.function_bounds = lambda rva: (0x1010, 0x1015) if 0x1010 <= rva < 0x1015 else None
        a = Analyzer(image)
        self.assertTrue(a.entry_valid(0x1000))
        self.assertFalse(a.template_valid(0x1000, len(template)))
        self.assertTrue(all(i.address + i.size <= 0x1010 for i in a.instructions(0x1000)))
        image.function_bounds = lambda _: None
        image.boundary_quarantined = lambda rva: 0x1010 <= rva < 0x1015
        b = Analyzer(image)
        self.assertFalse(b.template_valid(0x1000, len(template)))
        self.assertTrue(all(i.address + i.size <= 0x1010 for i in b.instructions(0x1000)))

    def test_quarantined_range_never_reaccepted_as_leaf(self):
        image = FakeImage(b'\xcc' * 32 + b'\xc3')
        image.boundary_quarantined = lambda _: True
        a = Analyzer(image)
        self.assertFalse(a.entry_valid(0x1020))
        self.assertFalse(a.template_valid(0x1020, 1))
        self.assertEqual(a.instructions(0x1020), [])

    def test_all_viable_image_neighbors_preserve_ambiguity(self):
        a = Analyzer(FakeImage(b'\xcc' * 128))
        a.matches['il2cpp_image_get_name'].update((0x1010, 0x1020))
        a.matches['il2cpp_image_get_class_count'].add(0x1030)
        a.matches['il2cpp_image_get_class'].add(0x1040)
        a.constrain_short_wrappers()
        self.assertEqual(a.matches['il2cpp_image_get_name'], {0x1010, 0x1020})
        a.candidate = lambda rva, symbol: {'rva': rva}
        entry = next(e for e in a.results() if e['symbol'] == 'il2cpp_image_get_name')
        self.assertEqual(entry['status'], 'ambiguous')
        self.assertIsNone(entry['replacement_source'])

    def test_pointer_equation_from_actual_bytes(self):
        code = bytes.fromhex('48 B8 88 77 66 55 44 33 22 11 48 33 41 28 C3')
        equation = Analyzer(FakeImage(code)).pointer_shape(0x1000)
        self.assertEqual(equation, {'constant': 0x1122334455667788, 'operation': 'xor', 'offset': 0x28, 'width': 8})
        self.assertIsNone(Analyzer(FakeImage(code[:-1])).pointer_shape(0x1000))

    def test_register_renaming_normalizes_shape(self):
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        a = list(md.disasm(bytes.fromhex('48 89 CE 48 8B 46 38'), 0))
        b = list(md.disasm(bytes.fromhex('48 89 CF 48 8B 47 20'), 0))
        self.assertEqual(normalized_instructions(a), normalized_instructions(b))
        c = list(md.disasm(bytes.fromhex('48 89 CF 8B 47 20'), 0))
        self.assertNotEqual(normalized_instructions(a), normalized_instructions(c))

    def test_ambiguity_and_abi_never_generate_live_code(self):
        a = Analyzer(FakeImage(b'\xcc' * 64))
        a.candidate = lambda rva, symbol: {'rva': rva}
        a.matches['il2cpp_domain_get'].update((0x1010, 0x1020))
        a.matches['il2cpp_class_from_il2cpp_type'].add(0x1030)
        entries = {e['symbol']: e for e in a.results()}
        self.assertIsNone(entries['il2cpp_domain_get']['replacement_source'])
        self.assertEqual(entries['il2cpp_class_from_il2cpp_type']['compatibility'], 'manual_review')
        self.assertEqual(entries['il2cpp_class_from_il2cpp_type']['role'], 'internal_resolver')
        self.assertEqual(entries['il2cpp_class_from_il2cpp_type']['abi']['status'], 'incomplete')
        self.assertIsNone(entries['il2cpp_class_from_il2cpp_type']['replacement_source'])
        a.matches['il2cpp_gc_disable'].add(0x1010)
        a.truncated.add('il2cpp_gc_disable')
        self.assertIsNone(next(e for e in a.results() if e['symbol'] == 'il2cpp_gc_disable')['replacement_source'])


if __name__ == '__main__':
    unittest.main()
