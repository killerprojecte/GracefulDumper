"""Real x64 byte fixtures; no target DLL, reference source or assembler required."""
import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from zzz_locator.engine import Analyzer
from zzz_locator.resolver import Incomplete, ResolverProof, SYMBOL


class Code:
    def __init__(self, start):
        self.start, self.data, self.labels, self.fixups = start, bytearray(), {}, []

    @property
    def pc(self):
        return self.start + len(self.data)

    def emit(self, text):
        self.data.extend(bytes.fromhex(text))

    def label(self, name):
        self.labels[name] = self.pc

    def relative(self, opcode, target, width=4):
        self.emit(opcode)
        self.fixups.append((len(self.data), target, width))
        self.data.extend(bytes(width))

    def finish(self):
        for offset, target, width in self.fixups:
            target = self.labels[target] if isinstance(target, str) else target
            displacement = target - (self.start + offset + width)
            self.data[offset:offset + width] = displacement.to_bytes(width, 'little', signed=True)
        return bytes(self.data)


class Program:
    """Separated executable/data sections and exact independent unwind boundaries."""
    def __init__(self, tail_override='', recursive_override='', helper=None,
                 wrapper_before='', wrapper_after='', wrong_init=False,
                 wrong_class=False, wrong_return=False):
        self.entry, self.helper, self.wrapper, self.anchor, self.init, self.other = (0x1100, 0x1500, 0x1800, 0x1C00, 0x2000, 0x2100)
        self.table = 0x9000
        self.code = bytearray(b'\xcc' * 0x2000)
        self.rdata = bytearray(0x1000)
        self.functions = []
        self.sections = [SimpleNamespace(rva=0x1000, raw_size=len(self.code), name='.text', executable=True),
                         SimpleNamespace(rva=self.table, raw_size=len(self.rdata), name='.rdata', executable=False)]
        self.quarantined = set()
        c = Code(self.entry)
        c.emit('56 48 83 EC 20 48 89 CE 0F BE 49 0A 31 C0 FF C9 83 F9 1D')
        c.relative('77', 'default', 1)
        c.relative('4C 8D 05', self.table)
        c.emit('49 63 0C 88 4C 01 C1 FF E1')
        c.label('default')
        c.emit('48 83 C4 20 5E C3')
        for tag in (0x0F, 0x14, 0x1D):
            c.label('case' + str(tag))
            c.emit('48 8B 0E')
            if tag == 0x0F:
                c.emit('B2 01')
            elif tag == 0x14:
                c.emit(recursive_override)
            c.relative('E8', self.entry)
            c.emit('48 83 C4 20 5E C3')
        c.label('case21')
        c.emit('48 8B 0E')
        c.emit(tail_override)
        c.emit('48 83 C4 20 5E')
        c.relative('E9', self.helper)
        self.labels = c.labels
        self.add(self.entry, c.finish())
        for index in range(30):
            tag = index + 1
            target = c.labels.get('case' + str(tag), c.labels['default'])
            self.rdata[index * 4:index * 4 + 4] = struct.pack('<i', target - self.table)
        self.add(self.helper, helper or bytes.fromhex('41 56 41 89 D6 45 84 F6 75 06 48 89 C8 41 5E C3 31 C0 41 5E C3'))
        self.add(self.init, b'\xc3')
        self.add(self.other, b'\xc3')
        self.add(self.anchor, self.make_wrapper(self.anchor, anchor=True))
        self.add(self.wrapper, self.make_wrapper(self.wrapper, before=wrapper_before, after=wrapper_after,
                                               wrong_init=wrong_init, wrong_class=wrong_class, wrong_return=wrong_return))

    def make_wrapper(self, entry, anchor=False, before='', after='', wrong_init=False,
                     wrong_class=False, wrong_return=False, resolver=None):
        c = Code(entry)
        c.emit('55 56 48 83 EC 38 48 8D 6C 24 30 48 C7 45 00 FE FF FF FF')
        if not anchor:
            c.emit(before)
            c.emit('B2 01')
            c.emit(after)
            c.relative('E8', self.entry if resolver is None else resolver)
            c.emit('48 89 C6 F6 80 CE 00 00 00 20')
        else:
            c.emit('F6 81 CE 00 00 00 20')
        c.relative('75', 'return', 1)
        if anchor:
            c.emit('48 89 CE')
        c.relative('48 8D 05', self.table + 0x200)
        c.emit('48 89 45 F8')
        c.relative('48 8B 0D', self.table + 0x208)
        c.relative('FF 15', self.table + 0x210)
        c.emit('48 8D 55 F8')
        c.emit('48 89 C1' if wrong_class else '48 89 F1')
        c.relative('E8', self.other if wrong_init else self.init)
        c.emit('48 8B 45 F8 48 8B 08')
        c.relative('FF 15', self.table + 0x218)
        c.label('return')
        c.emit('B0 01' if anchor else ('48 89 D8' if wrong_return else '48 89 F0'))
        c.emit('48 83 C4 38 5E 5D C3')
        return c.finish()

    def add(self, entry, data):
        self.code[entry - 0x1000:entry - 0x1000 + len(data)] = data
        self.functions.append((entry, entry + len(data)))

    def section_at(self, rva):
        return next((section for section in self.sections if section.rva <= rva < section.rva + section.raw_size), None)

    def section_bytes(self, section):
        return bytes(self.code if section.executable else self.rdata)

    def read(self, rva, size):
        section = self.section_at(rva)
        if section is None or rva + size > section.rva + section.raw_size:
            raise ValueError('outside mapped section')
        data = self.code if section.executable else self.rdata
        return bytes(data[rva - section.rva:rva - section.rva + size])

    def function_bounds(self, rva):
        return next((bounds for bounds in self.functions if bounds[0] <= rva < bounds[1]), None)

    def is_executable(self, rva):
        section = self.section_at(rva)
        return bool(section and section.executable)

    def boundary_quarantined(self, rva):
        return rva in self.quarantined

    def rva_to_offset(self, rva):
        return rva - self.section_at(rva).rva

    def entry_result(self):
        analyzer = Analyzer(self)
        analyzer.scan()
        return next(entry for entry in analyzer.results() if entry['symbol'] == SYMBOL)


class ResolverTests(unittest.TestCase):
    def assert_incomplete(self, program):
        entry = program.entry_result()
        self.assertEqual(entry['candidate_count'], 1)
        self.assertEqual(entry['status'], 'unique_candidate')
        self.assertEqual(entry['abi']['status'], 'incomplete')
        self.assertIsNone(entry['replacement_source'])
        return entry

    def test_internal_and_wrapper_are_separate_and_adapter_is_complete(self):
        p = Program()
        entry = p.entry_result()
        self.assertEqual(entry['status'], 'unique_candidate')
        self.assertEqual(entry['candidate_count'], 1)
        self.assertEqual(entry['candidates'][0]['rva'], p.entry)
        self.assertEqual(entry['role'], 'internal_resolver')
        self.assertEqual(entry['abi']['status'], 'proven_static_adapter')
        self.assertEqual(entry['abi']['parameters'][1]['fixed_value'], True)
        related = entry['related_candidates']
        self.assertEqual(len(related), 1)
        self.assertEqual(related[0]['role'], 'initializing_wrapper')
        self.assertEqual(related[0]['resolver_target_rva'], p.entry)
        self.assertEqual(related[0]['init_target_rva'], p.init)
        self.assertTrue(related[0]['initializes_same_returned_class'])
        source = entry['replacement_source']
        self.assertIn('pub unsafe fn il2cpp_class_from_il2cpp_type(il2cpp_type: *const u8)', source)
        self.assertIn('unsafe extern "fastcall" fn(*const u8, bool)', source)
        self.assertIn('resolver(il2cpp_type, true)', source)
        self.assertNotIn('import!', source)
        self.assertNotIn('class_init(', source)
        self.assertNotIn(f'0x{p.wrapper:X}', source)
        self.assertIn('runtime safety', ' '.join(entry['abi']['limitations']))
        kinds = {evidence['kind'] for evidence in entry['abi']['evidence']}
        self.assertTrue({'type_enum_switch', 'recursive_arguments', 'second_argument_consumed',
                         'independent_class_initialization', 'initializing_wrapper_relationship'} <= kinds)

    def test_only_wrapper_never_becomes_target(self):
        p = Program()
        p.code[p.entry - 0x1000] = 0x90
        entry = p.entry_result()
        self.assertEqual(entry['status'], 'not_found')
        self.assertEqual(entry['candidate_count'], 0)
        self.assertEqual(len(entry['related_candidates']), 1)
        self.assertIsNone(entry['replacement_source'])

    def test_multiple_internals_never_choose_wrapper_target_or_nearest(self):
        p = Program()
        bounds = p.function_bounds(p.entry)
        p.add(0x2400, p.read(p.entry, bounds[1] - bounds[0]))
        entry = p.entry_result()
        self.assertEqual(entry['status'], 'ambiguous')
        self.assertEqual(entry['candidate_count'], 2)
        self.assertEqual(len(entry['related_candidates']), 1)
        self.assertIsNone(entry['replacement_source'])

    def test_multiple_consistent_wrappers_preserve_one_internal(self):
        p = Program()
        p.add(0x2200, p.make_wrapper(0x2200))
        entry = p.entry_result()
        self.assertEqual(entry['candidate_count'], 1)
        self.assertEqual(entry['abi']['status'], 'proven_static_adapter')
        self.assertEqual(len(entry['related_candidates']), 2)

    def test_conflicting_wrapper_does_not_get_ignored(self):
        p = Program()
        p.add(0x2200, p.make_wrapper(0x2200, wrong_init=True))
        entry = self.assert_incomplete(p)
        self.assertEqual(len(entry['related_candidates']), 2)
        self.assertEqual({item['status'] for item in entry['related_candidates']},
                         {'unverified', 'verified_static_relationship'})

    def test_wrapper_calling_other_function_not_internal_evidence(self):
        p = Program()
        data = p.make_wrapper(p.wrapper, resolver=p.other)
        p.code[p.wrapper - 0x1000:p.wrapper - 0x1000 + len(data)] = data
        entry = self.assert_incomplete(p)
        self.assertEqual(entry['related_candidates'][0]['resolver_target_rva'], p.other)

    def test_wrong_initialization_target_class_and_return(self):
        for kwargs in ({'wrong_init': True}, {'wrong_class': True}, {'wrong_return': True}):
            with self.subTest(**kwargs):
                self.assert_incomplete(Program(**kwargs))

    def test_exact_type_input_and_true_not_just_a_mov_dl_pattern(self):
        for kwargs in ({'wrapper_before': '48 89 D1'}, {'wrapper_after': '31 D2'},
                       {'wrapper_after': '88 CE'}, {'wrapper_before': '48 83 C1 08'}):
            # Directly exercise provenance even when a malformed fixture no longer
            # matches the deliberately narrow related-wrapper discovery template.
            with self.subTest(**kwargs):
                p = Program(**kwargs)
                with self.assertRaises(Incomplete):
                    ResolverProof(Analyzer(p)).initializing(p.wrapper, p.entry)
                self.assert_incomplete(p)

    def test_parameter_overwrite_on_tail_or_recursive_path(self):
        for kwargs in ({'tail_override': '31 D2'}, {'tail_override': 'B2 01'},
                       {'tail_override': '48 89 CA'}, {'recursive_override': 'B2 01'}):
            with self.subTest(**kwargs):
                self.assert_incomplete(Program(**kwargs))

    def test_helper_low_byte_is_actually_consumed_not_inferred_from_nonuse(self):
        for helper in (
            '41 56 41 89 CE 45 84 F6 75 06 48 89 C8 41 5E C3 31 C0 41 5E C3',
            '41 56 41 89 D6 45 85 F6 75 06 48 89 C8 41 5E C3 31 C0 41 5E C3',
            '41 56 41 89 D6 41 B6 01 45 84 F6 75 06 48 89 C8 41 5E C3 31 C0 41 5E C3',
            '48 89 C8 C3',
        ):
            with self.subTest(helper=helper):
                self.assert_incomplete(Program(helper=bytes.fromhex(helper)))

    def test_helper_branch_merge_with_conflicting_bool_origin(self):
        c = Code(0x1500)
        c.emit('85 C0')
        c.relative('74', 'join', 1)
        c.emit('31 D2')
        c.label('join')
        c.emit('41 89 D6 45 84 F6')
        c.relative('75', 'return', 1)
        c.emit('90')
        c.label('return')
        c.emit('C3')
        self.assert_incomplete(Program(helper=c.finish()))

    def test_helper_indirect_jump_or_truncation_refuses_proof(self):
        for helper in (bytes.fromhex('41 89 D6 45 84 F6 75 02 FF E0 C3'),
                       bytes.fromhex('41 89 D6 45 84 F6 75 00 C4')):
            with self.subTest(helper=helper):
                self.assert_incomplete(Program(helper=helper))

    def test_table_targets_cannot_cross_function_or_enter_instruction_interior(self):
        for target in (0x1500, 0x1101, 0x1100, 0x9000):
            p = Program()
            p.rdata[20 * 4:21 * 4] = struct.pack('<i', target - p.table)
            self.assert_incomplete(p)

    def test_table_cannot_cross_section_or_be_executable(self):
        p = Program()
        p.sections[1].raw_size = 80
        self.assert_incomplete(p)
        p = Program()
        proof = ResolverProof(Analyzer(p))
        p.sections[1].executable = True
        with self.assertRaises(Incomplete):
            proof.internal(p.entry)

    def test_helper_quarantine_missing_unwind_and_instruction_boundary(self):
        p = Program()
        p.quarantined.add(p.helper + 1)
        self.assert_incomplete(p)
        p = Program()
        p.functions = [bounds for bounds in p.functions if bounds[0] != p.helper]
        self.assert_incomplete(p)
        p = Program()
        # A function end inside the helper's last instruction is not a complete CFG.
        p.functions = [(begin, end - 1 if begin == p.helper else end) for begin, end in p.functions]
        self.assert_incomplete(p)

    def test_every_explicit_proof_budget_fails_closed(self):
        for budget in ({'instruction_budget': 5}, {'function_budget': 1}, {'jump_table_budget': 8},
                       {'state_budget': 1}, {'byte_budget': 32}, {'depth_budget': 0}):
            p = Program()
            with self.subTest(**budget), self.assertRaises(Incomplete):
                ResolverProof(Analyzer(p), **budget).internal(p.entry)

    def test_scanning_budget_preserves_entry_ambiguity_and_refuses_adapter(self):
        p = Program()
        a = Analyzer(p)
        a.scan()
        a.truncated.add(SYMBOL)
        entry = next(entry for entry in a.results() if entry['symbol'] == SYMBOL)
        self.assertEqual(entry['status'], 'ambiguous')
        self.assertIsNone(entry['replacement_source'])
        a.truncated.clear()
        a.resolver_wrapper_truncated = True
        entry = next(entry for entry in a.results() if entry['symbol'] == SYMBOL)
        self.assertEqual(entry['status'], 'unique_candidate')
        self.assertIsNone(entry['replacement_source'])

    def test_missing_or_ambiguous_independent_init_anchor_withholds_adapter(self):
        p = Program()
        a = Analyzer(p)
        a.scan()
        a.matches['il2cpp_vm_class_init'].clear()
        for values in (set(), {p.anchor, p.other}):
            a.matches['il2cpp_vm_class_init'] = values
            entry = next(entry for entry in a.results() if entry['symbol'] == SYMBOL)
            self.assertIsNone(entry['replacement_source'])
            self.assertEqual(entry['abi']['status'], 'incomplete')


if __name__ == '__main__':
    unittest.main()
