"""Bounded static inference from one PE image, without reference files or execution."""
import re
import struct
import time
from collections import defaultdict
from itertools import combinations, product

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

from .pe import Image
from .rules import RULES, RESOLVER_WRAPPER_PATTERNS

TARGET = 'il2cpp/src/ffi.rs'
ANCHORS = {'il2cpp_domain_get', 'il2cpp_domain_get_assemblies', 'il2cpp_gc_disable',
           'il2cpp_type_get_name', 'il2cpp_class_get_method_from_name'}
SHORT = {r.symbol for r in RULES if r.family == 'api'} - ANCHORS
MASK64 = (1 << 64) - 1


def compile_pattern(text):
    """Return a bytes regex and its strongest literal anchor (including offset)."""
    tokens = text.split()
    if not tokens or any(t != '??' and not re.fullmatch(r'[0-9a-fA-F]{2}', t) for t in tokens):
        raise ValueError('invalid byte template')
    regex = re.compile(b''.join(b'.' if t == '??' else re.escape(bytes([int(t, 16)])) for t in tokens), re.S)
    best, best_off, current, start = b'', 0, b'', 0
    for pos, token in enumerate(tokens + ['??']):
        if token == '??':
            if len(current) > len(best):
                best, best_off = current, start
            current = b''
        else:
            if not current:
                start = pos
            current += bytes([int(token, 16)])
    if not best:
        raise ValueError('all-wildcard templates are forbidden')
    return regex, best, best_off, len(tokens)


def scan_pattern(data, compiled, limit=512, anchor_limit=200000):
    regex, anchor, offset, length = compiled
    result, cursor, examined = [], 0, 0
    # A short literal anchor can occur in virtually every managed method. Let the
    # C regex engine verify the complete shape rather than exhausting a Python
    # prefilter budget on hundreds of thousands of irrelevant prefix hits.
    if len(anchor) < 8:
        for match in regex.finditer(data):
            result.append(match.start())
            if len(result) >= limit:
                return result, True
        return result, False
    while True:
        found = data.find(anchor, cursor)
        if found < 0:
            return result, False
        cursor, examined = found + 1, examined + 1
        start = found - offset
        if start >= 0 and start + length <= len(data) and regex.match(data, start):
            result.append(start)
            if len(result) >= limit:
                return result, True
        if examined >= anchor_limit:
            return result, True


def normalized_instructions(instructions):
    """Alpha-normalize temporary registers; preserve operand kinds and read widths."""
    regs = {}
    def reg(name):
        if name in {'rip', 'rsp', 'rbp'}:
            return name
        # Keep architectural width while treating register allocation as incidental.
        if name not in regs:
            regs[name] = 'v' + str(len(regs))
        return regs[name]
    result = []
    for ins in instructions:
        operands = []
        for op in ins.operands:
            if op.type == X86_OP_REG:
                operands.append(('reg', op.size, reg(ins.reg_name(op.reg))))
            elif op.type == X86_OP_MEM:
                operands.append(('mem', op.size, reg(ins.reg_name(op.mem.base)),
                                 reg(ins.reg_name(op.mem.index)), op.mem.scale))
            elif op.type == X86_OP_IMM:
                operands.append(('imm', op.size))
            else:
                operands.append(('other', op.type))
        result.append((ins.mnemonic, tuple(operands)))
    return result


class Analyzer:
    def __init__(self, image):
        self.image = image
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.warnings = []
        self.matches = defaultdict(set)
        self.truncated = set()
        self.notes = defaultdict(list)
        self.cache = {}
        self.context = {}
        self.resolver_wrappers = set()
        self.resolver_wrapper_truncated = False

    def bounded_size(self, rva, maximum):
        section = self.image.section_at(rva)
        if not section or not section.executable:
            return 0
        quarantined = getattr(self.image, 'boundary_quarantined', lambda _: False)
        if quarantined(rva):
            return 0
        length = min(maximum, section.rva + section.raw_size - rva)
        bounds = self.image.function_bounds(rva)
        if bounds:
            return min(length, bounds[1] - rva)
        # No unwind record is NOT permission to read into a following recorded
        # function or quarantined component. Local windows are <=512 bytes, so
        # these bounded bisect lookups are cheap and avoid private PE internals.
        for offset in range(1, max(0, length)):
            if quarantined(rva + offset) or self.image.function_bounds(rva + offset):
                return offset
        return max(0, length)

    def instructions(self, rva, maximum=512, count=100):
        key = (rva, maximum, count)
        if key in self.cache:
            return self.cache[key]
        section = self.image.section_at(rva)
        if (not section or not section.executable or
                getattr(self.image, 'boundary_quarantined', lambda _: False)(rva)):
            return []
        length = self.bounded_size(rva, maximum)
        bounds = self.image.function_bounds(rva)
        if length <= 0:
            return []
        try:
            ins = list(self.md.disasm(self.image.read(rva, length), rva, count=count))
            if bounds is None:
                for index, item in enumerate(ins):
                    if item.mnemonic in {'ret', 'jmp', 'int3'}:
                        ins = ins[:index + 1]
                        break
        except (ValueError, capstone.CsError):
            return []
        self.cache[key] = ins
        return ins

    def entry_valid(self, rva):
        if (not self.image.is_executable(rva) or
                getattr(self.image, 'boundary_quarantined', lambda _: False)(rva)):
            return False
        bounds = self.image.function_bounds(rva)
        if bounds:
            return bounds[0] == rva
        # Leaf wrappers need not have unwind records. Require real alignment padding.
        if rva & 15:
            return False
        try:
            previous = self.image.function_bounds(rva - 1)
            if previous and previous[1] == rva:
                return True
            if self.image.read(rva - 1, 1) == b'\xcc':
                return True
            # Consecutive aligned leaf wrappers may be exactly 16 bytes long,
            # ending in RET with no INT3 gap. Decode the entire preceding block
            # rather than treating an arbitrary C3 immediate byte as a boundary.
            if self.image.read(rva - 1, 1) == b'\xc3':
                block = list(self.md.disasm(self.image.read(rva - 16, 16), rva - 16))
                return bool(block and sum(i.size for i in block) == 16 and block[-1].mnemonic == 'ret')
            return False
        except ValueError:
            return False

    def direct_targets(self, instructions):
        return [i.operands[0].imm for i in instructions if i.mnemonic in {'call', 'jmp'}
                and i.operands and i.operands[0].type == X86_OP_IMM
                and self.image.is_executable(i.operands[0].imm)]

    def template_valid(self, rva, length):
        if not self.entry_valid(rva):
            return False
        if length <= 0 or self.bounded_size(rva, length) != length:
            return False
        try:
            ins = list(self.md.disasm(self.image.read(rva, length), rva))
        except ValueError:
            return False
        return (bool(ins) and sum(i.size for i in ins) == length and
                not any(i.mnemonic in {'ret', 'jmp', 'int3'} for i in ins[:-1]))

    def scan(self):
        compiled = [(r, compile_pattern(p)) for r in RULES if r.symbol not in SHORT for p in r.patterns]
        for section in self.image.sections:
            if not section.executable:
                continue
            raw = self.image.section_bytes(section)
            for rule, pattern in compiled:
                hits, truncated = scan_pattern(raw, pattern)
                if truncated:
                    self.truncated.add(rule.symbol)
                for pos in hits:
                    rva = section.rva + pos
                    if self.template_valid(rva, pattern[3]):
                        self.matches[rule.symbol].add(rva)
            for text in RESOLVER_WRAPPER_PATTERNS:
                pattern = compile_pattern(text)
                hits, truncated = scan_pattern(raw, pattern)
                self.resolver_wrapper_truncated |= truncated
                for pos in hits:
                    rva = section.rva + pos
                    if self.template_valid(rva, pattern[3]):
                        self.resolver_wrappers.add(rva)
            del raw
        api = [next(iter(self.matches[n])) for n in ANCHORS if len(self.matches[n]) == 1 and n not in self.truncated]
        if len(api) < 3:
            self.warnings.append('API cluster not established by three independent anchors; short wrappers withheld')
            return
        # This is a locality bound, NOT a predicted address delta or a version table.
        section = self.image.section_at(api[0])
        if any(self.image.section_at(a) != section for a in api):
            self.warnings.append('API anchors split across sections; short-wrapper analysis withheld')
            return
        lower = max(section.rva, min(api) - 0x1000)
        upper = min(section.rva + section.raw_size, max(api) + 0x1000)
        if upper - lower > 0x20000:
            self.warnings.append('API anchor span exceeds bounded locality budget')
            return
        self.context['api_span'] = [lower, upper]
        for rule in RULES:
            if rule.family == 'api' and rule.symbol not in SHORT:
                self.constrain(rule.symbol, {a for a in self.matches[rule.symbol] if lower <= a < upper},
                               'located inside the independently anchored runtime API cluster, not an unrelated managed wrapper')
        raw = self.image.read(lower, upper - lower)
        for rule in RULES:
            if rule.symbol not in SHORT:
                continue
            for text in rule.patterns:
                pattern = compile_pattern(text)
                hits, truncated = scan_pattern(raw, pattern, limit=4096)
                if truncated:
                    self.truncated.add(rule.symbol)
                for pos in hits:
                    if self.template_valid(lower + pos, pattern[3]):
                        self.matches[rule.symbol].add(lower + pos)
        self.establish_runtime_context(section)
        self.constrain_short_wrappers()

    def unique(self, symbol):
        values = self.matches[symbol]
        return next(iter(values)) if len(values) == 1 and symbol not in self.truncated else None

    def pointer_shape(self, rva):
        ins = self.instructions(rva, 32, 5)
        if len(ins) < 3 or ins[0].mnemonic != 'movabs' or ins[1].mnemonic not in {'add', 'xor', 'sub'} or ins[2].mnemonic != 'ret':
            return None
        a, b = ins[:2]
        if a.operands[0].type != X86_OP_REG or a.operands[1].type != X86_OP_IMM:
            return None
        if b.operands[0].type != X86_OP_REG or b.operands[1].type != X86_OP_MEM:
            return None
        mem = b.operands[1]
        if a.reg_name(a.operands[0].reg) != 'rax' or b.reg_name(b.operands[0].reg) != 'rax' or b.reg_name(mem.mem.base) != 'rcx' or mem.mem.index:
            return None
        return {'constant': a.operands[1].imm & MASK64, 'operation': b.mnemonic,
                'offset': mem.mem.disp, 'width': mem.size}

    def string_at(self, rva):
        section = self.image.section_at(rva)
        if not section:
            return None
        length = min(128, section.rva + section.raw_size - rva)
        if length <= 0:
            return None
        try:
            raw = self.image.read(rva, length).split(b'\0', 1)[0]
            return raw.decode('ascii') if raw and all(32 <= b < 127 for b in raw) else None
        except (ValueError, UnicodeError):
            return None

    def establish_runtime_context(self, code_section):
        strings = set()
        for section in self.image.sections:
            if section.name != '.rdata':
                continue
            raw = self.image.section_bytes(section)
            cursor = 0
            while True:
                pos = raw.find(b'mscorlib.dll\0', cursor)
                if pos < 0:
                    break
                strings.add(section.rva + pos)
                cursor = pos + 1
            del raw
        if not strings:
            return
        raw = self.image.section_bytes(code_section)
        contexts = []
        for match in re.finditer(b'\x48\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....', raw, re.S):
            rva = code_section.rva + match.start()
            if rva + 7 + struct.unpack('<i', match.group()[3:7])[0] not in strings:
                continue
            ins = self.instructions(rva, 160, 30)
            calls = [(j, i.operands[0].imm) for j, i in enumerate(ins) if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM]
            if len(calls) < 2:
                continue
            start, assembly_open = calls[0]
            end, class_lookup = calls[1]
            refs = []
            for i in ins[start + 1:end]:
                if i.mnemonic == 'lea' and len(i.operands) == 2 and i.operands[1].type == X86_OP_MEM and i.operands[1].mem.base == X86_REG_RIP:
                    value = self.string_at(i.address + i.size + i.operands[1].mem.disp)
                    if value:
                        refs.append(value)
            if refs != ['System', 'Object']:
                continue
            body = ins[start + 1:end]
            constants = [i.operands[1].imm & MASK64 for i in body if i.mnemonic == 'movabs' and len(i.operands) == 2 and i.operands[1].type == X86_OP_IMM]
            loads = [op for i in body if i.mnemonic == 'mov' for op in i.operands[1:] if op.type == X86_OP_MEM and i.reg_name(op.mem.base) == 'rax' and not op.mem.index]
            ops = [i.mnemonic for i in body if i.mnemonic in {'add', 'xor', 'sub'} and all(o.type == X86_OP_REG for o in i.operands)]
            if len(constants) == len(loads) == len(ops) == 1:
                contexts.append({'xref': rva, 'assembly_open_target': assembly_open, 'class_lookup_target': class_lookup,
                                 'assembly_decode': {'constant': constants[0], 'offset': loads[0].mem.disp, 'width': loads[0].size, 'operation': ops[0]}})
        if len(contexts) == 1:
            self.context['runtime'] = contexts[0]
        else:
            self.warnings.append('mscorlib/System/Object semantic context absent or non-unique')

    def constrain(self, symbol, values, evidence):
        self.matches[symbol].intersection_update(values)
        self.notes[symbol].append(evidence)

    def constrain_short_wrappers(self):
        opened = self.unique('il2cpp_domain_get')
        assemblies = self.unique('il2cpp_domain_get_assemblies')
        if opened is not None and assemblies is not None and opened < assemblies:
            self.constrain('il2cpp_domain_assembly_open', {v for v in self.matches['il2cpp_domain_assembly_open'] if opened < v < assemblies},
                           'argument-shuffling thunk ordered between independent domain/assembly-vector anchors')
        runtime = self.context.get('runtime')
        if runtime:
            target = runtime['class_lookup_target']
            self.constrain('il2cpp_class_from_name', {v for v in self.matches['il2cpp_class_from_name'] if self.direct_targets(self.instructions(v, 5, 1)) == [target]},
                           'tailcall target equals System.Object lookup immediately following mscorlib.dll assembly load')
            expected = runtime['assembly_decode']
            self.constrain('il2cpp_assembly_get_image', {v for v in self.matches['il2cpp_assembly_get_image'] if self.pointer_shape(v) == expected},
                           'decoded pointer equation equals the assembly-to-image computation used by Runtime initialization')
            assembly_target = runtime['assembly_open_target']
            self.constrain('il2cpp_domain_assembly_open', {v for v in self.matches['il2cpp_domain_assembly_open'] if assembly_target in self.direct_targets(self.instructions(v, 16, 3))},
                           'tailcall target equals the mscorlib.dll load target')
        else:
            self.constrain('il2cpp_class_from_name', set(), 'no semantic System.Object lookup anchor; generic jump thunks are not sufficient')
            self.constrain('il2cpp_assembly_get_image', set(), 'no semantic assembly-to-image anchor; encoded pointer shape alone is insufficient')
        # Three related wrappers must appear together, not merely share a byte prefix.
        triples = set()
        for c in self.matches['il2cpp_image_get_class_count']:
            names = [n for n in self.matches['il2cpp_image_get_name'] if 0 < c - n <= 0x40]
            classes = [z for z in self.matches['il2cpp_image_get_class'] if 0 < z - c <= 0x40]
            triples.update((name, c, indexed) for name, indexed in product(names, classes))
        for j, symbol in enumerate(('il2cpp_image_get_name', 'il2cpp_image_get_class_count', 'il2cpp_image_get_class')):
            self.constrain(symbol, {t[j] for t in triples}, 'ordered name/count/indexed-class wrapper family; return width and index argument shapes preserved')
        # Field API order: name, attributes, declaring class, offset, type. A 16-bit
        # attributes accessor between name and declaring class supplies another check.
        groups = set()
        pointers = self.matches['il2cpp_field_get_name']
        for offset in self.matches['il2cpp_field_get_offset']:
            before = sorted(v for v in pointers if 0 < offset - v <= 0x100)
            after = sorted(v for v in pointers if 0 < v - offset <= 0x40)
            if len(before) < 2 or not after:
                continue
            for name, parent in combinations(before, 2):
                flags = []
                for rva in range((name + 16) & ~15, parent, 16):
                    if not self.entry_valid(rva):
                        continue
                    ins = self.instructions(rva, 64, 8)
                    if any(i.mnemonic == 'movzx' and any(o.type == X86_OP_MEM and o.size == 2 for o in i.operands) for i in ins[:4]):
                        flags.append(rva)
                if len(flags) == 1:
                    groups.update((name, offset, field_type) for field_type in after)
        for j, symbol in enumerate(('il2cpp_field_get_name', 'il2cpp_field_get_offset', 'il2cpp_field_get_type')):
            self.constrain(symbol, {t[j] for t in groups}, 'field name/16-bit attributes/declaring-class/masked-offset/type API topology')

    def candidate(self, rva, symbol):
        ins = self.instructions(rva)
        section = self.image.section_at(rva)
        bounds = self.image.function_bounds(rva)
        excerpt = ins[:48]
        evidence = ['complete entry-aligned instruction template',
                    'unwind-directory function start' if bounds else 'aligned leaf entry with preceding termination or INT3 padding'] + self.notes[symbol]
        decoded = self.pointer_shape(rva)
        return {'rva': rva, 'file_offset': self.image.rva_to_offset(rva), 'section': section.name,
                'score': 50 + min(30, 10 * len(self.notes[symbol])) + (10 if bounds else 0),
                'evidence': evidence, 'disassembly': [f'0x{i.address:X}: {i.mnemonic} {i.op_str}'.rstrip() for i in excerpt],
                'normalized_shape': normalized_instructions(excerpt), 'direct_targets': self.direct_targets(ins),
                'decoded_accessor': decoded}

    def results(self):
        result = []
        for rule in RULES:
            addresses = sorted(self.matches[rule.symbol])
            status = 'unique_candidate' if len(addresses) == 1 else ('ambiguous' if addresses else 'not_found')
            reason = 'static candidate; verify ABI and runtime behavior before use'
            compatibility = 'manual_review'
            if rule.symbol in self.truncated:
                status, compatibility = 'ambiguous', 'unsupported'
                reason = 'search budget exhausted; uniqueness has not been established'
            entry = {'symbol': rule.symbol, 'signature': rule.signature, 'target_file': TARGET,
                     'status': status, 'compatibility': compatibility, 'reason': reason,
                     'evidence': self.notes[rule.symbol], 'candidates': [self.candidate(a, rule.symbol) for a in addresses[:5]],
                     'candidate_count': len(addresses),
                     'replacement_source': f'import!({rule.signature} = 0x{addresses[0]:X});' if status == 'unique_candidate' and compatibility == 'manual_review' else None}
            if rule.symbol == 'il2cpp_class_from_il2cpp_type':
                from .resolver import resolver_result
                entry.update(resolver_result(self))
                for candidate in entry['candidates']:
                    candidate['role'] = 'internal_resolver'
                entry['reason'] = ('internal entry uniqueness and static ABI adaptation are separate; '
                                   'generated adapters still require manual review and do not establish runtime safety')
            result.append(entry)
        return result


def peak_memory_bytes():
    """OS-reported process peak, not a claim about Python allocation alone."""
    import sys
    if sys.platform == 'win32':
        import ctypes
        from ctypes import wintypes
        class Counters(ctypes.Structure):
            _fields_ = [('cb', wintypes.DWORD), ('faults', wintypes.DWORD)] + [
                (name, ctypes.c_size_t) for name in ('peak_working_set', 'working_set',
                'quota_peak_paged', 'quota_paged', 'quota_peak_nonpaged', 'quota_nonpaged',
                'pagefile', 'peak_pagefile')]
        memory = Counters()
        memory.cb = ctypes.sizeof(memory)
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        api = ctypes.WinDLL('psapi', use_last_error=True).GetProcessMemoryInfo
        api.argtypes = (wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD)
        api.restype = wintypes.BOOL
        return int(memory.peak_working_set) if api(kernel.GetCurrentProcess(), ctypes.byref(memory), memory.cb) else None
    try:
        import resource
        value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return int(value if sys.platform == 'darwin' else value * 1024)
    except (ImportError, OSError):
        return None


def analyze(path):
    started = time.perf_counter()
    from .semantics import extract_layout, protocol_items
    with Image(path) as image:
        analyzer = Analyzer(image)
        analyzer.scan()
        functions = analyzer.results()
        layout = extract_layout(image, functions)
        protocol = protocol_items(functions, layout)
        return {'schema_version': 1,
                'input': {'path': str(image.path), 'sha256': image.sha256, 'size': image.size,
                          'machine': image.machine, 'image_base': image.image_base, 'image_size': image.image_size},
                'analysis': {'seconds': round(time.perf_counter() - started, 3), 'warnings': analyzer.warnings + getattr(image, 'warnings', []),
                             'context': analyzer.context, 'peak_process_memory_bytes': peak_memory_bytes(), 'mode': 'single_dll_static', 'executed_target_code': False,
                             'scope': 'All executable sections scanned; local bounded disassembly, no reference DLL/source/dump/Git inputs.'},
                'functions': functions, 'layout': layout, 'protocol': protocol}
