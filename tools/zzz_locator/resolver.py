"""Narrow, fail-closed proof slices for the internal IL2CPP type resolver.

No version/address inputs. The supported structure is a type-enum relative switch,
recursive type loads and a tail-called helper consuming the preserved boolean.
This is not a decompiler or a proof of all native parameter/return contracts.
"""
from collections import deque
import struct

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

SYMBOL = 'il2cpp_class_from_il2cpp_type'
VOLATILE = {'rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11'}
LIMITATIONS = [
    'Static evidence only: neither DLL execution nor runtime safety is verified.',
    'Supports only the bounded enum-switch, recursive-load and initializing-wrapper structure described by the evidence.',
    'Proves required low-byte second-argument consumption, not the absence of additional native parameters on arbitrary external callees.',
]


class Incomplete(ValueError):
    pass


def register(ins, operand):
    if operand.type != X86_OP_REG:
        return None
    name = ins.reg_name(operand.reg)
    for root, aliases in (
        ('rax', ('rax', 'eax', 'ax', 'al', 'ah')),
        ('rbx', ('rbx', 'ebx', 'bx', 'bl', 'bh')),
        ('rcx', ('rcx', 'ecx', 'cx', 'cl', 'ch')),
        ('rdx', ('rdx', 'edx', 'dx', 'dl', 'dh')),
        ('rsi', ('rsi', 'esi', 'si', 'sil')),
        ('rdi', ('rdi', 'edi', 'di', 'dil')),
        ('rbp', ('rbp', 'ebp', 'bp', 'bpl')),
        ('rsp', ('rsp', 'esp', 'sp', 'spl')),
    ):
        if name in aliases:
            return root
    if name.startswith('r') and name[1:].rstrip('dwb').isdigit():
        return 'r' + name[1:].rstrip('dwb')
    return name


def reg_value(ins, operand, state):
    name = register(ins, operand)
    value = state.get(name)
    # AH etc. do not denote the low byte carrying a bool.
    if ins.reg_name(operand.reg) in {'ah', 'bh', 'ch', 'dh'}:
        return None
    if value in {'arg1', 'result'} and operand.size != 8:
        return None
    return value


def value_of(ins, operand, state):
    if operand.type == X86_OP_REG:
        return reg_value(ins, operand, state)
    if operand.type == X86_OP_IMM:
        return 'true' if operand.imm == 1 else None
    if operand.type == X86_OP_MEM:
        bases = [state.get(register(ins, _reg_operand(reg))) for reg in (operand.mem.base, operand.mem.index) if reg]
        if any(value in {'arg1', 'type_derived'} for value in bases):
            return 'type_derived'
    return None


def _reg_operand(reg):
    # Capstone's operand accessor only needs these two attributes here.
    class Operand:
        type = X86_OP_REG
    result = Operand()
    result.reg = reg
    return result


def transfer(ins, state, resolver=None):
    """Track exact pointer identities and low-byte bool provenance; kill unknown writes."""
    result = dict(state)
    _, writes = ins.regs_access()
    for reg in writes:
        result.pop(register(ins, _reg_operand(reg)), None)
    operands = ins.operands
    if ins.mnemonic == 'call':
        for reg in VOLATILE:
            result.pop(reg, None)
        if operands[0].type == X86_OP_IMM and operands[0].imm == resolver:
            result['rax'] = 'result'
        return result
    if len(operands) >= 2 and operands[0].type == X86_OP_REG:
        dst = register(ins, operands[0])
        value = None
        if ins.mnemonic in {'mov', 'movabs', 'movzx', 'movsx', 'movsxd'}:
            value = value_of(ins, operands[1], state)
            if value in {'arg1', 'result'} and (operands[0].size != 8 or ins.mnemonic not in {'mov', 'movabs'}):
                value = None
            # Partial pointer writes must never preserve pointer identity.
            if ins.reg_name(operands[0].reg) in {'ah', 'bh', 'ch', 'dh'}:
                value = None
        elif ins.mnemonic in {'add', 'sub', 'shl', 'shr', 'lea'}:
            sources = [value_of(ins, operand, state) for operand in operands]
            if any(value in {'arg1', 'type_derived'} for value in sources):
                value = 'type_derived'
        if value is not None:
            result[dst] = value
    return result


class ResolverProof:
    """Budgets are per proof, explicit and deliberately small, never guessed RVAs."""
    def __init__(self, analyzer, instruction_budget=4096, function_budget=8,
                 jump_table_budget=64, state_budget=4096, byte_budget=4096, depth_budget=1):
        self.a = analyzer
        self.image = analyzer.image
        self.instruction_budget = instruction_budget
        self.function_budget = function_budget
        self.jump_table_budget = jump_table_budget
        self.state_budget = state_budget
        self.byte_budget = byte_budget
        self.depth_budget = depth_budget
        self.decoded = {}
        self.evidence = []

    def body(self, entry):
        if entry in self.decoded:
            return self.decoded[entry]
        if len(self.decoded) >= self.function_budget:
            raise Incomplete('function/depth budget exhausted')
        bounds = self.image.function_bounds(entry)
        if not bounds or bounds[0] != entry or not self.a.entry_valid(entry):
            raise Incomplete('complete, non-quarantined unwind function boundary required')
        size = bounds[1] - entry
        if size <= 0 or size > self.byte_budget or self.a.bounded_size(entry, size) != size:
            raise Incomplete('function byte budget or boundary exhausted')
        instructions = list(self.a.md.disasm(self.image.read(entry, size), entry))
        if not instructions or sum(item.size for item in instructions) != size:
            raise Incomplete('truncated or undecodable function')
        if len(instructions) > self.instruction_budget:
            raise Incomplete('instruction budget exhausted')
        self.instruction_budget -= len(instructions)
        if any(getattr(self.image, 'boundary_quarantined', lambda _: False)(item.address + offset)
               for item in instructions for offset in range(item.size)):
            raise Incomplete('quarantined instruction boundary')
        result = {item.address: item for item in instructions}
        self.decoded[entry] = result
        return result

    def flow(self, entry, initial, switch=None, resolver=None, depth=0):
        """Explore all local successors, including every switch entry and default.

        External calls are opaque ABI calls and clobber volatile registers. External
        tails are recorded, not treated as in-function fallthrough. A separate
        bounded helper proof follows only the supported boolean-consumer tail.
        """
        if depth > self.depth_budget:
            raise Incomplete('interprocedural proof-depth budget exhausted')
        body = self.body(entry)
        queue = deque([(entry, tuple(sorted(initial.items())), None)])
        seen, calls, tails, returns, tests, copies = set(), [], [], [], [], []
        while queue:
            pc, frozen, tag = queue.popleft()
            key = (pc, frozen, tag)
            if key in seen:
                continue
            seen.add(key)
            if len(seen) > self.state_budget:
                raise Incomplete('CFG state/instruction-visit budget exhausted')
            ins = body.get(pc)
            if ins is None:
                raise Incomplete('branch/fallthrough enters another function or instruction interior')
            state = dict(frozen)
            following = pc + ins.size
            operands = ins.operands
            if ((ins.group(capstone.CS_GRP_RET) and ins.mnemonic != 'ret') or
                    (ins.group(capstone.CS_GRP_CALL) and ins.mnemonic != 'call') or
                    (ins.group(capstone.CS_GRP_INT) and ins.mnemonic != 'int3') or
                    ins.mnemonic in {'syscall', 'sysenter', 'sysexit', 'sysret', 'hlt'}):
                raise Incomplete('unsupported control-transfer instruction')
            if (ins.mnemonic in {'mov', 'movzx', 'movsx', 'movsxd'} and len(operands) == 2 and
                    operands[0].type == operands[1].type == X86_OP_REG and
                    reg_value(ins, operands[1], state) == 'arg2'):
                copies.append({'rva': pc, 'instruction': f'{ins.mnemonic} {ins.op_str}', 'type_tag': tag})
            if ins.mnemonic == 'call':
                if operands[0].type == X86_OP_IMM:
                    target = operands[0].imm
                    if not self.a.entry_valid(target):
                        raise Incomplete('call target is not a trusted executable entry')
                elif operands[0].type == X86_OP_MEM and operands[0].mem.base == X86_REG_RIP and not operands[0].mem.index:
                    target = None
                else:
                    raise Incomplete('unsupported indirect call provenance')
                calls.append((pc, target, dict(state), tag))
            if ins.mnemonic in {'test', 'cmp'}:
                tests.append((pc, dict(state), tag))
            if ins.mnemonic in {'ret', 'int3', 'ud2'}:
                returns.append((pc, dict(state), tag, ins.mnemonic))
                continue
            state = transfer(ins, state, resolver)
            next_state = tuple(sorted(state.items()))
            if ins.mnemonic == 'jmp':
                if operands[0].type == X86_OP_IMM:
                    target = operands[0].imm
                    if target in body:
                        if switch and target <= switch[0]:
                            raise Incomplete('unsupported re-entry into type dispatch')
                        queue.append((target, next_state, tag))
                    else:
                        bounds = self.image.function_bounds(entry)
                        if bounds[0] <= target < bounds[1] or not self.a.entry_valid(target):
                            raise Incomplete('tail target enters instruction interior or untrusted function')
                        tails.append((pc, target, dict(state), tag))
                elif switch and pc == switch[0]:
                    if tag is not None:
                        raise Incomplete('unsupported recursive switch dispatch')
                    for label, target in switch[1]:
                        queue.append((target, next_state, label))
                else:
                    raise Incomplete('unresolved indirect jump')
                continue
            if ins.mnemonic.startswith('j'):
                if not operands or operands[0].type != X86_OP_IMM or operands[0].imm not in body:
                    raise Incomplete('conditional branch crosses function boundary')
                if switch and operands[0].imm <= switch[0]:
                    raise Incomplete('unsupported conditional re-entry into type dispatch')
                queue.append((operands[0].imm, next_state, tag))
            elif (ins.mnemonic.startswith('loop') or ins.mnemonic.startswith('iret') or
                  ins.group(capstone.CS_GRP_JUMP)):
                raise Incomplete('unsupported control flow')
            queue.append((following, next_state, tag))
        self.evidence.append({'kind': 'bounded_local_cfg_complete', 'entry_rva': entry,
                              'decoded_instructions': len(body), 'visited_states': len(seen),
                              'scope': 'all local successors; external calls opaque, external tails recorded separately'})
        return {'body': body, 'calls': calls, 'tails': tails, 'returns': returns,
                'tests': tests, 'parameter_copies': copies}

    def switch(self, entry):
        body = self.body(entry)
        items = list(body.values())
        # The template includes the dispatch. Check operands as well as bytes:
        # rcx is the actual type input, rsi saves it, and enum-1 indexes signed
        # relative entries rooted at the RIP-relative table base.
        if len(items) < 13:
            raise Incomplete('incomplete type switch')
        expected = [
            ('push', 'rsi'), ('sub', None), ('mov', 'rsi, rcx'),
            ('movsx', None), ('xor', 'eax, eax'), ('dec', 'ecx'),
            ('cmp', None), ('ja', None), ('lea', None),
            ('movsxd', 'rcx, dword ptr [r8 + rcx*4]'),
            ('add', 'rcx, r8'), ('jmp', 'rcx'),
        ]
        for ins, (mnemonic, operands) in zip(items, expected):
            if ins.mnemonic != mnemonic or (operands is not None and ins.op_str != operands):
                raise Incomplete('unsupported type-switch operand topology')
        load, compare, address = items[3], items[6], items[8]
        if (len(load.operands) != 2 or load.op_str.split(',')[0] != 'ecx' or
                load.operands[1].type != X86_OP_MEM or
                load.reg_name(load.operands[1].mem.base) != 'rcx' or
                load.operands[1].mem.index or load.operands[1].size != 1):
            raise Incomplete('type enum is not loaded from the original pointer')
        if compare.operands[1].type != X86_OP_IMM:
            raise Incomplete('missing bounded switch range')
        count = compare.operands[1].imm + 1
        if count <= 0 or count > self.jump_table_budget:
            raise Incomplete('jump-table budget exhausted')
        if (address.operands[1].type != X86_OP_MEM or
                address.operands[1].mem.base != X86_REG_RIP or
                address.op_str.split(',')[0] != 'r8'):
            raise Incomplete('unsupported switch table base')
        table = address.address + address.size + address.operands[1].mem.disp
        section = self.image.section_at(table)
        if (not section or section.executable or
                table + count * 4 > section.rva + section.raw_size):
            raise Incomplete('jump table outside one mapped non-executable section')
        offsets = struct.unpack('<' + 'i' * count, self.image.read(table, count * 4))
        cases = [(index + 1, table + offset) for index, offset in enumerate(offsets)]
        if any(target not in body or target <= items[11].address for _, target in cases):
            raise Incomplete('switch case crosses function/instruction boundary or re-enters dispatch')
        self.evidence.append({'kind': 'type_enum_switch', 'entry_rva': entry,
                              'enum_load_rva': load.address, 'enum_offset': load.operands[1].mem.disp,
                              'table_rva': table, 'case_count': count,
                              'case_targets': [{'type_tag': tag, 'rva': target} for tag, target in cases]})
        return items[11].address, cases

    def internal(self, entry):
        dispatch = self.switch(entry)
        flow = self.flow(entry, {'rcx': 'arg1', 'rdx': 'arg2'}, dispatch, entry)
        # The known recursive structural tags are IL2CPP enum semantics, not
        # version-specific addresses. Reject unsupported mappings rather than
        # selecting a nearby helper that happens to read EDX.
        recursive = [call for call in flow['calls'] if call[1] == entry]
        if {call[3] for call in recursive} != {0x0F, 0x14, 0x1D}:
            raise Incomplete('required recursive type cases are absent/conflicting')
        for pc, _, state, tag in recursive:
            expected = 'true' if tag == 0x0F else 'arg2'
            if state.get('rdx') != expected or state.get('rcx') != 'type_derived':
                raise Incomplete('recursive argument provenance was overwritten')
            self.evidence.append({'kind': 'recursive_arguments', 'call_rva': pc,
                                  'type_tag': tag, 'type_pointer': 'derived_from_input',
                                  'second_argument': expected})
        tails = [tail for tail in flow['tails'] if tail[3] == 0x15]
        if (not tails or any(record[2] == 0x15 for record in flow['returns']) or
                len({tail[1] for tail in tails}) != 1 or
                any(tail[2].get('rdx') != 'arg2' or tail[2].get('rcx') != 'type_derived' for tail in tails)):
            raise Incomplete('type 0x15 does not unambiguously tail-forward the preserved boolean')
        helper = tails[0][1]
        helper_flow = self.flow(helper, {'rcx': 'type_derived', 'rdx': 'arg2'}, resolver=entry, depth=1)
        observations = {}
        for pc, state, _ in helper_flow['tests']:
            ins = helper_flow['body'][pc]
            if (ins.mnemonic != 'test' or len(ins.operands) != 2 or
                    any(op.type != X86_OP_REG or op.size != 1 for op in ins.operands) or
                    ins.operands[0].reg != ins.operands[1].reg):
                continue
            observations.setdefault(pc, set()).add(reg_value(ins, ins.operands[0], state))
        witnesses = [pc for pc, values in observations.items() if 'arg2' in values]
        if not witnesses or any(observations[pc] != {'arg2'} for pc in witnesses):
            raise Incomplete('no unconflicted low-byte second-argument consumer')
        for pc in witnesses:
            ins = helper_flow['body'][pc]
            branch = helper_flow['body'].get(pc + ins.size)
            if branch is None or branch.mnemonic not in {'je', 'jne'}:
                raise Incomplete('second-argument test does not drive a supported conditional branch')
            self.evidence.append({'kind': 'second_argument_consumed', 'helper_rva': helper,
                                  'test_rva': pc, 'branch_rva': branch.address,
                                  'branch_target_rva': branch.operands[0].imm,
                                  'parameter_copies': helper_flow['parameter_copies'],
                                  'preserved_tail_rvas': sorted({tail[0] for tail in tails}),
                                  'source': 'entry RDX low byte via alias-aware local CFG'})
        return flow

    def initializing(self, entry, resolver=None):
        """Require a complete single-guard wrapper, same-class init and return."""
        flow = self.flow(entry, {'rcx': 'arg1'}, resolver=resolver)
        body = flow['body']
        branches = [ins for ins in body.values() if ins.mnemonic.startswith('j')]
        if len(branches) != 1 or branches[0].mnemonic != 'jne' or flow['tails']:
            raise Incomplete('unsupported initializing-wrapper guard topology')
        branch = branches[0]
        guard = next((ins for ins in body.values() if ins.address + ins.size == branch.address), None)
        if (guard is None or guard.mnemonic != 'test' or len(guard.operands) != 2 or
                guard.operands[0].type != X86_OP_MEM or guard.operands[0].size != 1 or
                guard.operands[0].mem.index or guard.operands[1].type != X86_OP_IMM):
            raise Incomplete('class-state guard is absent')
        guard_states = [state for pc, state, _ in flow['tests'] if pc == guard.address]
        required = 'result' if resolver is not None else 'arg1'
        base = register(guard, _reg_operand(guard.operands[0].mem.base))
        if not guard_states or any(state.get(base) != required for state in guard_states):
            raise Incomplete('class-state guard is not on the same class pointer')
        direct = [call for call in flow['calls'] if call[1] is not None]
        unique = {call[0]: call for call in direct}
        ordered = sorted(unique.values())
        if len(ordered) != (2 if resolver is not None else 1):
            raise Incomplete('initializing wrapper has missing or extra direct calls')
        init_call = ordered[-1]
        if (init_call[0] <= branch.address or init_call[0] >= branch.operands[0].imm or
                init_call[2].get('rcx') != required):
            raise Incomplete('initialization does not receive the guarded class on the guarded path')
        # Every state reaching each relevant call must agree, not just the first.
        for pc, target, state, _ in direct:
            if pc == init_call[0] and (target != init_call[1] or state.get('rcx') != required):
                raise Incomplete('conflicting initialization argument provenance')
            if resolver is not None and pc != init_call[0]:
                if target != resolver or pc >= guard.address or state.get('rcx') != 'arg1' or state.get('rdx') != 'true':
                    raise Incomplete('wrapper does not forward the exact input and fixed true')
        if resolver is not None:
            if not flow['returns'] or any(state.get('rax') != 'result' or kind != 'ret'
                                          for _, state, _, kind in flow['returns']):
                raise Incomplete('wrapper return is not the original resolver result on every path')
        elif not flow['returns'] or any(kind != 'ret' for _, _, _, kind in flow['returns']):
            raise Incomplete('initialization anchor does not return normally')
        # No pre-guard calls other than the one resolver call; otherwise the
        # alleged type input/fixed argument may already have been clobbered.
        if any(pc < guard.address and target != resolver for pc, target, _, _ in flow['calls']):
            raise Incomplete('unexpected call before the class-state guard')
        return {'guard_offset': guard.operands[0].mem.disp, 'guard_mask': guard.operands[1].imm,
                'guard_rva': guard.address, 'init_target_rva': init_call[1], 'init_call_rva': init_call[0],
                'resolver_call_rva': ordered[0][0] if resolver is not None else None}


def rust_adapter(rva):
    return ('pub unsafe fn il2cpp_class_from_il2cpp_type(il2cpp_type: *const u8) -> *const u8 {\n'
            '    // Static adapter evidence only; runtime safety has not been verified.\n'
            '    let resolver: unsafe extern "fastcall" fn(*const u8, bool) -> *const u8 =\n'
            f'        unsafe {{ std::mem::transmute(base() + 0x{rva:X}) }};\n'
            '    unsafe { resolver(il2cpp_type, true) }\n'
            '}')


def resolver_result(analyzer):
    """Entry uniqueness and adaptation evidence remain independent outcomes."""
    addresses = sorted(analyzer.matches[SYMBOL])
    wrappers = sorted(analyzer.resolver_wrappers)
    related, evidence, failures = [], [], []
    abi = {'status': 'incomplete', 'native_signature': 'unsafe extern "fastcall" fn(*const u8, bool) -> *const u8',
           'parameters': [{'index': 0, 'type': '*const u8', 'source': 'public il2cpp_type'},
                          {'index': 1, 'type': 'bool', 'fixed_value': True}],
           'evidence': evidence, 'limitations': list(LIMITATIONS)}
    for wrapper in wrappers:
        item = analyzer.candidate(wrapper, SYMBOL)
        item.update({'role': 'initializing_wrapper', 'status': 'unverified', 'resolver_target_rva': None})
        # Even unverified relationships retain direct call addresses as evidence;
        # they never increase, reduce or rank internal target candidates.
        calls = [ins for ins in analyzer.instructions(wrapper) if ins.mnemonic == 'call' and ins.operands[0].type == X86_OP_IMM]
        if calls:
            item['resolver_target_rva'] = calls[0].operands[0].imm
            item['resolver_call_rva'] = calls[0].address
        related.append(item)
    if len(addresses) != 1 or SYMBOL in analyzer.truncated:
        failures.append('internal entry is absent, non-unique, or the template scan was truncated')
    if analyzer.resolver_wrapper_truncated:
        failures.append('related-wrapper scan budget exhausted')
    if not failures:
        proof = ResolverProof(analyzer)
        try:
            proof.internal(addresses[0])
            init_entry = analyzer.unique('il2cpp_vm_class_init')
            if init_entry is None:
                raise Incomplete('independent il2cpp_vm_class_init anchor is absent/non-unique')
            init = proof.initializing(init_entry)
            evidence.extend(proof.evidence)
            accepted = []
            for item in related:
                if item['resolver_target_rva'] != addresses[0]:
                    item['reason'] = 'call target is not the internal candidate'
                    continue
                try:
                    # A fresh per-wrapper budget prevents the number/order of
                    # wrappers from changing which relationships can be checked.
                    wrapper_proof = ResolverProof(analyzer)
                    detail = wrapper_proof.initializing(item['rva'], addresses[0])
                    if any(detail[key] != init[key] for key in ('guard_offset', 'guard_mask', 'init_target_rva')):
                        raise Incomplete('post-call init target/state guard differs from independent class-init anchor')
                    item.update(detail)
                    item['status'] = 'verified_static_relationship'
                    item['initializes_same_returned_class'] = True
                    accepted.append(item)
                except (Incomplete, ValueError, capstone.CsError) as error:
                    item['reason'] = str(error)
            conflicts = [item for item in related if item['resolver_target_rva'] == addresses[0] and item['status'] != 'verified_static_relationship']
            if not accepted or conflicts:
                raise Incomplete('fixed-true same-class initializing-wrapper evidence is absent or conflicting')
            evidence.append({'kind': 'independent_class_initialization', 'anchor_rva': init_entry, **init})
            evidence.extend({'kind': 'initializing_wrapper_relationship', 'wrapper_rva': item['rva'],
                             'resolver_call_rva': item['resolver_call_rva'], 'resolver_target_rva': addresses[0],
                             'second_argument_fixed_value': True, 'same_returned_class': True,
                             'init_target_rva': item['init_target_rva']} for item in accepted)
            abi['status'] = 'proven_static_adapter'
        except (Incomplete, ValueError, capstone.CsError) as error:
            failures.append(str(error))
            # Preserve partial evidence, explicitly not a completed proof.
            if not evidence:
                evidence.extend(proof.evidence)
    abi['failures'] = failures
    abi['budgets'] = {'instructions_per_proof': 4096, 'functions_per_proof': 8, 'interprocedural_depth': 1,
                      'jump_table_entries': 64, 'cfg_states_per_function': 4096, 'bytes_per_function': 4096}
    return {'role': 'internal_resolver', 'abi': abi, 'related_candidates': related,
            'replacement_source': rust_adapter(addresses[0]) if abi['status'] == 'proven_static_adapter' else None}
