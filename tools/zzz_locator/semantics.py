"""Conservative, file-only x64 layout evidence; never execute target instructions.

Only a unique function match is an analysis root. A recovered byte displacement
is not a recovered algorithm. Unsupported checklist rows are intentionally kept.
The accessor evaluator accepts a small, straight-line integer subset, not x64.
"""
from __future__ import annotations

import re
from typing import Any

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG


# These are migration requirements, not assumed offsets or target answers.
LAYOUT_CHECKLIST = (
    "GLOBAL_METADATA_HEADER", "GLOBAL_METADATA", "ptr_base",
    "field_get_token", "class_get_name", "class_get_token", "class_get_methods",
    "class_get_method_count", "method_get_attrs", "method_get_address",
    "method_get_class", "method_get_arg_name", "method_get_arg_type",
    "method_get_arg_count", "type_get_attrs", "class_get_type_defition",
    "type_definition_get_namespace_index", "type_definition_get_field_count",
    "class_get_interfaces", "class_get_image", "class_get_fields",
    "class_get_generic_class", "class_get_parent",
    "generic_class_get_generic_container", "class_get_generic_arg_count",
    "class_get_generic_arg_type", "class_is_generic", "class_get_type",
    "is_fully_initialized", "class_init_lock", "class_initmethods_algorithm",
)
PROTOCOL_SYMBOLS = (
    "CODED_INPUT_STREAM", "MERGE_FROM", "GET_CMD_ID", "UNKNOWN_FIELD_SET",
    "BYTE_STRING", "PROTOBUF_ANY",
)


def _normal(name: str) -> str:
    normalized = re.sub(r"[^a-z0-9]", "", name.lower()).removeprefix("il2cpp")
    # Public/internal rule names are explicit semantic aliases, not fuzzy matches.
    return {"vmclassinit": "classinit", "vmclassinitmethods": "classinitmethods",
            "vmmethodgetarguments": "methodgetarguments"}.get(normalized, normalized)


def _unique(functions: list[dict], aliases: tuple[str, ...]) -> list[dict]:
    names = {_normal(name) for name in aliases}
    return [f for f in functions if _normal(str(f.get("symbol", ""))) in names
            and f.get("status") == "unique_candidate"
            and len(f.get("candidates", [])) == 1
            and isinstance(f["candidates"][0].get("rva"), int)]


def _entry(symbol: str, reason: str = "needs_instruction_analysis") -> dict:
    return {"symbol": symbol, "target_file": "il2cpp/src/ffi.rs",
            "status": "unsupported", "compatibility": "unsupported",
            "candidates": [], "evidence": [], "reason": reason,
            "replacement_source": None}


def _code(image: Any, rva: int, limit: int) -> tuple[bytes, int]:
    if not image.is_executable(rva):
        raise ValueError("entry is not executable")
    bounds = image.function_bounds(rva)
    if bounds is not None:
        if not bounds[0] <= rva < bounds[1]:
            raise ValueError("invalid function bounds")
        limit = min(limit, bounds[1] - rva)
    # Read one byte at a time only when a strict full read crosses a section.
    try:
        return image.read(rva, limit), rva
    except (ValueError, OSError):
        data = bytearray()
        section = image.section_at(rva)
        for offset in range(limit):
            try:
                if not image.is_executable(rva + offset):
                    break
                if section is not None and image.section_at(rva + offset) != section:
                    break
                data.extend(image.read(rva + offset, 1))
            except (ValueError, OSError):
                break
        return bytes(data), rva


def _instructions(image: Any, rva: int, limit: int):
    data, base = _code(image, rva, limit)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    return list(decoder.disasm(data, base))


def _proof(insn) -> dict:
    return {"rva": insn.address, "bytes": insn.bytes.hex(),
            "instruction": f"{insn.mnemonic} {insn.op_str}".strip()}


def _reg(name: str) -> tuple[str, int]:
    legacy = {"rax": ("eax", "ax", "al"), "rbx": ("ebx", "bx", "bl"),
              "rcx": ("ecx", "cx", "cl"), "rdx": ("edx", "dx", "dl"),
              "rsi": ("esi", "si", "sil"), "rdi": ("edi", "di", "dil"),
              "rbp": ("ebp", "bp", "bpl"), "rsp": ("esp", "sp", "spl")}
    for root, aliases in legacy.items():
        if name == root:
            return root, 64
        if name in aliases:
            return root, (32, 16, 8)[aliases.index(name)]
    match = re.fullmatch(r"(r(?:[89]|1[0-5]))([dwb]?)", name)
    if match:
        return match[1], {"": 64, "d": 32, "w": 16, "b": 8}[match[2]]
    return name, 0


def _truncate(expr: dict, bits: int) -> dict:
    if expr.get("bits") == bits:
        return expr
    return {"kind": "truncate", "bits": bits, "value": expr}


def _arg(index: int) -> dict:
    return {"kind": "arg", "index": index, "bits": 64}


def _operand(insn, op, registers: dict) -> dict | None:
    if op.type == X86_OP_IMM:
        return {"kind": "constant", "value": op.imm, "bits": op.size * 8}
    if op.type == X86_OP_REG:
        name, bits = _reg(insn.reg_name(op.reg))
        value = registers.get(name)
        return _truncate(value, bits) if value and bits else None
    if op.type != X86_OP_MEM or op.mem.index or not op.mem.base or op.mem.segment:
        return None
    name, bits = _reg(insn.reg_name(op.mem.base))
    if name == "rip":
        base = {"kind": "image_rva", "rva": insn.address + insn.size, "bits": 64}
    else:
        base = registers.get(name) if bits == 64 else None
    if base is None:
        return None
    return {"kind": "load", "base": base, "offset": op.mem.disp,
            "width": op.size, "bits": op.size * 8, "rva": insn.address}


def summarize_accessor(image: Any, rva: int, max_bytes: int = 192) -> dict:
    """Prove a bounded, straight-line accessor using only four Win64 arguments.

    Returns status/expression/evidence; unsupported instructions, branches, calls,
    partial-register writes, non-argument memory and missing RET fail closed.
    All offsets/constants in the expression originate in decoded instructions.
    """
    evidence: list[dict] = []
    registers = {name: _arg(i) for i, name in enumerate(("rcx", "rdx", "r8", "r9"))}
    try:
        instructions = _instructions(image, rva, min(max_bytes, 4096))
    except (ValueError, OSError) as exc:
        return {"status": "unsupported", "reason": str(exc), "evidence": []}
    consumed = rva
    for insn in instructions:
        if insn.address != consumed:
            break
        consumed += insn.size
        evidence.append(_proof(insn))
        mnemonic, operands = insn.mnemonic, insn.operands
        if mnemonic in ("nop", "endbr64"):
            continue
        if mnemonic == "ret" and not operands:
            expr = registers.get("rax")
            if expr is not None:
                return {"status": "decoded", "expression": expr, "evidence": evidence,
                        "reason": "straight_line_accessor"}
            break
        if not operands or operands[0].type != X86_OP_REG:
            return {"status": "unsupported", "reason": "unsupported_instruction",
                    "evidence": evidence}
        dest, bits = _reg(insn.reg_name(operands[0].reg))
        if bits not in (32, 64):
            return {"status": "unsupported", "reason": "partial_register_write", "evidence": evidence}
        value = None
        if mnemonic in ("mov", "movzx") and len(operands) == 2:
            value = _operand(insn, operands[1], registers)
        elif mnemonic == "lea" and len(operands) == 2:
            mem = operands[1]
            if mem.type == X86_OP_MEM and not mem.mem.index and not mem.mem.segment:
                base, base_bits = _reg(insn.reg_name(mem.mem.base))
                if base_bits == 64 and base in registers:
                    value = {"kind": "binary", "op": "add", "bits": bits,
                             "value": registers[base], "constant": mem.mem.disp}
        elif mnemonic in ("add", "sub", "xor", "and", "or", "shl", "shr", "rol", "ror", "imul"):
            if len(operands) == 2 and operands[1].type == X86_OP_IMM and dest in registers:
                value = {"kind": "binary", "op": mnemonic, "bits": bits,
                         "value": _truncate(registers[dest], bits), "constant": operands[1].imm}
            elif mnemonic == "xor" and len(operands) == 2 and operands[1].type == X86_OP_REG and operands[1].reg == operands[0].reg:
                value = {"kind": "constant", "bits": bits, "value": 0}
        if value is None:
            return {"status": "unsupported", "reason": "unsupported_instruction_or_dataflow",
                    "evidence": evidence}
        # Win64 32-bit writes zero the high half of the parent register.
        registers[dest] = {"kind": "zero_extend", "bits": 64,
                           "value": _truncate(value, 32)} if bits == 32 else _truncate(value, 64)
    return {"status": "unsupported", "reason": "missing_proven_return", "evidence": evidence}


def _loads(expr: dict) -> list[dict]:
    out = [expr] if expr.get("kind") == "load" else []
    for key in ("value", "base"):
        if isinstance(expr.get(key), dict):
            out.extend(_loads(expr[key]))
    return out


def _direct_load(summary: dict, arg: int = 0, width: int | None = None) -> dict | None:
    if summary.get("status") != "decoded":
        return None
    expr = summary["expression"]
    while expr.get("kind") in ("zero_extend", "truncate"):
        # A truncation of a larger memory value is not the declared load width.
        inner = expr["value"]
        if expr["kind"] == "truncate" and expr["bits"] < inner.get("bits", 0):
            return None
        expr = inner
    if (expr.get("kind") == "load" and expr["base"] == _arg(arg)
            and (width is None or expr["width"] == width)):
        return expr
    return None


def _rust_expr(expr: dict) -> str:
    kind = expr["kind"]
    if kind == "arg" and expr["index"] == 0:
        return "(value as usize as u64)"
    if kind == "constant":
        return f"{expr['value'] & ((1 << 64) - 1)}u64"
    if kind in ("zero_extend", "truncate"):
        inner = _rust_expr(expr["value"])
        return f"(({inner}) as u{expr['bits']} as u64)"
    if kind == "load":
        base = _rust_expr(expr["base"])
        if expr["width"] not in (1, 2, 4, 8):
            raise ValueError("unsupported load width")
        return (f"unsafe {{ core::ptr::read_unaligned((({base}) as usize as *const u8)"
                f".wrapping_offset({expr['offset']}isize).cast::<u{expr['width'] * 8}>()) }} as u64")
    if kind == "binary":
        bits, op = expr["bits"], expr["op"]
        val = f"(({_rust_expr(expr['value'])}) as u{bits})"
        constant = expr["constant"] & ((1 << bits) - 1)
        rhs = f"{constant}u{bits}"
        methods = {"add": "wrapping_add", "sub": "wrapping_sub", "imul": "wrapping_mul",
                   "rol": "rotate_left", "ror": "rotate_right", "shl": "wrapping_shl", "shr": "wrapping_shr"}
        if op in ("and", "or", "xor"):
            return f"(({val} { {'and': '&', 'or': '|', 'xor': '^'}[op]} {rhs}) as u64)"
        if op in ("rol", "ror", "shl", "shr"):
            # x86 masks shift counts to 5 or 6 bits, matching wrapping shifts.
            rhs = f"{expr['constant'] & (bits - 1)}u32"
        return f"({val}.{methods[op]}({rhs}) as u64)"
    raise ValueError("expression needs unavailable argument/global context")


def _rust_accessor(name: str, summary: dict, return_type: str) -> str:
    expression = _rust_expr(summary["expression"])
    argument_type = "*const u128" if name == "type_get_attrs" else "*const u8"
    return (f"pub unsafe fn il2cpp_{name}(value: {argument_type}) -> {return_type} {{\n"
            f"    ({expression}) as {return_type}\n}}")


# Exact API names only; string similarity must never turn a function into an API.
_ACCESSORS = {
    "field_get_token": (("field_get_token",), None, "u32"),
    "class_get_name": (("class_get_name",), 8, "*const i8"),
    "class_get_token": (("class_get_type_token", "class_get_token"), 4, "u32"),
    "class_get_method_count": (("class_get_method_count",), 2, "u16"),
    "method_get_address": (("method_get_pointer", "method_get_address"), 8, "usize"),
    "method_get_class": (("method_get_class", "method_get_declaring_type"), 8, "*const u8"),
    "method_get_arg_count": (("method_get_param_count", "method_get_arg_count"), None, "usize"),
    "type_get_attrs": (("type_get_attrs",), None, "u32"),
    "class_get_parent": (("class_get_parent",), 8, "*const u8"),
    "class_get_type": (("class_get_type",), 8, "*const u128"),
    "class_get_image": (("class_get_image",), 8, "*const u8"),
    "class_get_fields": (("class_get_fields",), 8, "*const u8"),
    "class_get_type_defition": (("class_get_type_defition",), 8, "*const u8"),
    "type_definition_get_namespace_index": (("type_definition_get_namespace_index",), 4, "u32"),
    "type_definition_get_field_count": (("type_definition_get_field_count",), 2, "u16"),
}


def _local_observations(image: Any, rva: int, limit: int = 4096) -> dict:
    """Collect local memory uses; no path-sensitive conclusion or source output.

    Joins retain only entry-dominating, never-clobbered nonvolatile ARG aliases.
    Calls clobber volatile registers. Records are uses, not full algorithms.
    """
    aliases = {"rcx": _arg(0), "rdx": _arg(1), "r8": _arg(2), "r9": _arg(3)}
    stable: dict[str, dict] = {}
    before_first_branch = True
    nonvolatile = {"rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"}
    observations: list[dict] = []
    references: list[dict] = []
    calls: list[dict] = []
    try:
        instructions = _instructions(image, rva, limit)
    except (ValueError, OSError) as exc:
        return {"memory_uses": [], "rip_references": [], "reason": str(exc)}
    for insn in instructions:
        mnemonic, ops = insn.mnemonic, insn.operands
        for operand in ops:
            if operand.type != X86_OP_MEM:
                continue
            if insn.reg_name(operand.mem.base) == "rip":
                target = insn.address + insn.size + operand.mem.disp
                if len(references) < 32:
                    references.append({"rva": target, "width": operand.size,
                                       "evidence": _proof(insn), "role": "unclassified_rip_reference"})
            value = _operand(insn, operand, aliases)
            if value and value["base"].get("kind") == "arg":
                observations.append({"expression": value, "access": operand.access,
                                     "evidence": _proof(insn), "mnemonic": mnemonic,
                                     "immediates": [o.imm for o in ops if o.type == X86_OP_IMM]})
        if mnemonic == "call":
            calls.append({"target": _operand(insn, ops[0], aliases) if ops else None,
                          "first_argument": aliases.get("rcx"),
                          "arguments": [aliases.get(reg) for reg in ("rcx", "rdx", "r8", "r9")],
                          "evidence": _proof(insn)})
            for reg in ("rcx", "rdx", "r8", "r9", "rax", "r10", "r11"):
                aliases.pop(reg, None)
            continue
        if mnemonic.startswith("j") or mnemonic.startswith("loop") or mnemonic == "ret":
            before_first_branch = False
            # Only entry-dominating, never-clobbered nonvolatile ARG aliases can
            # survive joins. No values loaded on one branch are merged.
            aliases = dict(stable) if mnemonic != "ret" else {}
            if mnemonic == "ret":
                stable.clear()
            continue
        dest, value = None, None
        if ops and ops[0].type == X86_OP_REG:
            dest, bits = _reg(insn.reg_name(ops[0].reg))
            value = _operand(insn, ops[1], aliases) if len(ops) == 2 and mnemonic == "mov" and bits == 64 else None
        # Include implicit and second-operand writes (MUL/XCHG), not only op[0].
        for written in insn.regs_access()[1]:
            root = _reg(insn.reg_name(written))[0]
            aliases.pop(root, None)
            stable.pop(root, None)
        if dest is not None and value is not None:
            aliases[dest] = value
            if before_first_branch and dest in nonvolatile and value.get("kind") == "arg":
                stable[dest] = value
    return {"memory_uses": observations, "rip_references": references, "calls": calls}


def _display_observations(context: dict) -> dict:
    """Bound report size only after inference; never feed this view to inference."""
    result = dict(context)
    result["display_omitted"] = {}
    for key, maximum in (("memory_uses", 48), ("calls", 16)):
        values = context.get(key, [])
        result[key] = values[:maximum]
        if len(values) > maximum:
            result["display_omitted"][key] = len(values) - maximum
    return result


def _method_table_pairs(image: Any, rva: int) -> list[dict]:
    """Recognize a local table[index] / index<count pair on one fallthrough path.

    This is a syntactic provenance check, not loop execution. Stop at joins,
    unconditional jumps, calls and returns; never merge register states.
    """
    try:
        instructions = _instructions(image, rva, 4096)
    except (ValueError, OSError):
        return []
    aliases = {"rcx": _arg(0)}
    tables: list[dict] = []
    counts: list[dict] = []
    bound_pairs: list[dict] = []
    pointer_steps: dict[str, dict] = {}
    joins: set[int] = set()
    versions: dict[str, int] = {}
    path: list[dict] = []

    def strip(expr):
        while expr and expr.get("kind") in ("zero_extend", "truncate"):
            inner = expr["value"]
            if expr["kind"] == "truncate" and expr["bits"] < inner.get("bits", 0):
                return None
            expr = inner
        return expr

    def direct(expr, width):
        expr = strip(expr)
        return (expr if expr and expr.get("kind") == "load"
                and expr["base"] == _arg(0) and expr["width"] == width else None)

    def end_bound(expr):
        expr = strip(expr)
        if not expr or expr.get("kind") != "sum" or expr.get("bits") != 64:
            return None
        for table_expr, scaled_expr in ((expr["left"], expr["right"]), (expr["right"], expr["left"])):
            table = direct(table_expr, 8)
            scaled = strip(scaled_expr)
            if (table and scaled and scaled.get("kind") == "binary"
                    and scaled.get("op") == "shl" and scaled.get("constant") == 3
                    and scaled.get("bits") == 64):
                count = direct(scaled["value"], 2)
                if count and table["offset"] != count["offset"]:
                    return table, count
        return None

    for insn in instructions:
        if insn.address in joins:
            break
        path.append(_proof(insn))
        mnemonic, ops = insn.mnemonic, insn.operands
        if mnemonic in ("ret", "jmp", "call") or mnemonic.startswith("loop"):
            break
        for op in ops:
            if op.type != X86_OP_MEM or not op.mem.index or op.mem.scale != 8 or op.mem.segment or op.mem.disp:
                continue
            if not op.access & 1 or op.size != 8:
                continue
            base, bits = _reg(insn.reg_name(op.mem.base))
            index, index_bits = _reg(insn.reg_name(op.mem.index))
            table = direct(aliases.get(base), 8) if bits == 64 else None
            if table and index_bits == 64:
                tables.append({"table": table, "index": index,
                               "version": versions.get(index, 0), "evidence": _proof(insn)})
        if mnemonic == "cmp" and len(ops) == 2:
            for count_op, index_op in ((ops[0], ops[1]), (ops[1], ops[0])):
                count = direct(_operand(insn, count_op, aliases), 2)
                if count is not None and index_op.type == X86_OP_REG:
                    index, _ = _reg(insn.reg_name(index_op.reg))
                    counts.append({"count": count, "index": index,
                                   "version": versions.get(index, 0), "evidence": _proof(insn)})
            for bound_op, iterator_op in ((ops[0], ops[1]), (ops[1], ops[0])):
                pair = end_bound(_operand(insn, bound_op, aliases))
                if pair and iterator_op.type == X86_OP_REG and iterator_op.size == 8:
                    iterator, _ = _reg(insn.reg_name(iterator_op.reg))
                    step = pointer_steps.get(iterator)
                    if step and step["version"] == versions.get(iterator, 0):
                        table, count = pair
                        bound_pairs.append({"rva": rva, "table_offset": table["offset"],
                                            "count_offset": count["offset"], "count_width": 2,
                                            "element_scale": 8, "evidence": list(path),
                                            "table_use": _proof(insn), "count_use": _proof(insn),
                                            "proof_kind": "table_plus_word_count_shift3_vs_pointer_step8"})
        if mnemonic.startswith("j"):
            if len(ops) != 1 or ops[0].type != X86_OP_IMM:
                break
            # A backward edge is not followed. Its fallthrough is still local.
            joins.add(ops[0].imm)
            continue
        dest, value = None, None
        if ops and ops[0].type == X86_OP_REG:
            dest, bits = _reg(insn.reg_name(ops[0].reg))
            if mnemonic in ("mov", "movzx") and len(ops) == 2 and bits in (32, 64):
                value = _operand(insn, ops[1], aliases)
                if value is not None:
                    value = _truncate(value, bits)
            elif mnemonic == "shl" and len(ops) == 2 and ops[1].type == X86_OP_IMM and bits == 64:
                previous = _operand(insn, ops[0], aliases)
                if previous is not None:
                    value = {"kind": "binary", "op": "shl", "bits": 64,
                             "value": previous, "constant": ops[1].imm}
            elif mnemonic == "add" and len(ops) == 2 and bits == 64:
                left, right = _operand(insn, ops[0], aliases), _operand(insn, ops[1], aliases)
                if left is not None and right is not None:
                    value = {"kind": "sum", "left": left, "right": right, "bits": 64}
                if ops[1].type == X86_OP_IMM and ops[1].imm == 8:
                    pointer_steps[dest] = {"version": versions.get(dest, 0) + 1, "evidence": _proof(insn)}
        for written in insn.regs_access()[1]:
            root, _ = _reg(insn.reg_name(written))
            aliases.pop(root, None)
            versions[root] = versions.get(root, 0) + 1
        if dest and value is not None:
            aliases[dest] = value
    result = list(bound_pairs)
    for table in tables:
        for count in counts:
            if (table["index"], table["version"]) != (count["index"], count["version"]):
                continue
            if table["table"]["offset"] == count["count"]["offset"]:
                continue
            result.append({"rva": rva, "table_offset": table["table"]["offset"],
                           "count_offset": count["count"]["offset"], "count_width": 2,
                           "element_scale": 8, "evidence": path,
                           "table_use": table["evidence"], "count_use": count["evidence"]})
    return result


def extract_layout(image: Any, functions: list[dict]) -> list[dict]:
    """Return the complete migration checklist, with independently proven rows.

    Generated accessors use the supplied FFI pointer/return declarations.
    Before adoption the caller must still review the exact binary and semantics.
    Complex initialization, generics and metadata naming remain unsupported.
    """
    rows = {name: _entry(name) for name in LAYOUT_CHECKLIST}
    for name in ("class_init_lock", "class_initmethods_algorithm", "class_get_generic_class",
                 "generic_class_get_generic_container", "class_get_generic_arg_count",
                 "class_get_generic_arg_type", "class_is_generic", "is_fully_initialized"):
        rows[name]["reason"] = "needs_manual_algorithm_migration"
        rows[name]["compatibility"] = "manual_migration"
    for name, (aliases, width, return_type) in _ACCESSORS.items():
        records = []
        for function in _unique(functions, aliases):
            rva = function["candidates"][0]["rva"]
            summary = summarize_accessor(image, rva)
            if summary.get("status") != "decoded":
                rows[name]["evidence"].extend(summary["evidence"])
                continue
            loads = _loads(summary["expression"])
            if not loads or any(load["base"] != _arg(0) for load in loads):
                continue
            if width and _direct_load(summary, width=width) is None:
                continue
            try:
                source = _rust_accessor(name, summary, return_type)
            except ValueError:
                continue
            records.append({"rva": rva, "summary": summary, "source": source})
        if records:
            distinct = {repr(item["summary"]["expression"]) for item in records}
            row = rows[name]
            row["candidates"] = [{"rva": item["rva"], "decoded": item["summary"]["expression"]} for item in records]
            row["evidence"] = [proof for item in records for proof in item["summary"]["evidence"]]
            row["decoded"] = records[0]["summary"]["expression"]
            row["status"] = "unique_candidate" if len(distinct) == 1 else "ambiguous"
            row["compatibility"] = "manual_review" if len(distinct) == 1 else "unsupported"
            row["reason"] = "instruction_proven_accessor_verify_project_signature" if len(distinct) == 1 else "conflicting_accessor_evidence"
            row["replacement_source"] = records[0]["source"] if len(distinct) == 1 else None

    runtime = []
    for function in _unique(functions, ("runtime_invoke", "runtimeinvoke")):
        rva = function["candidates"][0]["rva"]
        runtime.append({"entry_rva": rva, **_local_observations(image, rva)})
    # The known IL2CPP invoker ABI is (methodPointer, MethodInfo, object, args).
    # Require all four argument provenances and an independent MethodInfo invoker
    # load; an arbitrary indirect call alone cannot identify methodPointer.
    address_links = []
    for context in runtime:
        for call in context.get("calls", []):
            arguments, target = call.get("arguments", []), call["target"]
            if len(arguments) != 4 or arguments[1:] != [_arg(0), _arg(1), _arg(2)]:
                continue
            first = arguments[0]
            if (not first or first.get("kind") != "load" or first["base"] != _arg(0) or first["width"] != 8
                    or not target or target.get("kind") != "load" or target["base"] != _arg(0)
                    or target["width"] != 8 or target["offset"] == first["offset"]):
                continue
            proofs = [use["evidence"] for use in context["memory_uses"] if use["expression"] == first]
            if proofs:
                address_links.append({"rva": context["entry_rva"], "expression": first,
                                      "invoker_offset": target["offset"],
                                      "evidence": proofs + [call["evidence"]]})
    if address_links:
        row = rows["method_get_address"]
        offsets = {item["expression"]["offset"] for item in address_links}
        if row.get("decoded"):
            prior = _direct_load({"status": "decoded", "expression": row["decoded"]}, width=8)
            if prior:
                offsets.add(prior["offset"])
        row["candidates"].extend({"rva": item["rva"], "offset": item["expression"]["offset"],
                                  "invoker_offset": item["invoker_offset"]} for item in address_links)
        row["evidence"].extend(proof for item in address_links for proof in item["evidence"])
        if len(offsets) == 1:
            summary = {"status": "decoded", "expression": address_links[0]["expression"]}
            row.update(status="unique_candidate", compatibility="manual_review",
                       reason="runtimeinvoke_four_argument_invoker_abi_methodpointer",
                       decoded=address_links[0]["expression"],
                       replacement_source=_rust_accessor("method_get_address", summary, "usize"))
        else:
            row.update(status="ambiguous", compatibility="unsupported",
                       reason="conflicting_runtimeinvoke_methodpointer_evidence", replacement_source=None)
    class_init_rvas = {f["candidates"][0]["rva"] for f in _unique(functions, ("class_init", "classinit", "runtime_class_init"))}
    class_links = []
    for context in runtime:
        for call in context.get("calls", []):
            target, argument = call["target"], call["first_argument"]
            if not target or target.get("kind") != "constant" or target["value"] not in class_init_rvas:
                continue
            if not argument or argument.get("kind") != "load" or argument["base"] != _arg(0) or argument["width"] != 8:
                continue
            proofs = [use["evidence"] for use in context["memory_uses"]
                      if use["expression"] == argument]
            if proofs:
                class_links.append({"rva": context["entry_rva"], "expression": argument,
                                    "evidence": proofs + [call["evidence"]]})
    if class_links:
        row = rows["method_get_class"]
        offsets = {item["expression"]["offset"] for item in class_links}
        prior = row.get("decoded")
        if prior:
            summary = {"status": "decoded", "expression": prior}
            old_load = _direct_load(summary, width=8)
            if old_load:
                offsets.add(old_load["offset"])
        row["candidates"].extend({"rva": item["rva"], "offset": item["expression"]["offset"],
                                  "role": "runtimeinvoke_argument_to_matched_class_init"} for item in class_links)
        row["evidence"].extend(proof for item in class_links for proof in item["evidence"])
        if len(offsets) == 1:
            summary = {"status": "decoded", "expression": class_links[0]["expression"]}
            row.update(status="unique_candidate", compatibility="manual_review",
                       reason="runtimeinvoke_method_member_passed_to_matched_class_init",
                       decoded=class_links[0]["expression"],
                       replacement_source=_rust_accessor("method_get_class", summary, "*const u8"))
        else:
            row.update(status="ambiguous", compatibility="unsupported",
                       reason="conflicting_runtimeinvoke_class_member_evidence", replacement_source=None)
    # The indirect target itself remains an invoker trampoline, not methodPointer.
    # Only the independently proven four-argument ABI above can name its argument.
    # Cross-check low-byte static-bit TEST against an independent word getter.
    attribute_getters = []
    for function in _unique(functions, ("method_get_flags", "method_get_attrs")):
        rva = function["candidates"][0]["rva"]
        summary = summarize_accessor(image, rva)
        load = _direct_load(summary, width=2)
        if load:
            attribute_getters.append((rva, summary, load))
    recovered = []
    for rva, summary, load in attribute_getters:
        tests = [use for item in runtime for use in item["memory_uses"]
                 if use["mnemonic"] == "test" and 16 in use["immediates"]
                 and use["expression"]["base"] == _arg(0)
                 and use["expression"]["offset"] == load["offset"]
                 and use["expression"]["width"] in (1, 2, 4)]
        if tests:
            recovered.append((rva, summary, load, tests))
    if recovered:
        row = rows["method_get_attrs"]
        offsets = {item[2]["offset"] for item in recovered}
        row.update(status="unique_candidate" if len(offsets) == 1 else "ambiguous",
                   compatibility="manual_review" if len(offsets) == 1 else "unsupported",
                   reason="word_getter_cross_checked_against_runtime_static_bit_test")
        row["candidates"] = [{"rva": item[0], "offset": item[2]["offset"], "width": 2} for item in recovered]
        row["evidence"] = [e for item in recovered for e in item[1]["evidence"] + [use["evidence"] for use in item[3]]]
        row["decoded"] = {"offset": recovered[0][2]["offset"], "width": 2, "static_mask": 16}
        if len(offsets) == 1:
            row["replacement_source"] = _rust_accessor("method_get_attrs", recovered[0][1], "u32")
    elif attribute_getters:
        rows["method_get_attrs"]["reason"] = "word_getter_needs_runtime_static_bit_cross_check"
        rows["method_get_attrs"]["decoded"] = {"getter_observations": [item[1] for item in attribute_getters]}
    # Local observations are retained, but do not name a field by proximity.
    for symbol in ("method_get_address", "method_get_class", "method_get_attrs"):
        rows[symbol].setdefault("decoded_context", {})["runtimeinvoke"] = [_display_observations(item) for item in runtime]
    for aliases, symbols in (
        (("class_initmethods", "class_init_methods", "initmethods"), ("class_get_methods", "class_get_method_count", "class_initmethods_algorithm")),
        (("class_init", "classinit"), ("class_init_lock", "class_get_fields", "class_get_interfaces")),
        (("get_method_from_name", "getmethodfromname", "class_get_method_from_name"), ("method_get_arg_name", "method_get_arg_type", "method_get_arg_count")),
        (("field_static_get_value", "field_static_get", "static_field_get_value"), ("field_get_token",)),
    ):
        observations = [{"entry_rva": f["candidates"][0]["rva"], **_local_observations(image, f["candidates"][0]["rva"])}
                        for f in _unique(functions, aliases)]
        for symbol in symbols:
            if observations:
                rows[symbol].setdefault("decoded_context", {})["local_observations"] = [_display_observations(item) for item in observations]
    pairs = [pair for function in _unique(functions, ("class_initmethods", "class_init_methods", "initmethods"))
             for pair in _method_table_pairs(image, function["candidates"][0]["rva"])]
    if pairs:
        row = rows["class_get_methods"]
        row["candidates"] = [{key: value for key, value in pair.items() if key != "evidence"} for pair in pairs]
        row["evidence"] = [proof for pair in pairs for proof in pair["evidence"]]
        distinct = {(pair["table_offset"], pair["count_offset"]) for pair in pairs}
        if len(distinct) == 1:
            table, count = next(iter(distinct))
            row.update(status="unique_candidate", compatibility="manual_review",
                       reason="initmethods_same_index_table_and_word_count_provenance")
            row["decoded"] = {"table_offset": table, "count_offset": count, "count_width": 2}
            row["replacement_source"] = (
                "pub unsafe fn il2cpp_class_get_methods(class: *const u8, count: &mut usize) -> *const usize {\n"
                f"    *count = unsafe {{ core::ptr::read_unaligned(class.wrapping_offset({count}isize).cast::<u16>()) }} as usize;\n"
                f"    unsafe {{ core::ptr::read_unaligned(class.wrapping_offset({table}isize).cast::<*const usize>()) }}\n"
                "}")
        else:
            row.update(status="ambiguous", reason="conflicting_method_table_count_pairs")
    getstring = [{"entry_rva": f["candidates"][0]["rva"], **_local_observations(image, f["candidates"][0]["rva"])}
                 for f in _unique(functions, ("getstring", "get_string", "metadata_get_string", "metadatacache_getstringfromindex"))]
    decoder_rvas = [item["entry_rva"] for item in getstring]
    references = [ref for item in getstring for ref in item["rip_references"]][:32]
    for symbol in ("GLOBAL_METADATA_HEADER", "GLOBAL_METADATA", "ptr_base"):
        rows[symbol]["reason"] = "rip_references_are_unclassified_candidates_not_named_globals"
        rows[symbol]["decoded"] = {"getstring_entry_rvas": decoder_rvas,
                                   "context_symbol": "GLOBAL_METADATA"}
    # Store the bounded, unclassified RIP candidates exactly once. Header/base
    # rows and the six protocol requirements refer here instead of copying 4KB.
    rows["GLOBAL_METADATA"]["candidates"] = references
    for row in rows.values():
        if not row["symbol"].startswith("GLOBAL_METADATA"):
            row["symbol"] = "il2cpp_" + row["symbol"]
    return list(rows.values())


def protocol_items(functions: list[dict], layout: list[dict]) -> list[dict]:
    """No metadata decoder is claimed; never infer class identity from text size."""
    roots = [f["candidates"][0]["rva"] for f in _unique(
        functions, ("getstring", "get_string", "metadata_get_string", "metadatacache_getstringfromindex"))]
    context = next((row.get("decoded", {}).get("getstring_entry_rvas", [])
                    for row in layout if row.get("symbol") == "GLOBAL_METADATA"), [])
    roots = sorted(set(roots + context))
    result = []
    for name in PROTOCOL_SYMBOLS:
        row = _entry(name, "needs_metadata_analysis")
        row["target_file"] = "proto-gen/src/lib.rs"
        row["decoded"] = {"getstring_entry_rvas": roots, "metadata_context_symbol": "GLOBAL_METADATA"}
        row["evidence"] = [{"kind": "metadata_decoder_entry", "rva": rva,
                            "note": "unique function match only; metadata not decoded"} for rva in roots]
        result.append(row)
    return result
