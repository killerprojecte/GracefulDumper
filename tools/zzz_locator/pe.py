"""Strict, read-only, file-backed x64 PE access without eager directory parsing."""
from __future__ import annotations

from array import array
from bisect import bisect_right
from dataclasses import dataclass
import hashlib
import mmap
from pathlib import Path
import struct
from typing import Iterator

import pefile

PEFormatError = pefile.PEFormatError
_MAX_SECTIONS = min(4096, pefile.MAX_SECTIONS)
_MAX_HEADER_COPY = 16 * 1024 * 1024
_MAX_FUNCTIONS = 4 * 1024 * 1024
_MAX_EXPORTS = 1024 * 1024
_MAX_NAME = 4096
_U32 = struct.Struct("<I")
_RUNTIME_FUNCTION = struct.Struct("<III")


@dataclass(frozen=True, slots=True)
class Section:
    name: str
    rva: int
    raw_offset: int
    raw_size: int
    virtual_size: int
    executable: bool


class Image:
    """An immutable DLL view. RVAs are integers, never absolute VAs.

    Malformed images raise PEFormatError; invalid read requests raise ValueError.
    Headers and raw-backed section padding are readable, virtual zero-fill is not.
    Function and export ranges are half-open. Forwarders are omitted from exports.
    Exception records are indexed lazily using two compact uint32 arrays (8 bytes
    per entry), with a four-million-entry safety limit. Identical function ranges
    are deduplicated; distinct overlapping ranges are quarantined as ambiguous.
    Only unambiguous ranges are returned by function_bounds and iter_functions.
    boundary_quarantined distinguishes ambiguous coverage from absent unwind
    metadata, preventing unsafe leaf-function fallback. Quarantine components
    use two additional compact uint32 arrays. Lazy-index diagnostics are recorded
    in warnings. No disassembly is done.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._file = None
        self._mapping = None
        self._pe = None
        self._sha256 = None
        self._begins = None
        self._ends = None
        self._quarantine_begins = None
        self._quarantine_ends = None
        self.warnings: list[str] = []
        self.exports: dict[str, int] = {}
        try:
            self._file = self.path.open("rb")
            self._file.seek(0, 2)
            self.size = self._file.tell()
            self._file.seek(0)
            if self.size < 64:
                raise PEFormatError("Truncated DOS header")
            self._mapping = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
            self._preflight()
            self._pe = pefile.PE(data=self._mapping, fast_load=True)
            if len(self._pe.sections) != self._section_count:
                raise PEFormatError("Incomplete section table")
            self.machine = self._pe.FILE_HEADER.Machine
            self.image_base = self._pe.OPTIONAL_HEADER.ImageBase
            self.image_size = self._pe.OPTIONAL_HEADER.SizeOfImage
            self.sections = tuple(
                Section(s.Name.rstrip(b"\0").decode("ascii", "surrogateescape"),
                        s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData,
                        s.Misc_VirtualSize, bool(s.Characteristics & 0x20000000))
                for s in self._pe.sections
            )
            self._section_starts = tuple(s.rva for s in self.sections)
            self._validate_sections()
            self._exception_rva, self._exception_size = self._directory(3)
            self._exception_offset = self._validate_exception_directory()
            self._read_exports()
        except BaseException:
            self.close()
            raise

    def _preflight(self) -> None:
        """Validate real file bounds before pefile's intentionally tolerant parser."""
        data = self._mapping
        if data[:2] != b"MZ":
            raise PEFormatError("Invalid DOS signature")
        nt = _U32.unpack_from(data, 0x3C)[0]
        if nt < 64 or nt + 24 > self.size or data[nt:nt + 4] != b"PE\0\0":
            raise PEFormatError("Invalid or truncated NT headers")
        machine, count, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, nt + 4)
        opt = nt + 24
        if machine != 0x8664:
            raise PEFormatError("Only AMD64 (x64) images are supported")
        if not 1 <= count <= _MAX_SECTIONS:
            raise PEFormatError("Invalid section count")
        if opt_size < 112 or opt + opt_size > self.size:
            raise PEFormatError("Truncated optional header")
        if struct.unpack_from("<H", data, opt)[0] != 0x20B:
            raise PEFormatError("Only PE32+ images are supported")
        directory_count = _U32.unpack_from(data, opt + 108)[0]
        if directory_count > 16 or 112 + directory_count * 8 > opt_size:
            raise PEFormatError("Invalid or truncated data-directory table")
        table = opt + opt_size
        table_end = table + 40 * count
        self._header_size = _U32.unpack_from(data, opt + 60)[0]
        image_size = _U32.unpack_from(data, opt + 56)[0]
        if not table_end <= self._header_size <= self.size or image_size < self._header_size:
            raise PEFormatError("Invalid or truncated image headers")
        # pefile copies bytes before the first raw section even in fast mode.
        # Bound that copy before passing it the mmap (never copy a huge code area).
        pointers = [struct.unpack_from("<I", data, table + i * 40 + 20)[0]
                    for i in range(count)]
        first_raw = min((p for p in pointers if p), default=table_end)
        if max(table_end, first_raw) > _MAX_HEADER_COPY:
            raise PEFormatError("Excessive PE header padding")
        self._section_count = count
        self._directories = tuple(struct.unpack_from("<II", data, opt + 112 + i * 8)
                                  for i in range(directory_count))

    def _validate_sections(self) -> None:
        previous_end = self._header_size
        raw_ranges = []
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            end = section.rva + span
            if not span or section.rva < previous_end or end > self.image_size:
                raise PEFormatError("Invalid or overlapping virtual section range")
            previous_end = end
            if section.raw_size:
                raw_end = section.raw_offset + section.raw_size
                if section.raw_offset < self._header_size or raw_end > self.size:
                    raise PEFormatError("Invalid or truncated raw section range")
                raw_ranges.append((section.raw_offset, raw_end))
        raw_ranges.sort()
        for previous, current in zip(raw_ranges, raw_ranges[1:]):
            if previous[1] > current[0]:
                raise PEFormatError("Overlapping raw section ranges")

    def _directory(self, index: int) -> tuple[int, int]:
        rva, size = self._directories[index] if index < len(self._directories) else (0, 0)
        if bool(rva) != bool(size):
            raise PEFormatError("Incomplete data-directory range")
        return rva, size

    def _ensure_open(self) -> None:
        if self._mapping is None:
            raise ValueError("Image is closed")

    @staticmethod
    def _nonnegative(value: int, name: str) -> None:
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"{name} must be a nonnegative integer")

    def section_at(self, rva: int) -> Section | None:
        self._ensure_open()
        self._nonnegative(rva, "rva")
        index = bisect_right(self._section_starts, rva) - 1
        if index >= 0:
            section = self.sections[index]
            if rva < section.rva + max(section.raw_size, section.virtual_size):
                return section
        return None

    def _file_range(self, rva: int, size: int) -> tuple[int, int]:
        self._ensure_open()
        self._nonnegative(rva, "rva")
        self._nonnegative(size, "size")
        if rva >= self.image_size or size > self.image_size - rva:
            raise ValueError("RVA range exceeds SizeOfImage")
        if rva < self._header_size:
            if size > self._header_size - rva:
                raise ValueError("Read crosses the PE header boundary")
            return rva, rva + size
        section = self.section_at(rva)
        if section is None:
            raise ValueError("RVA is not mapped by a section")
        delta = rva - section.rva
        if delta >= section.raw_size or size > section.raw_size - delta:
            raise ValueError("Read crosses a section or accesses virtual zero-fill")
        offset = section.raw_offset + delta
        if offset + size > self.size:
            raise ValueError("Read exceeds the mapped file")
        return offset, offset + size

    def rva_to_offset(self, rva: int) -> int:
        return self._file_range(rva, 1)[0]

    def read(self, rva: int, size: int) -> bytes:
        start, end = self._file_range(rva, size)
        return self._mapping[start:end]

    def section_bytes(self, section: Section) -> bytes:
        self._ensure_open()
        if section not in self.sections:
            raise ValueError("Section does not belong to this image")
        if not section.raw_size:
            return b""
        return self.read(section.rva, section.raw_size)

    def is_executable(self, rva: int) -> bool:
        section = self.section_at(rva)
        return bool(section and section.executable and rva - section.rva < section.raw_size)

    @property
    def sha256(self) -> str:
        self._ensure_open()
        if self._sha256 is None:
            # hashlib consumes mmap's buffer directly, without a file-sized bytes copy.
            self._sha256 = hashlib.sha256(self._mapping).hexdigest()
        return self._sha256

    def _directory_range(self, rva: int, size: int, label: str) -> tuple[int, int]:
        try:
            return self._file_range(rva, size)
        except ValueError as exc:
            raise PEFormatError(f"Invalid {label}: {exc}") from exc

    def _validate_exception_directory(self) -> int | None:
        if not self._exception_size:
            return None
        if (self._exception_size % _RUNTIME_FUNCTION.size or
                self._exception_size // _RUNTIME_FUNCTION.size > _MAX_FUNCTIONS):
            raise PEFormatError("Invalid or excessive RUNTIME_FUNCTION count")
        return self._directory_range(self._exception_rva, self._exception_size,
                                     "exception directory")[0]

    def _load_functions(self) -> None:
        self._ensure_open()
        if self._begins is not None:
            return
        begins, ends = array("I"), array("I")
        quarantine_begins, quarantine_ends = array("I"), array("I")
        previous_begin = previous_end = -1
        ambiguous_end = 0
        duplicates = components = quarantined = 0
        first_overlap = None
        if self._exception_offset is not None:
            stop = self._exception_offset + self._exception_size
            for offset in range(self._exception_offset, stop, _RUNTIME_FUNCTION.size):
                begin, end, _unwind = _RUNTIME_FUNCTION.unpack_from(self._mapping, offset)
                section = self.section_at(begin)
                row = (offset - self._exception_offset) // _RUNTIME_FUNCTION.size
                if (begin >= end or section is None or not section.executable or
                        end > section.rva + section.raw_size):
                    raise PEFormatError(
                        f"Invalid RUNTIME_FUNCTION #{row}: [0x{begin:X}, 0x{end:X})")
                # BeginAddress must be sorted, but EndAddress need not be: real
                # packed images can contain overlapping, otherwise mapped rows.
                if begin < previous_begin:
                    raise PEFormatError(f"Unsorted RUNTIME_FUNCTION #{row}: 0x{begin:X}")
                if begin == previous_begin and end == previous_end:
                    duplicates += 1
                    continue
                previous_begin, previous_end = begin, end
                if begin < ambiguous_end:
                    ambiguous_end = max(ambiguous_end, end)
                    quarantine_ends[-1] = ambiguous_end
                    quarantined += 1
                    continue
                if ends and begin < ends[-1]:
                    old_begin, old_end = begins.pop(), ends.pop()
                    ambiguous_end = max(old_end, end)
                    quarantine_begins.append(old_begin)
                    quarantine_ends.append(ambiguous_end)
                    components += 1
                    quarantined += 2
                    if first_overlap is None:
                        first_overlap = (row, old_begin, old_end, begin, end)
                    continue
                begins.append(begin)
                ends.append(end)
        # Never choose one of several plausible bounds. Quarantine the whole
        # connected overlap component, including non-overlapping tails, so a
        # caller cannot mistake any of its boundaries for uniquely established.
        if duplicates:
            self.warnings.append(
                f"Exception directory: deduplicated {duplicates} identical function ranges")
        if first_overlap is not None:
            row, old_begin, old_end, begin, end = first_overlap
            self.warnings.append(
                f"Exception directory: quarantined {quarantined} RUNTIME_FUNCTION records "
                f"in {components} overlapping components; first overlap at #{row}: "
                f"[0x{old_begin:X}, 0x{old_end:X}) / [0x{begin:X}, 0x{end:X}); "
                "function boundaries in these components are unavailable")
        self._quarantine_begins, self._quarantine_ends = quarantine_begins, quarantine_ends
        self._begins, self._ends = begins, ends

    def boundary_quarantined(self, rva: int) -> bool:
        """Whether rva belongs to an ambiguous, half-open overlap component.

        False means only that this RVA was not quarantined: it does not establish
        a function boundary. True must disable leaf/padding fallback as well as
        unwind-based boundary inference. The function index is loaded lazily.
        """
        self._nonnegative(rva, "rva")
        self._load_functions()
        index = bisect_right(self._quarantine_begins, rva) - 1
        return index >= 0 and rva < self._quarantine_ends[index]

    def function_bounds(self, rva: int) -> tuple[int, int] | None:
        self._nonnegative(rva, "rva")
        self._load_functions()
        index = bisect_right(self._begins, rva) - 1
        if index >= 0 and rva < self._ends[index]:
            return self._begins[index], self._ends[index]
        return None

    def iter_functions(self) -> Iterator[tuple[int, int]]:
        self._load_functions()
        return zip(self._begins, self._ends)

    def _export_string(self, rva: int) -> str:
        start, _ = self._directory_range(rva, 1, "export name")
        section = self.section_at(rva)
        remaining = (section.raw_size - (rva - section.rva)
                     if section else self._header_size - rva)
        end = self._mapping.find(b"\0", start, start + min(remaining, _MAX_NAME))
        if end < 0:
            raise PEFormatError("Unterminated or excessive export name")
        return self._mapping[start:end].decode("ascii", "surrogateescape")

    def _read_exports(self) -> None:
        rva, size = self._directory(0)
        if not size:
            return
        offset, _ = self._directory_range(rva, size, "export directory")
        if size < 40:
            raise PEFormatError("Truncated export directory")
        fields = struct.unpack_from("<IIHHIIIIIII", self._mapping, offset)
        functions, names, eat, name_table, ordinals = fields[6:]
        if functions > _MAX_EXPORTS or names > _MAX_EXPORTS:
            raise PEFormatError("Excessive export table count")
        if not names:
            return
        if not functions:
            raise PEFormatError("Export names without an address table")
        eat_offset = self._directory_range(eat, functions * 4, "export addresses")[0]
        names_offset = self._directory_range(name_table, names * 4, "export names")[0]
        ordinals_offset = self._directory_range(ordinals, names * 2, "export ordinals")[0]
        for index in range(names):
            name_rva = _U32.unpack_from(self._mapping, names_offset + index * 4)[0]
            ordinal = struct.unpack_from("<H", self._mapping, ordinals_offset + index * 2)[0]
            if ordinal >= functions:
                raise PEFormatError("Export ordinal exceeds its address table")
            target = _U32.unpack_from(self._mapping, eat_offset + ordinal * 4)[0]
            name = self._export_string(name_rva)
            if not target or rva <= target < rva + size:
                continue  # Null exports and forwarded exports are not local entrypoints.
            if target >= self.image_size or (target >= self._header_size and
                                             self.section_at(target) is None):
                raise PEFormatError("Export target is outside the image")
            if name in self.exports and self.exports[name] != target:
                raise PEFormatError("Ambiguous duplicate export name")
            self.exports[name] = target

    def close(self) -> None:
        if self._pe is not None:
            self._pe.close()
            self._pe = None
        if self._mapping is not None:
            self._mapping.close()
            self._mapping = None
        if self._file is not None:
            self._file.close()
            self._file = None

    def __enter__(self) -> Image:
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
