"""Synthetic PE tests; no game DLLs or workspace dumps are required."""
from array import array
import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from zzz_locator.pe import Image, PEFormatError, Section

NT = 0x80
OPT = NT + 24
TABLE = OPT + 240
HEADERS = 0x400


def put_directory(data, index, rva, size):
    struct.pack_into("<II", data, OPT + 112 + index * 8, rva, size)


def put_section(data, index, name, rva, raw_offset, raw_size, virtual_size, flags):
    struct.pack_into("<8sIIIIIIHHI", data, TABLE + index * 40,
                     name, virtual_size, rva, raw_size, raw_offset, 0, 0, 0, 0, flags)


def headers(count=5, image_size=0x6000):
    data = bytearray(HEADERS)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, NT)
    data[NT:NT + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, NT + 4, 0x8664, count, 0, 0, 0, 240, 0x2022)
    struct.pack_into("<H", data, OPT, 0x20B)
    struct.pack_into("<I", data, OPT + 16, 0x1010)
    struct.pack_into("<Q", data, OPT + 24, 0x180000000)
    struct.pack_into("<II", data, OPT + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, OPT + 56, image_size, HEADERS)
    struct.pack_into("<H", data, OPT + 68, 3)
    struct.pack_into("<I", data, OPT + 108, 16)
    return data


def minimal_pe():
    data = headers() + bytearray(0x800)
    put_section(data, 0, b".text", 0x1000, 0x400, 0x200, 0x300, 0x60000020)
    put_section(data, 1, b".xdata", 0x2000, 0x600, 0x200, 0x200, 0x40000040)
    put_section(data, 2, b".runtime", 0x3000, 0x800, 0x200, 0x200, 0x40000040)
    put_section(data, 3, b".edata", 0x4000, 0xA00, 0x200, 0x200, 0x40000040)
    put_section(data, 4, b".bss", 0x5000, 0, 0, 0x100, 0xC0000080)
    data[0x400:0x600] = bytes(range(256)) * 2
    put_directory(data, 3, 0x3000, 24)
    struct.pack_into("<IIIIII", data, 0x800, 0x1010, 0x1020, 0x2000,
                     0x1040, 0x1060, 0x2000)
    put_directory(data, 0, 0x4000, 0x180)
    struct.pack_into("<IIHHIIIIIII", data, 0xA00,
                     0, 0, 0, 0, 0, 1, 3, 3, 0x4040, 0x4050, 0x4060)
    struct.pack_into("<III", data, 0xA40, 0x1010, 0x4100, 0x2000)
    struct.pack_into("<III", data, 0xA50, 0x4070, 0x4080, 0x4090)
    struct.pack_into("<HHH", data, 0xA60, 0, 1, 2)
    for offset, value in ((0xA70, b"il2cpp_init\0"), (0xA80, b"Forwarded\0"),
                          (0xA90, b"Data\0"), (0xB00, b"KERNEL32.Sleep\0")):
        data[offset:offset + len(value)] = value
    return data


class ImageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "synthetic.dll"
        self.data = minimal_pe()
        self.path.write_bytes(self.data)

    def tearDown(self):
        self.temp.cleanup()

    def write(self, data):
        self.path.write_bytes(data)
        return self.path

    def test_metadata_exports_and_original_sha(self):
        original = bytes(self.data)
        with Image(self.path) as image:
            self.assertEqual(image.path, self.path)
            self.assertEqual(image.size, len(original))
            self.assertEqual(image.machine, 0x8664)
            self.assertEqual(image.image_base, 0x180000000)
            self.assertEqual(image.image_size, 0x6000)
            self.assertEqual(image.exports, {"il2cpp_init": 0x1010, "Data": 0x2000})
            self.assertEqual(image.sections[0].name, ".text")
            self.assertTrue(image.sections[0].executable)
            self.assertEqual(image.sha256, hashlib.sha256(original).hexdigest())
            self.assertEqual(image.sha256, image.sha256)
            self.assertFalse(image.is_executable(image.exports["Data"]))
            with self.assertRaises(TypeError):
                image._mapping[0] = 0
        self.assertEqual(self.path.read_bytes(), original)
        image.close()
        for operation in (lambda: image.read(0, 2), lambda: image.sha256,
                          lambda: image.function_bounds(0x1010), lambda: image.__enter__()):
            with self.assertRaisesRegex(ValueError, "closed"):
                operation()

    def test_headers_raw_sections_and_virtual_zero(self):
        with Image(self.path) as image:
            self.assertEqual(image.read(0, 2), b"MZ")
            self.assertEqual(image.rva_to_offset(0), 0)
            self.assertEqual(image.rva_to_offset(0x1010), 0x410)
            self.assertEqual(image.read(0x1010, 4), bytes(range(16, 20)))
            self.assertEqual(image.read(0x1010, 0), b"")
            self.assertEqual(image.section_bytes(image.sections[0]), bytes(range(256)) * 2)
            self.assertEqual(image.section_bytes(image.sections[-1]), b"")
            self.assertIsNone(image.section_at(0))
            self.assertIsNone(image.section_at(0x1800))
            self.assertEqual(image.section_at(0x1250).name, ".text")
            self.assertFalse(image.is_executable(0x1250))
            self.assertTrue(image.is_executable(0x1010))
            self.assertFalse(image.is_executable(0x2000))
            for rva, size in ((-1, 1), (0, -1), (0x3FF, 2), (0x11FF, 2),
                              (0x1200, 1), (0x5000, 1), (0x1800, 1),
                              (0x6000, 0), (2**100, 1), (0, 2**100), (1.5, 1), (True, 1)):
                with self.subTest(rva=rva, size=size), self.assertRaises(ValueError):
                    image.read(rva, size)
            for rva in (-1, 0x1200, 0x1800, 0x6000):
                with self.assertRaises(ValueError):
                    image.rva_to_offset(rva)
            with self.assertRaises(ValueError):
                image.section_bytes(Section("foreign", 0, 0, 0, 0, False))

    def test_crossing_adjacent_sections_is_rejected(self):
        put_section(self.data, 0, b".text", 0x1E00, 0x400, 0x200, 0x200, 0x60000020)
        put_directory(self.data, 0, 0, 0)
        put_directory(self.data, 3, 0, 0)
        with Image(self.write(self.data)) as image:
            self.assertEqual(image.read(0x1FF0, 16), bytes(range(240, 256)))
            with self.assertRaises(ValueError):
                image.read(0x1FF0, 17)

    def test_runtime_functions_use_directory_not_section_name(self):
        with Image(self.path) as image:
            self.assertIsNone(image._begins)
            self.assertEqual(image.function_bounds(0x1010), (0x1010, 0x1020))
            self.assertEqual(image.function_bounds(0x101F), (0x1010, 0x1020))
            self.assertIsNone(image.function_bounds(0x1020))
            self.assertIsNone(image.function_bounds(0x1030))
            self.assertIsNone(image.function_bounds(0))
            self.assertEqual(list(image.iter_functions()), [(0x1010, 0x1020), (0x1040, 0x1060)])
            self.assertIsInstance(image._begins, array)
            self.assertEqual(image._begins.itemsize, 4)
            with self.assertRaises(ValueError):
                image.function_bounds(-1)

    def test_absent_directories(self):
        put_directory(self.data, 0, 0, 0)
        put_directory(self.data, 3, 0, 0)
        with Image(self.write(self.data)) as image:
            self.assertEqual(image.exports, {})
            self.assertEqual(list(image.iter_functions()), [])
            self.assertIsNone(image.function_bounds(0x1010))

    def test_no_eager_full_directory_parse(self):
        with patch("pefile.PE.full_load", side_effect=AssertionError("eager full parse")), \
             patch("pefile.PE.parse_data_directories", side_effect=AssertionError("directory parse")):
            with Image(self.path) as image:
                self.assertEqual(len(image.exports), 2)
                self.assertIsNone(image._begins)

    def test_bad_and_truncated_headers(self):
        variations = [b"", b"MZ", b"not a PE" * 100, self.data[:200], self.data[:-1]]
        for offset, fmt, value in ((NT + 4, "<H", 0x14C), (OPT, "<H", 0x10B),
                                   (NT + 6, "<H", 0), (NT + 20, "<H", 111),
                                   (OPT + 108, "<I", 17), (OPT + 60, "<I", 100),
                                   (OPT + 56, "<I", 0x2000), (0x3C, "<I", 0xFFFFFFF0)):
            data = bytearray(self.data)
            struct.pack_into(fmt, data, offset, value)
            variations.append(data)
        for index, data in enumerate(variations):
            with self.subTest(index=index), self.assertRaises(PEFormatError):
                Image(self.write(data))
        # Constructor failures must release the mapping/file even on Windows.
        self.path.unlink()

    def test_bad_section_mappings(self):
        changes = ((0, 12, 0x200), (1, 12, 0x1100), (1, 20, 0x400),
                   (0, 20, 0x200), (0, 16, 0x100000), (0, 8, 0xFFFFFFFF))
        for section, field, value in changes:
            data = bytearray(self.data)
            struct.pack_into("<I", data, TABLE + section * 40 + field, value)
            with self.subTest(change=(section, field, value)), self.assertRaises(PEFormatError):
                Image(self.write(data))

    def test_bad_exception_directory_bounds_and_count(self):
        for rva, size in ((0x3000, 13), (0x31FC, 12), (0x3200, 12),
                          (0x3000, (4 * 1024 * 1024 + 1) * 12), (0, 12), (0x3000, 0)):
            data = bytearray(self.data)
            put_directory(data, 3, rva, size)
            with self.subTest(rva=rva, size=size), self.assertRaises(PEFormatError):
                Image(self.write(data))

    def test_bad_runtime_records_fail_lazily_without_partial_index(self):
        for begin, end in ((0x1040, 0x1040), (0x1040, 0x1030),
                           (0x1000, 0x1010), (0x2000, 0x2010), (0x11FF, 0x1201),
                           (0, 0), (0xFFFFFFF0, 0xFFFFFFFF)):
            data = bytearray(self.data)
            struct.pack_into("<II", data, 0x80C, begin, end)
            with self.subTest(begin=begin, end=end), Image(self.write(data)) as image:
                for _ in range(2):
                    with self.assertRaises(PEFormatError):
                        list(image.iter_functions())
                    self.assertIsNone(image._begins)

    def runtime_records(self, records):
        data = bytearray(self.data)
        put_directory(data, 3, 0x3000, len(records) * 12)
        for index, record in enumerate(records):
            struct.pack_into("<III", data, 0x800 + index * 12, *record)
        return self.write(data)

    def test_identical_ranges_with_distinct_unwind_are_deduplicated(self):
        records = [(0x1010, 0x1020, 0x2000), (0x1010, 0x1020, 0x2010),
                   (0x1010, 0x1020, 0x2020), (0x1040, 0x1060, 0x2000)]
        with Image(self.runtime_records(records)) as image:
            self.assertEqual(image.warnings, [])
            self.assertEqual(list(image.iter_functions()), [(0x1010, 0x1020), (0x1040, 0x1060)])
            self.assertEqual(image.function_bounds(0x1018), (0x1010, 0x1020))
            self.assertFalse(image.boundary_quarantined(0x1018))
            self.assertEqual(len(image.warnings), 1)
            self.assertIn("deduplicated 2", image.warnings[0])
            self.assertEqual(len(list(image.iter_functions())), 2)
            self.assertEqual(len(image.warnings), 1)

    def test_real_33_overlap_shape_is_quarantined_locally(self):
        # The actual 3.3 tail has [0x202FE4A2,0x202FE6EA) followed by
        # [0x202FE4AA,0x202FE6FA): increasing starts, distinct overlapping ends.
        records = [(0x1000, 0x1008, 0x2000), (0x1010, 0x1080, 0x2000),
                   (0x1018, 0x1090, 0x2010), (0x1090, 0x10B0, 0x2020)]
        with Image(self.runtime_records(records)) as image:
            self.assertEqual(list(image.iter_functions()), [(0x1000, 0x1008), (0x1090, 0x10B0)])
            for rva in (0x1010, 0x1017, 0x1018, 0x107F, 0x1080, 0x108F):
                self.assertIsNone(image.function_bounds(rva))
                self.assertTrue(image.boundary_quarantined(rva))
            for rva in (0, 0x1000, 0x100F, 0x1090, 0x109F, image.image_size):
                self.assertFalse(image.boundary_quarantined(rva))
            self.assertEqual(image.function_bounds(0x1090), (0x1090, 0x10B0))
            self.assertEqual(len(image.warnings), 1)
            self.assertIn("quarantined 2", image.warnings[0])
            self.assertIn("1 overlapping components", image.warnings[0])

    def test_nested_same_begin_and_transitive_overlap_components(self):
        records = [(0x1000, 0x1008, 0x2000), (0x1010, 0x1080, 0x2000),
                   (0x1010, 0x1030, 0x2010), (0x1070, 0x1090, 0x2020),
                   (0x1088, 0x10A0, 0x2030), (0x10A0, 0x10B0, 0x2000),
                   (0x10C0, 0x10E0, 0x2000), (0x10D0, 0x10F0, 0x2010),
                   (0x10F0, 0x1100, 0x2000)]
        with Image(self.runtime_records(records)) as image:
            self.assertEqual(list(image.iter_functions()),
                             [(0x1000, 0x1008), (0x10A0, 0x10B0), (0x10F0, 0x1100)])
            for rva in (0x1010, 0x1030, 0x109F, 0x10C0, 0x10EF):
                self.assertIsNone(image.function_bounds(rva))
                self.assertTrue(image.boundary_quarantined(rva))
            for rva in (0x100F, 0x10A0, 0x10BF, 0x10F0):
                self.assertFalse(image.boundary_quarantined(rva))
            self.assertIsInstance(image._quarantine_begins, array)
            self.assertEqual(list(image._quarantine_begins), [0x1010, 0x10C0])
            self.assertEqual(list(image._quarantine_ends), [0x10A0, 0x10F0])
            self.assertEqual(image.function_bounds(0x10A0), (0x10A0, 0x10B0))
            self.assertIn("quarantined 6", image.warnings[0])
            self.assertIn("2 overlapping components", image.warnings[0])

    def test_quarantine_query_is_lazy_and_invalid_input_is_rejected(self):
        records = [(0x1010, 0x1050, 0x2000), (0x1020, 0x1060, 0x2010)]
        with Image(self.runtime_records(records)) as image:
            self.assertIsNone(image._quarantine_begins)
            self.assertTrue(image.boundary_quarantined(0x1010))
            self.assertIsNotNone(image._begins)
            self.assertEqual(image._quarantine_begins.itemsize, 4)
            for rva in (-1, 1.5, True):
                with self.assertRaises(ValueError):
                    image.boundary_quarantined(rva)
        with self.assertRaisesRegex(ValueError, "closed"):
            image.boundary_quarantined(0x1010)

    def test_quarantined_aligned_cc_candidate_cannot_fall_back_to_leaf(self):
        from zzz_locator.engine import Analyzer

        records = [(0x1010, 0x1050, 0x2000), (0x1020, 0x1060, 0x2010)]
        path = self.runtime_records(records)
        data = bytearray(path.read_bytes())
        for rva in (0x1010, 0x1020, 0x1050, 0x1070):
            offset = 0x400 + rva - 0x1000
            data[offset - 1] = 0xCC
            data[offset:offset + 3] = b"\x31\xc0\xc3"  # xor eax,eax; ret
        with Image(self.write(data)) as image:
            analyzer = Analyzer(image)
            for rva in (0x1010, 0x1020, 0x1050):
                self.assertEqual(rva & 15, 0)
                self.assertEqual(image.read(rva - 1, 1), b"\xCC")
                self.assertIsNone(image.function_bounds(rva))
                self.assertTrue(image.boundary_quarantined(rva))
                self.assertFalse(analyzer.entry_valid(rva))
                self.assertEqual(analyzer.instructions(rva), [])
            self.assertFalse(image.boundary_quarantined(0x1070))
            self.assertTrue(analyzer.entry_valid(0x1070))

    def test_corrupt_record_after_overlap_is_not_silently_accepted(self):
        records = [(0x1010, 0x1050, 0x2000), (0x1020, 0x1060, 0x2010),
                   (0x1040, 0xFFFFFFFF, 0x2020)]
        with Image(self.runtime_records(records)) as image:
            with self.assertRaisesRegex(PEFormatError, "Invalid RUNTIME_FUNCTION #2"):
                list(image.iter_functions())
            self.assertIsNone(image._begins)
            self.assertEqual(image.warnings, [])

    def test_bad_exports(self):
        variations = []
        for offset, fmt, value in ((0xA60, "<H", 3), (0xA50, "<I", 0x4200),
                                   (0xA14, "<I", 1024 * 1024 + 1),
                                   (0xA40, "<I", 0x6000), (0xA1C, "<I", 0x1800)):
            data = bytearray(self.data)
            struct.pack_into(fmt, data, offset, value)
            variations.append(data)
        data = bytearray(self.data)
        struct.pack_into("<I", data, 0xA50, 0x41FF)
        data[0xBFF] = 65
        variations.append(data)
        for index, data in enumerate(variations):
            with self.subTest(index=index), self.assertRaises(PEFormatError):
                Image(self.write(data))

    def test_close_after_context_exception(self):
        image = Image(self.path)
        with self.assertRaisesRegex(RuntimeError, "sentinel"):
            with image:
                raise RuntimeError("sentinel")
        self.assertIsNone(image._mapping)
        self.path.unlink()

    def test_sparse_400mb_code_and_million_runtime_records(self):
        count = 1_000_000
        code_size = 400 * 1024 * 1024
        runtime_size = count * 12
        runtime_raw_size = (runtime_size + 0x1FF) & ~0x1FF
        runtime_rva = 0x1000 + code_size
        image_size = (runtime_rva + runtime_raw_size + 0xFFF) & ~0xFFF
        data = headers(count=2, image_size=image_size)
        put_section(data, 0, b"il2cpp", 0x1000, HEADERS, code_size, code_size, 0x60000020)
        put_section(data, 1, b".other", runtime_rva, HEADERS + code_size,
                    runtime_raw_size, runtime_raw_size, 0x40000040)
        put_directory(data, 3, runtime_rva, runtime_size)
        block = bytearray(12000)
        with self.path.open("wb") as stream:
            stream.write(data)
            stream.seek(HEADERS + code_size)
            for base in range(0, count, 1000):
                for j in range(1000):
                    begin = 0x1000 + (base + j) * 16
                    struct.pack_into("<III", block, j * 12, begin, begin + 8, 0)
                stream.write(block)
            stream.truncate(HEADERS + code_size + runtime_raw_size)
        with Image(self.path) as image:
            self.assertIsNone(image._begins)
            last = 0x1000 + (count - 1) * 16
            self.assertEqual(image.function_bounds(last + 4), (last, last + 8))
            self.assertEqual(len(image._begins), count)
            self.assertLessEqual((image._begins.buffer_info()[1] +
                                  image._ends.buffer_info()[1]) * 4, 8_000_000)
            self.assertEqual(sum(1 for _ in image.iter_functions()), count)
            self.assertEqual(image.read(0x1000, 4), b"\0" * 4)


if __name__ == "__main__":
    unittest.main()
