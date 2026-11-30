"""Regression tests for applying complete public FFI adapter blocks in isolation."""
import unittest

from tools.tests.validate_locator import replace_symbol


ADAPTER = '''pub unsafe fn resolver(ty: *const u8) -> *const u8 {
    type Native = unsafe extern "fastcall" fn(*const u8, bool) -> *const u8;
    std::mem::transmute::<usize, Native>(base() + 0x1234)(ty, true)
}'''


class ReplacementTests(unittest.TestCase):
    def test_import_can_be_replaced_by_single_public_adapter(self):
        original = (
            '// keep before\n'
            'import!(resolver(ty: *const u8) -> *const u8 = 0x5678); // old binding\n'
            'import!(other() -> () = 0x9999);\n'
        )
        actual = replace_symbol(original, 'resolver', ADAPTER)
        self.assertEqual(actual, '// keep before\n' + ADAPTER + '\nimport!(other() -> () = 0x9999);\n')
        self.assertEqual(actual.count('pub unsafe fn resolver('), 1)
        self.assertNotIn('0x5678', actual)

    def test_adapter_replaces_an_existing_adapter_without_duplicate_symbols(self):
        original = '// keep before\n' + ADAPTER + '\n// keep after\n'
        updated = ADAPTER.replace('0x1234', '0x4321')
        actual = replace_symbol(original, 'resolver', updated)
        self.assertEqual(actual, '// keep before\n' + updated + '\n// keep after\n')
        self.assertEqual(replace_symbol(actual, 'resolver', updated), actual)

    def test_comment_and_string_braces_do_not_truncate_existing_function(self):
        old = '''pub unsafe fn resolver(ty: *const u8) -> *const u8 {
    // A comment containing } must not close the function.
    /* Another { comment } */
    let _text = "}";
    if ty.is_null() { return ty; }
    ty
}'''
        original = old + '\n// unrelated tail\n'
        self.assertEqual(replace_symbol(original, 'resolver', ADAPTER), ADAPTER + '\n// unrelated tail\n')

    def test_shared_prefix_helper_and_other_imports_are_untouched(self):
        helper = 'pub unsafe fn resolver_helper() {}\n'
        original = helper + 'import!(resolver(ty: *const u8) -> *const u8 = 0x5678);\n'
        self.assertEqual(replace_symbol(original, 'resolver', ADAPTER), helper + ADAPTER + '\n')

    def test_unknown_symbol_and_unbalanced_function_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'unknown replacement symbol'):
            replace_symbol('pub unsafe fn unrelated() {}', 'resolver', ADAPTER)
        with self.assertRaisesRegex(ValueError, 'unbalanced function'):
            replace_symbol('pub unsafe fn resolver() { if true {', 'resolver', ADAPTER)


if __name__ == '__main__':
    unittest.main()
