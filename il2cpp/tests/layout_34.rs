//! ZZZ 3.4 layout regression tests against the actual production FFI source.
//! All imported native entries are replaced locally; GameAssembly is never loaded.

mod util {
    use std::cell::{Cell, RefCell};

    macro_rules! import {
    (il2cpp_vm_method_get_arguments($method:ident: *const u8) -> *const u8 = $rva:expr) => {
        pub unsafe fn il2cpp_vm_method_get_arguments($method: *const u8) -> *const u8 {
            crate::util::arguments_for($method)
        }
    };
    ($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty = $rva:expr) => {
        #[allow(unused_variables)]
        pub unsafe fn $name($($arg: $ty),*) -> $ret {
            panic!("native entry point disabled in layout test: {}", stringify!($name))
        }
    };
}

    pub(crate) use import;
    const GLOBAL_ANCHOR: usize = 0x51DC000;
    thread_local! {
        // Only the global slots used by the FFI are backed, not an entire DLL image.
        static GLOBALS: RefCell<Box<[u64; 0x100]>> = RefCell::new(Box::new([0; 0x100]));
        static ARGUMENTS: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
        static ARGUMENT_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    pub fn base() -> usize {
        GLOBALS.with(|slots| slots.borrow().as_ptr() as usize - GLOBAL_ANCHOR)
    }

    pub fn reset() {
        GLOBALS.with(|slots| slots.borrow_mut().fill(0));
        ARGUMENTS.with(|args| args.set((0, 0)));
        ARGUMENT_CALLS.with(|calls| calls.set(0));
    }

    pub fn global(offset: usize, value: usize) {
        assert_eq!(offset % 8, 0);
        GLOBALS.with(|slots| slots.borrow_mut()[offset / 8] = value as u64);
    }

    pub fn set_arguments(method: *const u8, arguments: *const u8) {
        ARGUMENTS.with(|args| args.set((method as usize, arguments as usize)));
        ARGUMENT_CALLS.with(|calls| calls.set(0));
    }

    pub fn arguments_for(method: *const u8) -> *const u8 {
        ARGUMENTS.with(|args| {
            let (expected_method, arguments) = args.get();
            assert_ne!(expected_method, 0, "ParamInfo fixture not installed");
            assert_eq!(method as usize, expected_method);
            ARGUMENT_CALLS.with(|calls| calls.set(calls.get() + 1));
            arguments as *const u8
        })
    }

    pub fn argument_calls() -> usize {
        ARGUMENT_CALLS.with(Cell::get)
    }
}

#[allow(dead_code)]
#[path = "../src/ffi.rs"]
mod ffi;

#[test]
fn class_and_type_definition_use_34_offsets() {
    let mut class = [0u64; 32];
    let mut definition = [0u64; 10];
    let methods = [0x1110usize, 0x2220, 0x3330];
    let interfaces = [0x4440usize, 0x5550];
    let fields = [0u64; 4];
    let generic = [0u64; 4];
    let image = [0u64; 2];
    let name = b"Layout34\0";
    unsafe {
        let c = class.as_mut_ptr().cast::<u8>();
        let d = definition.as_mut_ptr().cast::<u8>();
        c.cast::<usize>().write(image.as_ptr() as usize);
        c.add(0x10).cast::<usize>().write(d as usize);
        c.add(0x50).cast::<usize>().write(name.as_ptr() as usize);
        c.add(0x58).cast::<usize>().write(methods.as_ptr() as usize);
        c.add(0x60)
            .cast::<usize>()
            .write(interfaces.as_ptr() as usize);
        c.add(0x78).cast::<usize>().write(fields.as_ptr() as usize);
        c.add(0x28).cast::<usize>().write(generic.as_ptr() as usize);
        c.add(0xA4).cast::<u32>().write(0x02000123);
        c.add(0xC2).cast::<u16>().write(3);
        c.add(0xC4).cast::<u16>().write(0xBBBB); // Previous method count location.
        d.add(0x1C).cast::<u32>().write(0x89ABCDEF);
        d.add(0x34).cast::<u16>().write(7);
        d.add(0x40).cast::<u16>().write(2);
        d.add(0x18).cast::<u32>().write(0x12345678);
        d.add(0x38).cast::<u16>().write(0xAAAA);
        d.add(0x42).cast::<u16>().write(0xCCCC);

        assert_eq!(ffi::il2cpp_class_get_image(c), image.as_ptr().cast());
        assert_eq!(ffi::il2cpp_class_get_name(c), name.as_ptr().cast());
        assert_eq!(ffi::il2cpp_class_get_type_defition(c), d);
        assert_eq!(
            ffi::il2cpp_type_definition_get_namespace_index(d),
            0x89ABCDEF
        );
        assert_eq!(ffi::il2cpp_type_definition_get_field_count(d), 7);
        assert_eq!(ffi::il2cpp_class_get_fields(c), fields.as_ptr().cast());
        assert_eq!(
            ffi::il2cpp_class_get_generic_class(c),
            generic.as_ptr().cast()
        );
        assert_eq!(ffi::il2cpp_class_get_token(c), 0x02000123);
        assert_eq!(ffi::il2cpp_class_get_type(c), c.add(0x80).cast());
        let mut count = usize::MAX;
        assert_eq!(
            ffi::il2cpp_class_get_methods(c, &mut count),
            methods.as_ptr()
        );
        assert_eq!(count, 3);
        assert_eq!(
            ffi::il2cpp_class_get_interfaces(c, &mut count),
            interfaces.as_ptr()
        );
        assert_eq!(count, 2);
    }
}

#[test]
fn method_layout_and_type_attributes_preserve_bits() {
    let mut method = [0u64; 8];
    let mut ty = [0u128; 1];
    unsafe {
        let m = method.as_mut_ptr().cast::<u8>();
        m.cast::<usize>().write(0x12345678);
        m.add(8).cast::<usize>().write(0x87654320);
        m.add(0x2C).cast::<u16>().write(0xF411);
        m.add(0x2E).cast::<u16>().write(0xBEEF); // Previous attribute location.
        m.add(0x32).write(0x81);
        ty.as_mut_ptr()
            .cast::<u8>()
            .add(8)
            .cast::<u32>()
            .write(0xF1234567);
        assert_eq!(ffi::il2cpp_method_get_attrs(m), 0xF411);
        assert_eq!(ffi::il2cpp_method_get_arg_count(m), 0x81);
        assert_eq!(ffi::il2cpp_method_get_address(m), 0x12345678);
        assert_eq!(ffi::il2cpp_method_get_class(m) as usize, 0x87654320);
        assert_eq!(ffi::il2cpp_type_get_attrs(ty.as_ptr()), 0xF1234567);
    }
}

#[test]
fn param_info_type_first_name_second_with_24_byte_stride() {
    util::reset();
    let method = [0u64; 8];
    let types = [0u128; 2];
    let names: [&[u8]; 2] = [b"first\0", b"second\0"];
    let mut parameters = [0usize; 6];
    for i in 0..2 {
        parameters[i * 3] = types.as_ptr().wrapping_add(i) as usize;
        parameters[i * 3 + 1] = names[i].as_ptr() as usize;
        parameters[i * 3 + 2] = 0xDEAD0000 + i; // Token/padding, never a pointer.
    }
    let m = method.as_ptr().cast();
    util::set_arguments(m, parameters.as_ptr().cast());
    unsafe {
        for i in 0..2 {
            assert_eq!(ffi::il2cpp_method_get_arg_type(m, i), types.as_ptr().add(i));
            assert_eq!(
                ffi::il2cpp_method_get_arg_name(m, i),
                names[i].as_ptr().cast()
            );
        }
    }
    assert_eq!(util::argument_calls(), 4);
}

#[test]
fn field_token_decode_wraps_subtraction() {
    let mut field = [0u64; 4];
    unsafe {
        let f = field.as_mut_ptr().cast::<u8>();
        for token in [0u32, 0x04000123, 0xF0000000, u32::MAX] {
            f.add(24)
                .cast::<u32>()
                .write(token.wrapping_add(0x595459D2));
            assert_eq!(ffi::il2cpp_field_get_token(f), token);
        }
    }
}

#[test]
fn compressed_parent_uses_nonzero_pointer_base_and_b0_offset() {
    util::reset();
    let allocation = [0u64; 64];
    let base_struct = [allocation.as_ptr() as u64, 0, 0, 0, 0, 0];
    let mut class = [0u64; 32];
    util::global(0xC0, base_struct.as_ptr() as usize);
    unsafe {
        let c = class.as_mut_ptr().cast::<u8>();
        c.add(0xA0).cast::<u32>().write(0x18); // Previous parent field must be ignored.
        assert_eq!(ffi::il2cpp_ptr_base(), allocation.as_ptr() as u64);
        assert!(ffi::il2cpp_class_get_parent(c).is_null());
        c.add(0xB0).cast::<u32>().write(0x40);
        assert_eq!(
            ffi::il2cpp_class_get_parent(c),
            allocation.as_ptr().cast::<u8>().add(0x40)
        );
    }
    util::reset();
}

struct GenericFixture {
    header: Box<[u64; 0x40]>,
    metadata: Box<[u64; 0x1000]>,
    class: Box<[u64; 32]>,
    generic: Box<[u64; 4]>,
    type_offset: i32,
    container_offset: i32,
}

impl GenericFixture {
    fn new(type_offset: i32, container_offset: i32) -> Self {
        util::reset();
        let mut fixture = Self {
            header: Box::new([0; 0x40]),
            metadata: Box::new([0; 0x1000]),
            class: Box::new([0; 32]),
            generic: Box::new([0; 4]),
            type_offset,
            container_offset,
        };
        unsafe {
            let h = fixture.header.as_mut_ptr().cast::<u8>();
            h.add(0xEC)
                .cast::<i32>()
                .write(((type_offset as i64) ^ 0x0CAD31B5) as i32);
            h.add(0x174)
                .cast::<u32>()
                .write((container_offset as u32).wrapping_sub(0xC5C01748));
            fixture.generic.as_mut_ptr().cast::<u32>().write(3); // Nonzero TypeDef index tests stride80.
            fixture
                .class
                .as_mut_ptr()
                .cast::<u8>()
                .add(0x28)
                .cast::<usize>()
                .write(fixture.generic.as_ptr() as usize);
            // Poison the old genericContainerIndex field independently of the 3.4 field.
            fixture.definition().add(0x44).cast::<i16>().write(-1);
        }
        util::global(0x510, fixture.header.as_ptr() as usize);
        util::global(0x518, fixture.origin() as usize);
        fixture
    }

    fn origin(&mut self) -> *mut u8 {
        self.metadata.as_mut_ptr().cast::<u8>().wrapping_add(0x4000)
    }

    fn definition(&mut self) -> *mut u8 {
        self.origin()
            .wrapping_offset(self.type_offset as isize)
            .wrapping_add(80 * 3)
    }

    fn container(&mut self, index: i16) -> *mut u8 {
        self.origin()
            .wrapping_offset(self.container_offset as isize)
            .wrapping_add(16 * index as usize)
    }

    fn set(&mut self, index: i16, raw: u32) {
        unsafe {
            self.definition().add(0x3E).cast::<i16>().write(index);
            if index >= 0 {
                self.container(index).add(0xC).cast::<u32>().write(raw);
            }
        }
    }
}

impl Drop for GenericFixture {
    fn drop(&mut self) {
        util::reset();
    }
}

#[test]
fn generic_container_count_matches_independent_34_metadata_samples() {
    let mut f = GenericFixture::new(0x200, 0x800);
    // Fixed values captured from the 3.4 metadata, not generated with the decoder under test.
    for (index, raw, expected) in [
        (0i16, 0x01C719A3u32, 1usize),
        (10, 0xB55124A4, 2),
        (11, 0xA0EDA961, 3),
        (13, 0x429AD644, 5),
        (372, 0xAB6C5BB7, 17),
    ] {
        f.set(index, raw);
        unsafe {
            let mut actual_index = -99;
            assert_eq!(
                ffi::il2cpp_generic_class_get_generic_container(
                    f.generic.as_ptr().cast(),
                    &mut actual_index
                ),
                f.container(index)
            );
            assert_eq!(actual_index, index as i64);
            assert_eq!(
                ffi::il2cpp_class_get_generic_arg_count(f.class.as_ptr().cast()),
                expected
            );
            assert!(ffi::il2cpp_class_is_generic(f.class.as_ptr().cast()));
        }
    }
}

#[test]
fn generic_table_offsets_sign_extend_and_container_add_wraps_at_32_bits() {
    let mut f = GenericFixture::new(-0x3000, -0x2000);
    f.set(10, 0xB55124A4);
    unsafe {
        let mut index = 0;
        assert_eq!(
            ffi::il2cpp_generic_class_get_generic_container(f.generic.as_ptr().cast(), &mut index),
            f.container(10)
        );
        assert_eq!(index, 10);
        assert_eq!(
            ffi::il2cpp_class_get_generic_arg_count(f.class.as_ptr().cast()),
            2
        );
    }
}

#[test]
fn missing_generic_container_returns_null_and_preserves_out_index() {
    let mut f = GenericFixture::new(0x200, 0x800);
    f.set(-1, 0);
    unsafe {
        let mut index = 73;
        assert!(ffi::il2cpp_generic_class_get_generic_container(
            f.generic.as_ptr().cast(),
            &mut index
        )
        .is_null());
        assert_eq!(index, 73);
        assert_eq!(
            ffi::il2cpp_class_get_generic_arg_count(f.class.as_ptr().cast()),
            0
        );
        assert!(!ffi::il2cpp_class_is_generic(f.class.as_ptr().cast()));
    }
}

#[test]
fn absent_generic_pointer_does_not_access_metadata_globals() {
    util::reset(); // Both metadata globals are null.
    let class = [0u64; 32];
    unsafe {
        assert!(ffi::il2cpp_class_get_generic_class(class.as_ptr().cast()).is_null());
        assert_eq!(
            ffi::il2cpp_class_get_generic_arg_count(class.as_ptr().cast()),
            0
        );
        assert!(!ffi::il2cpp_class_is_generic(class.as_ptr().cast()));
    }
}

#[test]
fn generic_argument_types_follow_context_inst_argv_without_extra_dereference() {
    let mut class = [0u64; 32];
    let types = [0u128; 2];
    let argv = [types.as_ptr().cast::<u8>(), unsafe {
        types.as_ptr().add(1).cast::<u8>()
    }];
    let inst = [0u64, argv.as_ptr() as u64];
    let generic = [0u64, inst.as_ptr() as u64, 0, 0];
    unsafe {
        class
            .as_mut_ptr()
            .cast::<u8>()
            .add(0x28)
            .cast::<usize>()
            .write(generic.as_ptr() as usize);
        for (index, expected) in argv.into_iter().enumerate() {
            assert_eq!(
                ffi::il2cpp_class_get_generic_arg_type(class.as_ptr().cast(), index),
                expected
            );
        }
    }
}

#[test]
fn initialization_globals_use_34_mutex_and_signed_count_slots() {
    use windows::Win32::System::Threading::{
        DeleteCriticalSection, InitializeCriticalSection, CRITICAL_SECTION,
    };
    struct LocalMutex(Box<CRITICAL_SECTION>);
    impl Drop for LocalMutex {
        fn drop(&mut self) {
            util::reset();
            unsafe { DeleteCriticalSection(&mut *self.0) };
        }
    }
    util::reset();
    unsafe {
        assert!(!ffi::il2cpp_is_fully_initialized()); // Null mutex is an early return.
        let mut mutex = LocalMutex(Box::new(std::mem::zeroed()));
        InitializeCriticalSection(&mut *mutex.0);
        util::global(0x738, (&mut *mutex.0) as *mut CRITICAL_SECTION as usize);
        for (count, initialized) in [(0i32, false), (-1, false), (1, true), (2, true)] {
            util::global(0x760, count as u32 as usize);
            assert_eq!(ffi::il2cpp_is_fully_initialized(), initialized);
        }
    }
}

#[test]
#[should_panic(expected = "native entry point disabled in layout test")]
fn native_imports_cannot_execute_gameassembly() {
    unsafe { ffi::il2cpp_domain_get() };
}
