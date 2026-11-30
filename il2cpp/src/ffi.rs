pub use crate::util::base;
use crate::util::{self, import};

pub const GLOBAL_METADATA_HEADER: usize = 0x51DC510;
pub const GLOBAL_METADATA: usize = 0x51DC518;

// ZZZ 3.4: reviewed native entry points; layouts below belong to the same build.
import!(il2cpp_gc_disable() -> () = 0xA3A210);
import!(il2cpp_domain_get() -> usize = 0xA39CF0);
import!(il2cpp_domain_assembly_open(domain: usize, name: *const u8) -> usize = 0xA39D20);
import!(il2cpp_domain_get_assemblies(domain: usize, size: &mut usize) -> *const usize = 0xA39D30);
import!(il2cpp_assembly_get_image(assembly: *const u8) -> *const u8 = 0xA39850);
import!(il2cpp_class_from_name(image: *const u8, namespace: *const u8, name: *const u8) -> *const u8 = 0xA398E0);
import!(il2cpp_image_get_class_count(image: *const u8) -> usize = 0xA3AF20);
import!(il2cpp_image_get_class(image: *const u8, index: usize) -> *const u8 = 0xA3AF30);
import!(il2cpp_image_get_name(image: *const u8) -> *const i8 = 0xA3AF10);
pub unsafe fn il2cpp_class_from_il2cpp_type(il2cpp_type: *const u8) -> *const u8 {
    // Internal resolver; the public A39AC0 wrapper also initializes the class.
    // Generic failure paths consume throwOnError (DL).
    type FuncType = unsafe extern "fastcall" fn(*const u8, bool) -> *const u8;
    std::mem::transmute::<usize, FuncType>(base() + 0x2B32E0)(il2cpp_type, true)
}
import!(il2cpp_field_get_name(field: *const u8) -> *const i8 = 0xA39F30);
import!(il2cpp_field_get_type(field: *const u8) -> *const u128 = 0xA39F80);
import!(il2cpp_field_get_offset(field: *const u8) -> u32 = 0xA39F70);
import!(il2cpp_vm_class_init(class: *const u8) -> () = 0x2A7320);
import!(il2cpp_vm_class_init_methods(class: *const u8) -> () = 0x2BC430);
import!(il2cpp_type_get_name(il2cpp_type: *const u128) -> *const i8 = 0xA3AC30);
import!(il2cpp_field_static_get_value(field: *const u8, out: *const usize) -> () = 0x2C0CC0);
import!(il2cpp_method_get_name(method: *const u8) -> *const i8 = 0x2CBE40);
import!(il2cpp_class_get_method_from_name(class: *const u8, name: *const i8, args_count: i32) -> *const u8 = 0xA399D0);
import!(il2cpp_method_get_return_type(method: *const u8) -> *const u8 = 0x2CBF50);
import!(il2cpp_array_new(ty: *const u8, size: u64) -> *const u8 = 0x2A71C0);
import!(il2cpp_object_new(class: *const u8) -> *const u8 = 0x2CDA50);
import!(il2cpp_runtime_invoke(method: *const u8, obj: *const u8, params: *const usize, exception: &mut usize) -> usize = 0x2D0640);
import!(il2cpp_thread_attach(domain: *const u8) -> () = 0x2D9470);

import!(metadatacache_getstringfromindex(param: u32) -> *const i8 = 0x2B49F0);

pub unsafe fn il2cpp_field_get_token(field: *const u8) -> u32 {
    // SetupFieldsLocked stores token + 0x595459D2 (2B7CFB..2B7D01).
    (*field.wrapping_add(24).cast::<u32>()).wrapping_sub(0x595459D2)
}

pub unsafe fn il2cpp_class_get_name(class: *const u8) -> *const i8 {
    // Type::GetNameInternal (2E0AB7) and type-load error formatting (2B6A1B).
    *(class.wrapping_add(0x50) as *const usize) as *const i8
}

pub unsafe fn il2cpp_is_fully_initialized() -> bool {
    use windows::Win32::System::Threading::{
        LeaveCriticalSection, TryEnterCriticalSection, CRITICAL_SECTION,
    };

    // Runtime::Init increments the count before initializing, while holding this lock.
    // The WinRT-only initialized flag is not set by the normal client startup path.
    const S_INIT_MUTEX: usize = 0x51DC738;
    const S_RUNTIME_INIT_COUNT: usize = 0x51DC760;

    let base = util::base();
    let mutex = ((base + S_INIT_MUTEX) as *const *mut CRITICAL_SECTION).read_volatile();
    if mutex.is_null() || !TryEnterCriticalSection(mutex).as_bool() {
        return false;
    }
    let initialized = ((base + S_RUNTIME_INIT_COUNT) as *const i32).read_volatile() > 0;
    LeaveCriticalSection(mutex);
    initialized
}

pub unsafe fn il2cpp_ptr_base() -> u64 {
    // A 48 Byte struct heap allocated struct that is initialized in Runtime::Init() that holds an arary that is used everywhere
    // The first field seems to be
    const STRUCT_OFFSET: usize = 0x51DC0C0;

    let struct_ptr = util::base().wrapping_add(STRUCT_OFFSET) as *const u64;
    let first_field_ptr = *struct_ptr.wrapping_add(0) as *const u64;

    *first_field_ptr
}

pub unsafe fn il2cpp_class_get_token(class: *const u8) -> u32 {
    // InitLocked > SetupInterfacesLocked > fromIl2CppType > GenericClass::GetClass >
    *(class.wrapping_add(0xA4) as *const u32)
}

pub unsafe fn il2cpp_method_get_arg_count(method: *const u8) -> usize {
    // Inside Class::GetMethodFromNameFlags
    *method.wrapping_add(50) as usize // Verified at 2B614B in 3.4
}

pub unsafe fn il2cpp_method_get_attrs(method: *const u8) -> u32 {
    *method.wrapping_add(0x2C).cast::<u16>() as u32
}

pub unsafe fn il2cpp_method_get_class(method: *const u8) -> *const u8 {
    *(method.wrapping_add(8) as *const usize) as *const u8
}

import!(il2cpp_vm_method_get_arguments(method: *const u8) -> *const u8 = 0x2CC1C0); // ParamInfo: type +0, name +8, stride 24.
pub unsafe fn il2cpp_method_get_arg_name(method: *const u8, index: usize) -> *const i8 {
    let args = il2cpp_vm_method_get_arguments(method);
    *(args.wrapping_add(8 + 24 * index) as *const usize) as *const i8
}

pub unsafe fn il2cpp_method_get_arg_type(method: *const u8, index: usize) -> *const u128 {
    let args = il2cpp_vm_method_get_arguments(method);
    *(args.wrapping_add(24 * index) as *const usize) as *const u128
}

pub unsafe fn il2cpp_class_get_methods(class: *const u8, count: &mut usize) -> *const usize {
    *count = *class.wrapping_add(0xC2).cast::<u16>() as usize;
    (*class.wrapping_add(0x58).cast::<usize>()) as *const usize
}

pub unsafe fn il2cpp_method_get_address(method: *const u8) -> usize {
    *method.wrapping_add(0).cast::<usize>()
}

pub unsafe fn il2cpp_type_get_attrs(ty: *const u128) -> u32 {
    *(ty.wrapping_byte_add(8) as *const u32)
}

pub unsafe fn il2cpp_class_get_interfaces(class: *const u8, count: &mut usize) -> *const usize {
    // SetupInterfacesLocked / GetInterfaces: td +0x40, class +0x60.
    let type_definition = (class.wrapping_add(0x10) as *const usize).read() as *const u8;
    *count = *(type_definition.wrapping_add(0x40) as *const u16) as usize;
    *(class.wrapping_add(0x60) as *const usize) as *const usize
}

pub unsafe fn il2cpp_class_get_type_defition(class: *const u8) -> *const u8 {
    // SetupInterfacesLocked
    *(class.wrapping_add(0x10) as *const usize) as *const u8
}

pub unsafe fn il2cpp_type_definition_get_namespace_index(type_definition: *const u8) -> u32 {
    // Type::GetNameInternal reads td +0x1C, decodes and appends a dot.
    *(type_definition.wrapping_add(0x1C) as *const u32)
}

pub unsafe fn il2cpp_type_definition_get_field_count(type_definition: *const u8) -> u16 {
    *(type_definition.wrapping_add(0x34) as *const u16)
}

pub unsafe fn il2cpp_class_get_type(class: *const u8) -> *const u128 {
    class.wrapping_add(128).cast::<u128>() // in-place struct
}

pub unsafe fn il2cpp_class_get_image(class: *const u8) -> *const u8 {
    *(class.wrapping_add(0) as *const usize) as *const u8
}

pub unsafe fn il2cpp_class_get_fields(class: *const u8) -> *const u8 {
    *(class.wrapping_add(0x78) as *const usize) as *const u8
}

pub unsafe fn il2cpp_class_get_generic_class(class: *const u8) -> *const u8 {
    (*class.wrapping_add(0x28).cast::<usize>()) as *const u8
}

pub unsafe fn il2cpp_class_get_parent(class: *const u8) -> *const u8 {
    let parent_offset = *class.wrapping_add(0xB0).cast::<u32>();
    if parent_offset == 0 {
        return std::ptr::null();
    }
    let parent_array = il2cpp_ptr_base();
    (parent_offset as u64 + parent_array) as *const u8
}

pub unsafe fn il2cpp_generic_class_get_generic_container(
    generic_class: *const u8,
    index: &mut i64,
) -> *const u8 {
    // Class::IsAssignableFrom (2B6E15) / generic arity lookup (2BDB10).
    let type_definition_index = *generic_class.cast::<u32>();
    let header = *((base() + GLOBAL_METADATA_HEADER) as *const usize) as *const u8;
    let metadata = *((base() + GLOBAL_METADATA) as *const usize);

    // Sign extension precedes the XOR; container addition wraps before sign extension.
    let type_offset = (*header.wrapping_add(0xEC).cast::<i32>() as i64) ^ 0x0CAD31B5;
    let container_offset =
        (*header.wrapping_add(0x174).cast::<u32>()).wrapping_add(0xC5C01748) as i32 as i64;
    let type_definition = metadata
        .wrapping_add(type_offset as usize)
        .wrapping_add(80 * type_definition_index as usize) as *const u8;
    let container_index = *type_definition.wrapping_add(0x3E).cast::<i16>() as i64;
    if container_index == -1 {
        return std::ptr::null();
    }
    *index = container_index;
    metadata
        .wrapping_add(container_offset as usize)
        .wrapping_add(16 * (container_index as u32 as usize)) as *const u8
}

pub unsafe fn il2cpp_class_get_generic_arg_count(class: *const u8) -> usize {
    let generic_class = il2cpp_class_get_generic_class(class);
    if !generic_class.is_null() {
        let mut index = 0;
        let container = il2cpp_generic_class_get_generic_container(generic_class, &mut index);
        if !container.is_null() {
            // 2BDBF6..2BDC46: multiply/shift at 64 bits, then decode at 32 bits.
            let shifted = 0x3B6DEED1AEu64.wrapping_mul(index as u32 as u64) >> 10;
            let seed = ((shifted as u32) ^ 0x3EDAA02A).wrapping_add(0x26E1D3EA);
            let raw = *container.wrapping_add(0xC).cast::<u32>();
            return (raw ^ 0x647B6DB6).wrapping_sub(seed) as i32 as usize;
        }
    }
    0
}

pub unsafe fn il2cpp_class_get_generic_arg_type(class: *const u8, index: usize) -> *const u8 {
    let generic_class = il2cpp_class_get_generic_class(class);
    let context_class_inst = *generic_class.wrapping_add(8).cast::<usize>() as *const u8;
    let type_argvs = *context_class_inst.wrapping_add(8).cast::<usize>() as *const u8;
    *(type_argvs.wrapping_add(index * 8).cast::<usize>()) as *const u8
}

pub unsafe fn il2cpp_class_is_generic(class: *const u8) -> bool {
    let generic_class = il2cpp_class_get_generic_class(class);
    let mut index = 0;
    (generic_class as usize) != 0
        && (il2cpp_generic_class_get_generic_container(generic_class, &mut index) as usize) != 0
}
