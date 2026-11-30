use std::{collections::BTreeMap, io};

use il2cpp::vm::{Il2cppClass, Il2cppDomain, Il2cppMethod};

use crate::{discovery::Discovery, reflection};

pub struct TypeCache {
    pub type_map: BTreeMap<usize, CachedType>,
    pub unknown_field_set: usize,
    pub coded_input_stream: Il2cppClass,
    pub input_constructor: Il2cppMethod,
}

#[derive(PartialEq)]
pub enum CachedType {
    Object,
    Boolean,
    Byte,
    SByte,
    UInt16,
    Int16,
    UInt32,
    Int32,
    UInt64,
    Int64,
    Single,
    Double,
    String,
    ByteString,
    Any,
    Enum,
}

impl TypeCache {
    pub fn init(domain: &Il2cppDomain, discovered: &Discovery) -> io::Result<Self> {
        use CachedType::*;
        let corlib = reflection::image(domain, "mscorlib.dll")?;
        let mut type_map = BTreeMap::new();
        for (name, kind) in [
            ("Object", Object),
            ("Boolean", Boolean),
            ("Byte", Byte),
            ("SByte", SByte),
            ("UInt16", UInt16),
            ("Int16", Int16),
            ("UInt32", UInt32),
            ("Int32", Int32),
            ("UInt64", UInt64),
            ("Int64", Int64),
            ("Single", Single),
            ("Double", Double),
            ("String", String),
            ("Enum", Enum),
        ] {
            let class = corlib.get_class_by_name("System", name).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("protobuf discovery: missing mscorlib System.{name}"),
                )
            })?;
            type_map.insert(class.0 as usize, kind);
        }
        type_map.insert(discovered.byte_string, ByteString);
        type_map.insert(discovered.any, Any);
        Ok(Self {
            type_map,
            unknown_field_set: discovered.unknown_field_set,
            coded_input_stream: Il2cppClass(discovered.coded_input_stream as *const u8),
            input_constructor: Il2cppMethod(discovered.input_constructor as *const u8),
        })
    }
}
