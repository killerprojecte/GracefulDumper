//! Thin snapshot collector for the existing IL2CPP runtime.
//! Uses the original assembly-open contract when an image is not enumerated;
//! discovery does not invoke managed methods or expand generic arguments.
use std::io;

use il2cpp::vm::{attributes::*, Il2cppDomain, Il2cppImage};

use crate::discovery::{self, ClassShape, Discovery, MethodShape};

pub(crate) fn image(domain: &Il2cppDomain, name: &str) -> io::Result<Il2cppImage> {
    let mut images = domain
        .assemblies()
        .iter()
        .map(|assembly| assembly.image())
        .filter(|image| image.name() == name)
        .collect::<Vec<_>>();
    if images.is_empty() {
        // Preserve the old dump/TypeCache contract: an available assembly need
        // not already appear in the runtime's loaded-image enumeration.
        return Ok(domain.assembly_open(name).image());
    }
    if images.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "protobuf discovery: expected one loaded image {name}, found {}",
                images.len()
            ),
        ));
    }
    Ok(images.pop().unwrap())
}

pub(crate) fn discover(domain: &Il2cppDomain) -> io::Result<(Discovery, Il2cppImage)> {
    let protobuf = image(domain, "Protobuf.dll")?;
    let nap = image(domain, "NapProtoGen.dll")?;
    let roles = discovery::discover(&collect(&protobuf, true), &collect(&nap, false))?;
    Ok((roles, nap))
}

pub(crate) fn input_stream(domain: &Il2cppDomain) -> io::Result<(usize, usize)> {
    // Preserve the standalone entry point's original assembly-open contract;
    // it does not require NapProtoGen.dll or a previously enumerated image.
    let protobuf = domain.assembly_open("Protobuf.dll").image();
    let shapes = collect(&protobuf, true);
    let (class, constructor) = discovery::discover_input(&shapes)?;
    Ok((class.id, constructor))
}

fn collect(image: &Il2cppImage, support: bool) -> Vec<ClassShape> {
    let mut classes = Vec::with_capacity(image.get_class_count());
    for index in 0..image.get_class_count() {
        let class = image.get_class(index);
        let namespace = class.namespace().into_owned();
        if namespace == "SDK.Protobuf" || namespace.starts_with("SDK.Protobuf.") {
            continue;
        }
        // init_methods() alone does not guarantee SetupMethods on classes without
        // a .cctor. Initialize only the two relevant images' class metadata.
        class.init();
        let mut shape = ClassShape {
            id: class.0 as usize,
            name: class.il2cpp_type().name().into_owned(),
            namespace,
            ..ClassShape::default()
        };
        if support {
            // fields() performs the existing metadata setup; no class-wide scan
            // outside Protobuf.dll, and no generic argument traversal is needed.
            shape.fields = class
                .fields()
                .iter()
                .filter(|field| field.is_instance())
                .map(|field| field.il2cpp_type().name().into_owned())
                .collect();
            shape.interfaces = class
                .interfaces()
                .iter()
                .map(|interface| interface.il2cpp_type().name().into_owned())
                .collect();
        }
        for method in class.methods() {
            let attrs = method.attrs();
            let public = attrs & METHOD_ATTRIBUTE_MEMBER_ACCESS_MASK == METHOD_ATTRIBUTE_PUBLIC;
            let virtual_ = attrs & METHOD_ATTRIBUTE_VIRTUAL != 0;
            let static_ = attrs & METHOD_ATTRIBUTE_STATIC != 0;
            if static_ {
                continue;
            }
            let name = method.name().into_owned();
            let count = method.arg_count();
            let constructor = name == ".ctor";
            if support {
                if !constructor || !(count == 1 || count == 2) {
                    continue;
                }
            } else if !(constructor && count == 0
                || public && (count == 1 || virtual_ && count == 0))
            {
                continue;
            }
            let returns = method.return_type().name().into_owned();
            if returns != "System.Void" && returns != "System.UInt16" {
                continue;
            }
            shape.methods.push(MethodShape {
                id: method.0 as usize,
                name,
                returns,
                args: (0..count)
                    .map(|index| method.arg_type(index).name().into_owned())
                    .collect(),
                public,
                virtual_,
                static_,
            });
        }
        classes.push(shape);
    }
    classes
}
