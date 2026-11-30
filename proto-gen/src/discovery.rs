//! Name-independent protobuf role classification. No VM calls or generic-type expansion.
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

#[derive(Clone, Debug, Default)]
pub(crate) struct ClassShape {
    pub id: usize,
    pub name: String,
    pub namespace: String,
    pub interfaces: Vec<String>,
    /// Declared instance fields only; static parser/cache fields are not part of the shape.
    pub fields: Vec<String>,
    pub methods: Vec<MethodShape>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct MethodShape {
    pub id: usize,
    pub name: String,
    pub returns: String,
    pub args: Vec<String>,
    pub public: bool,
    pub virtual_: bool,
    pub static_: bool,
}

#[derive(Debug)]
pub(crate) struct MessageBinding {
    pub class: usize,
    pub constructor: usize,
    pub merge_from: usize,
    pub get_cmd_id: usize,
}

#[derive(Debug)]
pub(crate) struct Discovery {
    pub coded_input_stream: usize,
    pub input_constructor: usize,
    pub byte_string: usize,
    pub unknown_field_set: usize,
    pub any: usize,
    pub merge_from_name: String,
    pub get_cmd_id_name: String,
    pub messages: Vec<MessageBinding>,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn unique<T>(role: &str, candidates: Vec<(String, T)>) -> io::Result<T> {
    let names = candidates
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>();
    if candidates.len() != 1 {
        return Err(invalid(format!(
            "protobuf discovery: {role}: expected exactly one candidate, found {} [{}]",
            candidates.len(),
            names.join(", ")
        )));
    }
    Ok(candidates.into_iter().next().unwrap().1)
}

fn eligible(class: &ClassShape) -> bool {
    class.namespace != "SDK.Protobuf" && !class.namespace.starts_with("SDK.Protobuf.")
}

fn method_matches(method: &MethodShape, returns: &str, args: &[&str]) -> bool {
    !method.static_
        && method.returns == returns
        && method
            .args
            .iter()
            .map(String::as_str)
            .eq(args.iter().copied())
}

fn constructors<'a>(class: &'a ClassShape, args: &[&str]) -> Vec<&'a MethodShape> {
    class
        .methods
        .iter()
        .filter(|method| method.name == ".ctor" && method_matches(method, "System.Void", args))
        .collect()
}

/// IL2CPP names constructed generics with <...>; accept its optional arity suffix.
/// Deliberately shallow: these roles need only primitive or self type arguments.
fn generic_args<'a>(name: &'a str, definition: &str, arity: usize) -> Option<Vec<&'a str>> {
    let (base, arguments) = name.split_once('<')?;
    if base != definition && base != format!("{definition}`{arity}") {
        return None;
    }
    let arguments = arguments.strip_suffix('>')?;
    let arguments: Vec<_> = arguments.split(',').map(str::trim).collect();
    (arguments.len() == arity
        && arguments
            .iter()
            .all(|arg| !arg.is_empty() && !arg.contains(['<', '>'])))
    .then_some(arguments)
}

fn has_interface(class: &ClassShape, definition: &str, argument: &str) -> bool {
    class
        .interfaces
        .iter()
        .any(|name| generic_args(name, definition, 1).is_some_and(|args| args == [argument]))
}

fn unknown_field_set(class: &ClassShape) -> bool {
    class.fields.len() == 3
        && class.fields.iter().any(|field| {
            generic_args(field, "System.Collections.Generic.IDictionary", 2).is_some_and(|args| {
                args[0] == "System.Int32"
                    && args[1] != "System.Int32"
                    && class
                        .fields
                        .iter()
                        .filter(|ty| ty.as_str() == args[1])
                        .count()
                        == 1
                    && class
                        .fields
                        .iter()
                        .filter(|ty| ty.as_str() == "System.Int32")
                        .count()
                        == 1
            })
        })
}

pub(crate) fn discover_input(protobuf: &[ClassShape]) -> io::Result<(&ClassShape, usize)> {
    let input = unique(
        "CodedInputStream",
        protobuf
            .iter()
            .filter(|class| eligible(class))
            .filter(|class| {
                class
                    .interfaces
                    .iter()
                    .any(|name| name == "System.IDisposable")
                    && class.fields.iter().any(|ty| ty == "System.IO.Stream")
                    && !constructors(class, &["System.Byte[]"]).is_empty()
            })
            .map(|class| (class.name.clone(), class))
            .collect(),
    )?;
    let input_constructor = unique(
        "CodedInputStream.ctor(byte[])",
        constructors(input, &["System.Byte[]"])
            .into_iter()
            .map(|method| (method.name.clone(), method.id))
            .collect(),
    )?;
    Ok((input, input_constructor))
}

pub(crate) fn discover(protobuf: &[ClassShape], nap: &[ClassShape]) -> io::Result<Discovery> {
    let support: Vec<_> = protobuf.iter().filter(|class| eligible(class)).collect();
    let (input, input_constructor) = discover_input(protobuf)?;
    let bytes = unique(
        "ByteString",
        support
            .iter()
            .filter(|class| {
                has_interface(
                    class,
                    "System.Collections.Generic.IEnumerable",
                    "System.Byte",
                ) && has_interface(class, "System.IEquatable", &class.name)
                    && !constructors(class, &["System.Byte[]", "System.Boolean"]).is_empty()
            })
            .map(|class| (class.name.clone(), *class))
            .collect(),
    )?;
    let unknown = unique(
        "UnknownFieldSet",
        support
            .iter()
            .filter(|class| unknown_field_set(class))
            .map(|class| (class.name.clone(), *class))
            .collect(),
    )?;
    let any = unique(
        "Any",
        support
            .iter()
            .filter(|class| {
                class.fields.len() == 3
                    && class
                        .fields
                        .iter()
                        .filter(|ty| ty.as_str() == "System.String")
                        .count()
                        == 1
                    && class
                        .fields
                        .iter()
                        .filter(|ty| ty.as_str() == bytes.name)
                        .count()
                        == 1
                    && class
                        .fields
                        .iter()
                        .filter(|ty| ty.as_str() == unknown.name)
                        .count()
                        == 1
            })
            .map(|class| (class.name.clone(), *class))
            .collect(),
    )?;
    let roles = [input.id, bytes.id, unknown.id, any.id];
    if roles.iter().copied().collect::<BTreeSet<_>>().len() != roles.len() {
        return Err(invalid("protobuf discovery: support type roles overlap"));
    }

    // A message owns both public MergeFrom(stream) and MergeFrom(Self) overloads.
    let mut families: BTreeMap<&str, Vec<&ClassShape>> = BTreeMap::new();
    for class in nap.iter().filter(|class| eligible(class)) {
        let mut names = BTreeSet::new();
        for method in &class.methods {
            if method.public
                && method_matches(method, "System.Void", &[&input.name])
                && class.methods.iter().any(|other| {
                    other.name == method.name
                        && other.public
                        && method_matches(other, "System.Void", &[&class.name])
                })
            {
                names.insert(method.name.as_str());
            }
        }
        for name in names {
            families.entry(name).or_default().push(class);
        }
    }
    let (merge_from_name, messages) = unique(
        "MergeFrom shared Nap message family (at least two classes)",
        families
            .into_iter()
            .filter(|(_, classes)| classes.len() >= 2)
            .map(|(name, classes)| (name.to_owned(), (name.to_owned(), classes)))
            .collect(),
    )?;

    // Intersect the complete family, not a majority or the first matching method.
    let mut cmd_names: Option<BTreeSet<&str>> = None;
    for class in &messages {
        let names = class
            .methods
            .iter()
            .filter(|method| {
                method.public && method.virtual_ && method_matches(method, "System.UInt16", &[])
            })
            .map(|method| method.name.as_str())
            .collect::<BTreeSet<_>>();
        cmd_names = Some(match cmd_names {
            None => names,
            Some(previous) => previous.intersection(&names).copied().collect(),
        });
    }
    let get_cmd_id_name = unique(
        "GetCmdId public virtual UInt16() shared by every Nap message",
        cmd_names
            .unwrap_or_default()
            .into_iter()
            .map(|name| (name.to_owned(), name.to_owned()))
            .collect(),
    )?;

    let mut bindings = Vec::with_capacity(messages.len());
    for class in messages {
        let constructor = unique(
            &format!("{}.ctor()", class.name),
            constructors(class, &[])
                .into_iter()
                .map(|method| (method.name.clone(), method.id))
                .collect(),
        )?;
        let merge_from = unique(
            &format!("{}.MergeFrom(CodedInputStream)", class.name),
            class
                .methods
                .iter()
                .filter(|method| {
                    method.name == merge_from_name
                        && method.public
                        && method_matches(method, "System.Void", &[&input.name])
                })
                .map(|method| (method.name.clone(), method.id))
                .collect(),
        )?;
        let get_cmd_id = unique(
            &format!("{}.GetCmdId()", class.name),
            class
                .methods
                .iter()
                .filter(|method| {
                    method.name == get_cmd_id_name
                        && method.public
                        && method.virtual_
                        && method_matches(method, "System.UInt16", &[])
                })
                .map(|method| (method.name.clone(), method.id))
                .collect(),
        )?;
        bindings.push(MessageBinding {
            class: class.id,
            constructor,
            merge_from,
            get_cmd_id,
        });
    }

    // A class exposing the selected command getter but lacking the merge pair must
    // not silently disappear from the dump after an incomplete metadata collection.
    for class in nap.iter().filter(|class| eligible(class)) {
        if class.methods.iter().any(|method| {
            method.name == get_cmd_id_name
                && method.public
                && method.virtual_
                && method_matches(method, "System.UInt16", &[])
        }) && !bindings.iter().any(|binding| binding.class == class.id)
        {
            return Err(invalid(format!(
                "protobuf discovery: {} has GetCmdId but lacks the selected MergeFrom overload family", class.name
            )));
        }
    }
    Ok(Discovery {
        coded_input_stream: input.id,
        input_constructor,
        byte_string: bytes.id,
        unknown_field_set: unknown.id,
        any: any.id,
        merge_from_name,
        get_cmd_id_name,
        messages: bindings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn method(id: usize, name: &str, returns: &str, args: &[&str]) -> MethodShape {
        MethodShape {
            id,
            name: name.into(),
            returns: returns.into(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            public: true,
            ..MethodShape::default()
        }
    }

    fn fixture(names: [&str; 6]) -> (Vec<ClassShape>, Vec<ClassShape>) {
        let [input, bytes, unknown, any, merge, cmd] = names;
        let protobuf = vec![
            ClassShape {
                id: 1,
                name: input.into(),
                interfaces: vec!["System.IDisposable".into()],
                fields: vec!["System.IO.Stream".into(), "System.Byte[]".into()],
                methods: vec![method(11, ".ctor", "System.Void", &["System.Byte[]"])],
                ..ClassShape::default()
            },
            ClassShape {
                id: 2,
                name: bytes.into(),
                interfaces: vec![
                    "System.Collections.Generic.IEnumerable<System.Byte>".into(),
                    format!("System.IEquatable<{bytes}>"),
                ],
                methods: vec![method(
                    21,
                    ".ctor",
                    "System.Void",
                    &["System.Byte[]", "System.Boolean"],
                )],
                ..ClassShape::default()
            },
            ClassShape {
                id: 3,
                name: unknown.into(),
                fields: vec![
                    "UnknownValue".into(),
                    "System.Collections.Generic.IDictionary<System.Int32, UnknownValue>".into(),
                    "System.Int32".into(),
                ],
                ..ClassShape::default()
            },
            ClassShape {
                id: 4,
                name: any.into(),
                fields: vec![bytes.into(), "System.String".into(), unknown.into()],
                ..ClassShape::default()
            },
        ];
        let messages = ["MessageA", "MessageB", "MessageC"]
            .into_iter()
            .enumerate()
            .map(|(i, name)| {
                let id = i + 5;
                let mut get_cmd = method(id * 10 + 3, cmd, "System.UInt16", &[]);
                get_cmd.virtual_ = true;
                ClassShape {
                    id,
                    name: name.into(),
                    methods: vec![
                        method(id * 10, ".ctor", "System.Void", &[]),
                        method(id * 10 + 1, merge, "System.Void", &[input]),
                        method(id * 10 + 2, merge, "System.Void", &[name]),
                        get_cmd,
                    ],
                    ..ClassShape::default()
                }
            })
            .collect();
        (protobuf, messages)
    }

    fn reference() -> (Vec<ClassShape>, Vec<ClassShape>) {
        fixture([
            "PPPHCHDBPKE",
            "IKNGGHOCDBF",
            "EGLPLOHEAEL",
            "MODDNDNMHFM",
            "NNMIABKFEOJ",
            "DKHALDDAFFC",
        ])
    }

    #[test]
    fn reference_role_names_with_minimal_shapes_bind_all_six_roles() {
        let (protobuf, nap) = reference();
        let found = discover(&protobuf, &nap).unwrap();
        assert_eq!(
            (
                found.coded_input_stream,
                found.byte_string,
                found.unknown_field_set,
                found.any
            ),
            (1, 2, 3, 4)
        );
        assert_eq!(found.input_constructor, 11);
        assert_eq!(found.merge_from_name, "NNMIABKFEOJ");
        assert_eq!(found.get_cmd_id_name, "DKHALDDAFFC");
        assert_eq!(found.messages.len(), 3);
        assert_eq!(
            (
                found.messages[0].class,
                found.messages[0].constructor,
                found.messages[0].merge_from,
                found.messages[0].get_cmd_id
            ),
            (5, 50, 51, 53)
        );
    }

    #[test]
    fn randomized_names_and_order_do_not_change_identity() {
        // Deterministic pseudo-random identifiers; no old role name appears in the input.
        let mut state = 0x3467_u32;
        for _ in 0..32 {
            let names: Vec<_> = (0..6)
                .map(|_| {
                    state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                    format!("R{state:08X}")
                })
                .collect();
            let (mut protobuf, mut nap) = fixture(std::array::from_fn(|i| names[i].as_str()));
            for class in &mut nap {
                let old_name = class.name.clone();
                class.name = format!("Message{state:08X}{}", class.id);
                for method in &mut class.methods {
                    for argument in &mut method.args {
                        if *argument == old_name {
                            *argument = class.name.clone();
                        }
                    }
                }
            }
            protobuf.reverse();
            nap.reverse();
            for class in protobuf.iter_mut().chain(&mut nap) {
                class.fields.reverse();
                class.methods.reverse();
            }
            let found = discover(&protobuf, &nap).unwrap();
            assert_eq!(found.byte_string, 2);
            assert_eq!(found.merge_from_name, names[4]);
            assert_eq!(found.get_cmd_id_name, names[5]);
        }
    }

    #[test]
    fn sdk_namespaces_are_excluded_not_just_sdk_type_names() {
        let (mut protobuf, mut nap) = reference();
        let mut duplicate = protobuf.clone();
        for class in &mut duplicate {
            class.namespace = "SDK.Protobuf.Internal".into();
        }
        protobuf.extend(duplicate);
        let mut duplicate = nap.clone();
        for class in &mut duplicate {
            class.namespace = "SDK.Protobuf".into();
        }
        nap.extend(duplicate);
        assert_eq!(discover(&protobuf, &nap).unwrap().messages.len(), 3);
    }

    #[test]
    fn missing_support_roles_are_diagnostic() {
        let (protobuf, nap) = reference();
        for (index, role) in ["CodedInputStream", "ByteString", "UnknownFieldSet", "Any"]
            .iter()
            .enumerate()
        {
            let mut candidates = protobuf.clone();
            candidates.remove(index);
            let error = discover(&candidates, &nap).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains(role), "{error}");
            assert!(error.to_string().contains("found 0"), "{error}");
        }
    }

    #[test]
    fn duplicate_support_roles_are_not_selected_by_order() {
        let (protobuf, nap) = reference();
        for index in 0..4 {
            let mut candidates = protobuf.clone();
            let mut extra = candidates[index].clone();
            extra.id = 100;
            extra.name = "CompetingShape".into();
            if index == 1 {
                extra.interfaces[1] = "System.IEquatable<CompetingShape>".into();
            }
            candidates.push(extra);
            assert!(discover(&candidates, &nap)
                .unwrap_err()
                .to_string()
                .contains("found 2"));
        }
    }

    #[test]
    fn wrong_generic_arguments_and_static_only_lookalikes_fail() {
        let (mut protobuf, nap) = reference();
        protobuf[1].interfaces[0] = "System.Collections.Generic.IEnumerable<System.Int32>".into();
        assert!(discover(&protobuf, &nap)
            .unwrap_err()
            .to_string()
            .contains("ByteString"));
        let (mut protobuf, nap) = reference();
        protobuf[2].fields[1] =
            "System.Collections.Generic.IDictionary<System.UInt32, UnknownValue>".into();
        assert!(discover(&protobuf, &nap)
            .unwrap_err()
            .to_string()
            .contains("UnknownFieldSet"));
        let (mut protobuf, nap) = reference();
        protobuf[0].methods[0].static_ = true;
        assert!(discover(&protobuf, &nap).is_err());
    }

    #[test]
    fn generic_arity_suffix_is_supported_without_recursion() {
        let (mut protobuf, nap) = reference();
        protobuf[1].interfaces[0] = "System.Collections.Generic.IEnumerable`1<System.Byte>".into();
        protobuf[1].interfaces[1] = "System.IEquatable`1<IKNGGHOCDBF>".into();
        protobuf[2].fields[1] =
            "System.Collections.Generic.IDictionary`2<System.Int32,UnknownValue>".into();
        assert!(discover(&protobuf, &nap).is_ok());
        assert!(generic_args("X<Y<System.Int32>>", "X", 1).is_none());
    }

    #[test]
    fn merge_family_must_be_shared_and_unique() {
        let (protobuf, mut nap) = reference();
        nap.truncate(1);
        assert!(discover(&protobuf, &nap)
            .unwrap_err()
            .to_string()
            .contains("MergeFrom"));
        let (protobuf, mut nap) = reference();
        for class in &mut nap {
            let mut aliases = class.methods[1..3].to_vec();
            for method in &mut aliases {
                method.name = "OtherMerge".into();
            }
            class.methods.extend(aliases);
        }
        assert!(discover(&protobuf, &nap)
            .unwrap_err()
            .to_string()
            .contains("found 2"));
    }

    #[test]
    fn missing_merge_pair_does_not_silently_drop_a_message() {
        let (protobuf, mut nap) = reference();
        nap[0].methods.remove(2);
        assert!(discover(&protobuf, &nap)
            .unwrap_err()
            .to_string()
            .contains("lacks the selected MergeFrom"));
    }

    #[test]
    fn command_getter_requires_public_instance_virtual_ushort() {
        for property in 0..4 {
            let (protobuf, mut nap) = reference();
            let method = &mut nap[0].methods[3];
            match property {
                0 => method.public = false,
                1 => method.static_ = true,
                2 => method.virtual_ = false,
                _ => method.returns = "System.UInt32".into(),
            }
            assert!(discover(&protobuf, &nap)
                .unwrap_err()
                .to_string()
                .contains("GetCmdId"));
        }
    }

    #[test]
    fn competing_command_family_and_duplicate_signature_fail() {
        let (protobuf, mut nap) = reference();
        for class in &mut nap {
            let mut other = class.methods[3].clone();
            other.name = "OtherCmd".into();
            class.methods.push(other);
        }
        assert!(discover(&protobuf, &nap)
            .unwrap_err()
            .to_string()
            .contains("found 2"));
        let (protobuf, mut nap) = reference();
        let duplicate = nap[0].methods[3].clone();
        nap[0].methods.push(duplicate);
        assert!(discover(&protobuf, &nap)
            .unwrap_err()
            .to_string()
            .contains("MessageA.GetCmdId"));
    }

    #[test]
    fn standalone_input_discovery_does_not_require_other_roles_or_nap() {
        let (mut protobuf, _) = reference();
        protobuf.truncate(1);
        let (input, constructor) = discover_input(&protobuf).unwrap();
        assert_eq!((input.id, constructor), (1, 11));
    }

    #[test]
    fn duplicate_constructors_and_missing_message_constructor_fail() {
        let (mut protobuf, nap) = reference();
        let duplicate = protobuf[0].methods[0].clone();
        protobuf[0].methods.push(duplicate);
        assert!(discover(&protobuf, &nap)
            .unwrap_err()
            .to_string()
            .contains("ctor(byte[])"));
        let (protobuf, mut nap) = reference();
        nap[0].methods.remove(0);
        assert!(discover(&protobuf, &nap)
            .unwrap_err()
            .to_string()
            .contains("MessageA.ctor"));
    }
}
