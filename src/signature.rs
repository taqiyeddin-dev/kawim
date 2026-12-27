//! Function signatures extracted from debug info (DWARF for
//! ELF/Mach-O, PDB for PE) and the canonical type renderer.
//!
//! A signature records both the resolved canonical type (used for
//! comparison) and the declared type (used for display), plus an
//! explicit `resolved` flag per type. Verify never infers resolution
//! from the string: see `docs/design-dwarf-pdb-signatures.md`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Signatures keyed by (symbol name, arch).
pub(crate) type SignatureMap = BTreeMap<(String, Option<String>), Signature>;

/// One function parameter in a signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parameter {
    /// Parameter name as recorded in debug info; may be empty.
    /// Names are for readability and are never diffed as breaking.
    #[serde(default)]
    pub name: String,
    /// Resolved canonical type, used for comparison.
    #[serde(rename = "type")]
    pub ty: String,
    /// Type as declared (typedef names and `restrict` preserved).
    pub declared_type: String,
    /// False when the underlying type could not be proven; `type`
    /// then falls back to the declared name and comparisons follow
    /// the unverifiable rule.
    pub resolved: bool,
}

/// A function signature recovered from debug info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    /// "dwarf" or "pdb".
    pub source: String,
    /// "linkage_name", "address", or "name".
    pub matched_by: String,
    /// Containing class for member functions, else null.
    #[serde(default)]
    pub class: Option<String>,
    /// Resolved canonical return type.
    pub return_type: String,
    /// Return type as declared.
    pub return_declared_type: String,
    pub return_type_resolved: bool,
    pub parameters: Vec<Parameter>,
    pub variadic: bool,
    /// Calling convention when debug info records one (PDB), else
    /// null. DWARF rarely states it.
    #[serde(default)]
    pub calling_convention: Option<String>,
    /// Exception specification when debug info states it (schema
    /// v3): `true` = noexcept / throw(), `false` = may throw,
    /// null = not recorded. Neither DWARF (gcc/clang) nor PDB
    /// (clang-cl) records noexcept today (verified empirically, see
    /// docs/design-struct-layout-noexcept-arm64.md), so null is the
    /// common case and coverage reporting makes that visible.
    #[serde(default)]
    pub noexcept: Option<bool>,
}

/// One base class of an aggregate layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateBase {
    /// Canonical aggregate name, e.g. `struct Base`.
    pub name: String,
    /// Byte offset within the derived aggregate; null for virtual
    /// bases, whose offset is not a constant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub virtual_base: bool,
    /// Vtable offset of the virtual-base pointer slot, when the
    /// debug info states it (DWARF expression constant / PDB
    /// LF_VBCLASS field). Never the raw expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vbase_vtable_offset: Option<u64>,
    /// "public" / "protected" / "private" when stated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
}

/// One data member of an aggregate layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateMember {
    pub name: String,
    /// Resolved canonical type, used for comparison.
    #[serde(rename = "type")]
    pub ty: String,
    pub declared_type: String,
    pub resolved: bool,
    /// Byte offset of the member (of its allocation unit for
    /// bitfields); null when debug info does not prove it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// Bit offset within the allocation unit (bitfields only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_offset: Option<u64>,
    /// Bit width (bitfields only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
}

/// Layout of one aggregate reachable from exported signatures
/// (schema v3). Keyed by canonical name, as rendered in signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aggregate {
    /// Canonical name, e.g. `struct Point`, `class demo::Widget`
    /// is *not* used: the name matches the signature rendering
    /// (`struct Point`); containing-class names stay in signatures.
    pub name: String,
    /// "struct" | "class" | "union".
    pub kind: String,
    /// Byte size; null when forward-declared only / unresolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Only when debug info states it (DWARF DW_AT_alignment; PDB
    /// has no alignment field). Never derived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alignment: Option<u64>,
    /// True when reachable by value or reference anywhere; false
    /// when only ever pointed to. Drives the appended-field rule.
    #[serde(default)]
    pub by_value: bool,
    /// False: forward declaration, conflicting definitions, or a
    /// hostile-input cap. Unresolved aggregates are never diffed
    /// as if they were empty structs.
    pub resolved: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bases: Vec<AggregateBase>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<AggregateMember>,
    /// Vtable slot names in order when completely known; `Some([])`
    /// = known to have no vtable, null = incomplete/unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_functions: Option<Vec<String>>,
}

impl Aggregate {
    /// Layout fingerprint for internal-tag rename pairing: size,
    /// bases, and member offsets/types, ignoring member names,
    /// access, alignment, and usage. Two aggregates with the same
    /// fingerprint are layout-identical.
    pub fn fingerprint(&self) -> String {
        let mut out = format!("{}|{:?}|", self.kind, self.size);
        for base in &self.bases {
            out.push_str(&format!(
                "B{}:{:?}:{}:{:?};",
                base.name, base.offset, base.virtual_base, base.vbase_vtable_offset
            ));
        }
        for member in &self.members {
            out.push_str(&format!(
                "M{:?}:{:?}:{:?}:{};",
                member.offset, member.bit_offset, member.bit_size, member.ty
            ));
        }
        out.push_str(&format!("V{:?}", self.virtual_functions));
        out
    }
}

/// Split layout coverage (spike amendment): unresolved aggregates
/// are overwhelmingly opaque pointer-only handles by API design, so
/// coverage is reported split and only unresolved-by-value is the
/// alarming number.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutCoverage {
    pub aggregates: usize,
    pub resolved: usize,
    pub unresolved_pointer_only: usize,
    pub unresolved_by_value: usize,
}

impl LayoutCoverage {
    pub fn of(aggregates: &[Aggregate]) -> Self {
        let mut coverage = LayoutCoverage {
            aggregates: aggregates.len(),
            ..Default::default()
        };
        for aggregate in aggregates {
            if aggregate.resolved {
                coverage.resolved += 1;
            } else if aggregate.by_value {
                coverage.unresolved_by_value += 1;
            } else {
                coverage.unresolved_pointer_only += 1;
            }
        }
        coverage
    }
}

impl Signature {
    /// Human-readable form using declared types, e.g.
    /// `int (const char*, size_t)`.
    pub fn display(&self) -> String {
        let mut params: Vec<String> = self
            .parameters
            .iter()
            .map(|p| p.declared_type.clone())
            .collect();
        if self.variadic {
            params.push("...".to_string());
        }
        format!("{} ({})", self.return_declared_type, params.join(", "))
    }
}

/// Debug-info provenance and signature coverage for a contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugInfoSummary {
    /// "none", "dwarf", or "pdb".
    pub kind: String,
    /// "none", "embedded", "external-file", "dsym", or "sibling".
    pub origin: String,
    /// Exported function groups with a usable signature.
    pub signatures: usize,
    /// Exported function groups total.
    pub functions: usize,
    /// Signatures with a recorded noexcept value (schema v3).
    /// Expected to read 0 on typical DWARF/PDB today; printing it
    /// is the feature (see design doc).
    #[serde(default)]
    pub noexcept_known: usize,
    /// Reachable aggregates recorded in the contract (schema v3).
    #[serde(default)]
    pub aggregates: usize,
    #[serde(default)]
    pub layouts_resolved: usize,
    #[serde(default)]
    pub layouts_unresolved_pointer_only: usize,
    #[serde(default)]
    pub layouts_unresolved_by_value: usize,
}

impl DebugInfoSummary {
    pub fn none(functions: usize) -> Self {
        DebugInfoSummary {
            kind: "none".to_string(),
            origin: "none".to_string(),
            signatures: 0,
            functions,
            noexcept_known: 0,
            aggregates: 0,
            layouts_resolved: 0,
            layouts_unresolved_pointer_only: 0,
            layouts_unresolved_by_value: 0,
        }
    }
}

/// Signature coverage counts, reported by extract and verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub signatures: usize,
    pub functions: usize,
}

/// Normalize a fundamental type name through the fixed synonym table
/// so compiler spelling differences (gcc `long int` vs clang `long`)
/// cannot create false changes. Names outside the table are returned
/// whitespace-normalized and otherwise verbatim.
pub fn normalize_base_type(name: &str) -> String {
    let collapsed = collapse_whitespace(name);
    match collapsed.as_str() {
        "signed int" | "signed" => "int".to_string(),
        "long int" => "long".to_string(),
        "long long int" => "long long".to_string(),
        "short int" => "short".to_string(),
        "unsigned" => "unsigned int".to_string(),
        "long unsigned int" => "unsigned long".to_string(),
        "long long unsigned int" => "unsigned long long".to_string(),
        "short unsigned int" => "unsigned short".to_string(),
        "__int128 unsigned" => "unsigned __int128".to_string(),
        "_Bool" => "bool".to_string(),
        _ => collapsed,
    }
}

/// Collapse runs of whitespace and normalize C++ qualified/template
/// spacing (`std :: vector < int >` -> `std::vector<int>`).
pub fn collapse_whitespace(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_space = true; // trims leading whitespace too
    for ch in name.chars() {
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out.replace(" :: ", "::")
        .replace(":: ", "::")
        .replace(" ::", "::")
        .replace(" <", "<")
        .replace("< ", "<")
        .replace(" >", ">")
        .replace("> >", ">>")
        .replace(" ,", ",")
}

/// Remove `restrict` qualifiers from a rendered type, for detecting
/// restrict-only differences. `restrict` is excluded from canonical
/// comparison types (PDB cannot express it), so this is only used on
/// declared types.
pub fn strip_restrict(ty: &str) -> String {
    collapse_whitespace(
        &ty.replace("* restrict", "*")
            .replace(" restrict", "")
            .replace("restrict ", ""),
    )
}

/// Qualifiers that can attach to a type or a pointer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Quals {
    pub is_const: bool,
    pub is_volatile: bool,
    pub is_restrict: bool,
}

impl Quals {
    fn prefix(self) -> String {
        let mut parts = Vec::new();
        if self.is_const {
            parts.push("const");
        }
        if self.is_volatile {
            parts.push("volatile");
        }
        if self.is_restrict {
            parts.push("restrict");
        }
        parts.join(" ")
    }
}

/// A small internal type structure so rendering is declarator-aware:
/// function pointers render as `int (*)(void*)`, never the naive
/// string-concatenation `int (void*)*`. The contract stores only the
/// rendered strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeExpr {
    /// Base type, aggregate (`struct Point`), `void`, `unknown`, ...
    Named(String),
    Pointer(Box<TypeExpr>, Quals),
    Reference(Box<TypeExpr>),
    RValueReference(Box<TypeExpr>),
    /// const/volatile/restrict wrapping a named or atomic type.
    /// (Qualifiers wrapping pointers/arrays are normalized into the
    /// pointer/element at construction time in the DWARF reader.)
    Qualified(Quals, Box<TypeExpr>),
    Atomic(Box<TypeExpr>),
    Array(Box<TypeExpr>, Option<u64>),
    Function {
        ret: Box<TypeExpr>,
        params: Vec<TypeExpr>,
        variadic: bool,
    },
}

impl TypeExpr {
    pub fn render(&self) -> String {
        self.render_decl(String::new())
    }

    fn render_decl(&self, decl: String) -> String {
        match self {
            TypeExpr::Named(name) => {
                if decl.is_empty() {
                    name.clone()
                } else if decl.starts_with('*') || decl.starts_with('&') {
                    format!("{name}{decl}")
                } else {
                    format!("{name} {decl}")
                }
            }
            TypeExpr::Pointer(inner, quals) => {
                let q = quals.prefix();
                let star = if q.is_empty() {
                    "*".to_string()
                } else {
                    format!("* {q}")
                };
                let decl = if matches!(**inner, TypeExpr::Array(..) | TypeExpr::Function { .. }) {
                    format!("({star}{decl})")
                } else if decl.is_empty() {
                    star
                } else {
                    format!("{star}{decl}")
                };
                inner.render_decl(decl)
            }
            TypeExpr::Reference(inner) => {
                let decl = if matches!(**inner, TypeExpr::Array(..) | TypeExpr::Function { .. }) {
                    format!("(&{decl})")
                } else {
                    format!("&{decl}")
                };
                inner.render_decl(decl)
            }
            TypeExpr::RValueReference(inner) => {
                let decl = if matches!(**inner, TypeExpr::Array(..) | TypeExpr::Function { .. }) {
                    format!("(&&{decl})")
                } else {
                    format!("&&{decl}")
                };
                inner.render_decl(decl)
            }
            TypeExpr::Qualified(quals, inner) => {
                let q = quals.prefix();
                if q.is_empty() {
                    return inner.render_decl(decl);
                }
                match &**inner {
                    TypeExpr::Named(name) => {
                        if decl.is_empty() {
                            format!("{q} {name}")
                        } else if decl.starts_with('*') || decl.starts_with('&') {
                            format!("{q} {name}{decl}")
                        } else {
                            format!("{q} {name} {decl}")
                        }
                    }
                    _ => format!("{q} {}", inner.render_decl(decl)),
                }
            }
            TypeExpr::Atomic(inner) => {
                let base = format!("_Atomic({})", inner.render());
                if decl.is_empty() {
                    base
                } else if decl.starts_with('*') || decl.starts_with('&') {
                    format!("{base}{decl}")
                } else {
                    format!("{base} {decl}")
                }
            }
            TypeExpr::Array(inner, count) => {
                let suffix = match count {
                    Some(n) => format!("[{n}]"),
                    None => "[]".to_string(),
                };
                inner.render_decl(format!("{decl}{suffix}"))
            }
            TypeExpr::Function {
                ret,
                params,
                variadic,
            } => {
                let mut rendered: Vec<String> = params.iter().map(|p| p.render()).collect();
                if *variadic {
                    rendered.push("...".to_string());
                }
                ret.render_decl(format!("{decl}({})", rendered.join(", ")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(n: &str) -> TypeExpr {
        TypeExpr::Named(n.to_string())
    }
    fn ptr(inner: TypeExpr) -> TypeExpr {
        TypeExpr::Pointer(Box::new(inner), Quals::default())
    }
    fn const_of(inner: TypeExpr) -> TypeExpr {
        TypeExpr::Qualified(
            Quals {
                is_const: true,
                ..Default::default()
            },
            Box::new(inner),
        )
    }

    #[test]
    fn synonym_table_entry_by_entry() {
        let cases = [
            ("signed int", "int"),
            ("signed", "int"),
            ("long int", "long"),
            ("long long int", "long long"),
            ("short int", "short"),
            ("unsigned", "unsigned int"),
            ("long unsigned int", "unsigned long"),
            ("long long unsigned int", "unsigned long long"),
            ("short unsigned int", "unsigned short"),
            ("__int128 unsigned", "unsigned __int128"),
            ("_Bool", "bool"),
            // Agreed spellings pass through unchanged.
            ("int", "int"),
            ("unsigned int", "unsigned int"),
            ("unsigned long", "unsigned long"),
            ("signed char", "signed char"),
            ("char", "char"),
            ("double", "double"),
            ("long double", "long double"),
            ("__int128", "__int128"),
        ];
        for (input, expected) in cases {
            assert_eq!(normalize_base_type(input), expected, "input {input}");
        }
    }

    #[test]
    fn declarator_aware_rendering() {
        // const char*
        assert_eq!(ptr(const_of(named("char"))).render(), "const char*");
        // int (*)(void*, const char*)
        let fp = ptr(TypeExpr::Function {
            ret: Box::new(named("int")),
            params: vec![ptr(named("void")), ptr(const_of(named("char")))],
            variadic: false,
        });
        assert_eq!(fp.render(), "int (*)(void*, const char*)");
        // int (*)(void*, ...) variadic function pointer
        let fp = ptr(TypeExpr::Function {
            ret: Box::new(named("int")),
            params: vec![ptr(named("void"))],
            variadic: true,
        });
        assert_eq!(fp.render(), "int (*)(void*, ...)");
        // pointer to array: int (*)[16]
        assert_eq!(
            ptr(TypeExpr::Array(Box::new(named("int")), Some(16))).render(),
            "int (*)[16]"
        );
        // array of pointers: int* [16] rendered declarator-style
        assert_eq!(
            TypeExpr::Array(Box::new(ptr(named("int"))), Some(16)).render(),
            "int*[16]"
        );
        // const pointer: char* const
        let cp = TypeExpr::Pointer(
            Box::new(named("char")),
            Quals {
                is_const: true,
                ..Default::default()
            },
        );
        assert_eq!(cp.render(), "char* const");
        // references
        assert_eq!(
            TypeExpr::Reference(Box::new(const_of(named("long")))).render(),
            "const long&"
        );
        assert_eq!(
            TypeExpr::RValueReference(Box::new(named("long"))).render(),
            "long&&"
        );
        // struct by value, enum, atomic
        assert_eq!(named("struct Point").render(), "struct Point");
        assert_eq!(
            ptr(TypeExpr::Atomic(Box::new(named("int")))).render(),
            "_Atomic(int)*"
        );
        // function returning pointer
        let f = TypeExpr::Function {
            ret: Box::new(ptr(named("char"))),
            params: vec![named("int")],
            variadic: false,
        };
        assert_eq!(f.render(), "char*(int)");
    }

    #[test]
    fn whitespace_and_restrict_helpers() {
        assert_eq!(
            collapse_whitespace("std :: vector < int ,  std :: allocator < int > >"),
            "std::vector<int, std::allocator<int>>"
        );
        assert_eq!(strip_restrict("const char* restrict"), "const char*");
        assert_eq!(strip_restrict("char*"), "char*");
    }
}
