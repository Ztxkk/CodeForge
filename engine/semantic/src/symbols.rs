//! The part of a file that other files can refer to.

use codeforge_core::{Language, Name};
use codeforge_ir::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSymbols {
    pub language: Language,
    pub namespace: Option<Name>,
    pub imports: Vec<Import>,
    pub types: Vec<TypeSymbol>,
    /// Same indices as [`Module::functions`].
    pub functions: Vec<FunctionSymbol>,
    /// Capitalised identifiers used in the file, sorted. They reveal dependencies between
    /// types that need no import because they share a package.
    pub type_references: Vec<Name>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeSymbol {
    pub name: Name,
    pub kind: TypeKind,
    pub supertypes: Vec<Name>,
    pub methods: Vec<FunctionId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionSymbol {
    pub name: Name,
    pub kind: FunctionKind,
    pub owner: Option<TypeId>,
    /// Parameters without the receiver.
    pub params: Vec<Name>,
    pub required_params: u32,
    pub variadic: bool,
    pub is_static: bool,
    pub is_abstract: bool,
    /// Declared directly in the file, not inside another function.
    pub top_level: bool,
}

impl FunctionSymbol {
    pub fn accepts(&self, argument_count: usize) -> bool {
        argument_count >= self.required_params as usize && (self.variadic || argument_count <= self.params.len())
    }
}

/// `identifiers` lists every identifier used outside of imports.
pub fn file_symbols<'a>(module: &Module, identifiers: impl Iterator<Item = &'a str>) -> FileSymbols {
    let mut type_references: Vec<Name> =
        identifiers.filter(|i| i.starts_with(|c: char| c.is_uppercase())).map(Name::from).collect();
    type_references.sort();
    type_references.dedup();
    let functions = module.functions.iter().map(|f| {
        let params: Vec<&Param> = f.params.iter().filter(|p| !p.receiver).collect();
        FunctionSymbol {
            name: f.name.clone(),
            kind: f.kind,
            owner: f.owner,
            required_params: params.iter().filter(|p| p.default.is_none() && !p.variadic).count() as u32,
            variadic: params.iter().any(|p| p.variadic),
            params: params.iter().map(|p| p.bindings.first().map_or_else(|| "".into(), |b| b.name.clone())).collect(),
            is_static: f.modifiers.is_static,
            is_abstract: f.body.is_none(),
            top_level: f.parent == Some(0),
        }
    });
    FileSymbols {
        language: module.language,
        namespace: module.namespace.clone(),
        imports: module.imports.clone(),
        types: module
            .types
            .iter()
            .map(|t| TypeSymbol {
                name: t.name.clone(),
                kind: t.kind,
                supertypes: t.supertypes.clone(),
                methods: t.methods.clone(),
            })
            .collect(),
        functions: functions.collect(),
        type_references,
    }
}
