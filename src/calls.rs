//! Register call interfaces for direct AArch64 Mach-O calls.
use crate::{
    Result,
    analysis::Function,
    decode::Instruction,
    engine::Engine,
    image::Image,
    ir::{self, Abi},
};
use object::{Object, ObjectSection};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Scalar {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub floating_point: bool,
    pub name: String,
    pub bits: u16,
    pub pointer: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer_die: Option<usize>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lane {
    pub register: String,
    pub abi_register: String,
    pub bits: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
}
impl Lane {
    pub(crate) fn new(index: usize, bits: u16, field: Option<String>, offset: Option<u64>) -> Self {
        let register = format!("v{index}");
        Self {
            abi_register: view(&register, bits),
            register,
            bits,
            field,
            offset,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Formal {
    pub name: Option<String>,
    pub type_name: Option<String>,
    pub position: usize,
    pub first_operand: usize,
    pub mapping: String,
    pub operand_count: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Argument {
    /// Source formal that owns this operand. Inferred registers have no source position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_position: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// ABI view of the backing register (for example w0, s0 or d0).
    pub abi_register: String,
    pub position: usize,
    pub register: String,
    pub bits: u16,
    pub pointer: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer_die: Option<usize>,
    pub name: Option<String>,
    pub type_name: Option<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Prototype {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub callback_parameters: Vec<CallbackParameter>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub variadic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unnamed_stack_start: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_parameters: Vec<ir::object_args::Parameter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_parameters: Vec<ir::stack_args::Parameter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_storage: Option<crate::ir::result_storage::Storage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formals: Vec<Formal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_lanes: Vec<Lane>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unmapped_return: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inferred_fp_result_bits: Option<u16>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub source_order_unknown: bool,
    pub name: String,
    pub target: Option<u64>,
    pub provenance: String,
    pub parameters: Vec<Argument>,
    /// None means unknown. A recorded void has zero bits.
    pub return_type: Option<Scalar>,
    pub complete: bool,
    /// A register-only declaration, or a fully decoded leaf whose memory
    /// accesses are confined below its incoming SP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub register_arguments_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observed_caller_stack: bool,
}
impl Prototype {
    pub fn fp_result_bits(&self) -> Option<u16> {
        self.return_type
            .as_ref()
            .filter(|ty| ty.floating_point)
            .map(|ty| ty.bits)
            .or(self.inferred_fp_result_bits)
    }
}

pub(crate) fn view(root: &str, bits: u16) -> String {
    if let Some(i) = root.strip_prefix('v') {
        format!("{}{i}", if bits == 32 { "s" } else { "d" })
    } else if let Some(i) = root.strip_prefix('x')
        && bits <= 32
    {
        format!("w{i}")
    } else {
        root.into()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallMember {
    #[serde(flatten)]
    pub lane: Lane,
    pub ssa: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResultLocation {
    pub register: String,
    pub instruction: u64,
    pub operand: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallbackParameter {
    #[serde(skip)]
    pub(crate) types: Option<Vec<CallbackType>>,
    pub position: usize,
    pub entry_register: String,
    pub pointer_die: usize,
    pub subroutine_die: usize,
    pub signature: Prototype,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CallbackType {
    Void,
    Scalar(String, String, u64),
    Derived(&'static str, Box<Self>),
    Nominal(usize),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallbackArm {
    pub predecessor: u64,
    pub value: CallbackBinding,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallbackSelection {
    pub instruction: u64,
    pub condition: ir::Expr,
    pub when_true: CallbackBinding,
    pub when_false: CallbackBinding,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edges: Option<SelectionEdges>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SelectionEdges {
    pub join: u64,
    pub true_predecessor: u64,
    pub false_predecessor: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CallbackBinding {
    Member {
        member: Box<CallbackMemberLoad>,
    },
    Unknown {
        unresolved: ir::Expr,
    },
    Parameter {
        parameter_position: usize,
        name: String,
        entry_register: String,
        pointer_die: usize,
        subroutine_die: usize,
    },
    Selected {
        selection: Box<CallbackSelection>,
    },
    Joined {
        join: u64,
        incoming: Vec<CallbackArm>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallbackMemberLoad {
    pub object: String,
    pub parameter_position: usize,
    pub entry_register: String,
    pub object_pointer_die: usize,
    pub field: String,
    pub type_name: String,
    pub member_die: usize,
    pub pointer_die: usize,
    pub subroutine_die: usize,
    pub byte_offset: u64,
    pub bytes: u64,
    pub load: ir::stack_args::Site,
    pub loaded_ssa: String,
    pub memory_ssa: String,
    pub volatile: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallbackOrigin {
    pub instruction: u64,
    pub mnemonic: String,
    #[serde(flatten)]
    pub binding: CallbackBinding,
    pub definitions: Vec<ir::stack_args::Site>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnresolvedCallback {
    pub reason: String,
    #[serde(flatten)]
    pub origin: CallbackOrigin,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndirectTarget {
    /// Index of the target expression, separate from the source arguments.
    pub operand: usize,
    #[serde(flatten)]
    pub origin: CallbackOrigin,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Call {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indirect_target: Option<IndirectTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_pointer: Option<ir::Expr>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tail_transfer: bool,
    /// Index in the call expression, separate from the source argument slots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_location: Option<ResultLocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_members: Vec<CallMember>,
    #[serde(flatten)]
    pub prototype: Prototype,
    /// Full architectural SSA register after the call. For narrow declared
    /// results, only its low return_type.bits bits represent the source value.
    pub result_register: Option<String>,
    pub result_ssa: Option<String>,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Qualifiers {
    pub is_const: bool,
    pub is_volatile: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallbackField {
    pub member_die: usize,
    pub pointer_die: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Member {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback: Option<CallbackField>,
    pub offset: u64,
    pub size: u64,
    pub name: Option<String>,
    pub pointer_type: Option<String>,
    pub signed: bool,
    pub qualifiers: Qualifiers,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PointerLayout {
    pub qualifiers: Qualifiers,
    pub stride: Option<u64>,
    pub members: Vec<Member>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ImportPrototype {
    UnresolvedImport,
    MissingDeclaration,
    IncompleteDeclaration,
    ConflictingDeclarations,
    Declared,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportedCall {
    pub instruction: u64,
    pub stub: crate::macho::stubs::ImportStub,
    pub prototype_status: ImportPrototype,
    pub declaration_dies: Vec<usize>,
}

#[derive(Default)]
pub(crate) struct Interfaces {
    pub messages: BTreeMap<u64, crate::ir::objc::Message>,
    pub import_declarations: BTreeMap<u64, (ImportPrototype, Vec<usize>)>,
    pub unresolved_callbacks: BTreeMap<u64, UnresolvedCallback>,
    pub callback_origins: BTreeMap<u64, CallbackOrigin>,
    pub object_callers: Vec<ir::object_args::Invocation>,
    pub stack_callers: Vec<ir::stack_args::Transfer>,
    pub storage_reads: Vec<crate::ir::result_storage::CallerRead>,
    pub macho: bool,
    pub fp_caller_uses: Vec<crate::returns::CallerUse>,
    pub caller_uses: Vec<crate::returns::CallerUse>,
    pub caller_diagnostic: Option<String>,
    pub layouts: Option<BTreeMap<usize, PointerLayout>>,
    pub declaration: Option<Prototype>,
    pub sites: BTreeMap<u64, Prototype>,
}

fn direct(image: &Image, i: &Instruction, stubs: &BTreeSet<usize>) -> Option<u64> {
    if i.mnemonic != "bl" {
        return None;
    }
    let target = if i.relocation.is_none() {
        i.target?
    } else {
        let [r] = image.relocations.get(&i.address)?.as_slice() else {
            return None;
        };
        let (_, code) = image.code(i.address)?;
        if r.kind != "PltRelative"
            || r.bits != 26
            || r.addend != 0
            || code.get(..4)? != [0, 0, 0, 0x94]
        {
            return None;
        }
        r.target_address?
    };
    let (sec, _) = image.code(target)?;
    // Linker veneers carry no source-level parameter evidence.
    if stubs.contains(&sec.index) || matches!(sec.name.as_str(), "__stub_helper" | "__objc_stubs") {
        return None;
    }
    Some(target)
}

pub(crate) fn inferred_register_counts(
    signature: &crate::types::Signature,
    abi: &Abi,
) -> (usize, usize) {
    let bank_start = signature
        .parameters
        .iter()
        .filter_map(|p| abi.args.iter().position(|&r| r == p.register))
        .max()
        .map_or(0, |n| n + 1);
    let fp = signature
        .parameters
        .iter()
        .filter_map(|p| p.register.strip_prefix('v')?.parse::<usize>().ok())
        .max()
        .map_or(0, |i| i + 1);
    (bank_start, fp)
}

fn inferred(image: &Image, target: u64, program: &ir::Program, abi: &Abi) -> Option<Prototype> {
    let signature = &program.signature;
    if signature.parameters.is_empty()
        && signature.fp_result_bits.is_none()
        && signature.result_lanes.is_empty()
        && program.result_storage.is_none()
        && program.stack_parameters.is_empty()
    {
        return None;
    }
    let (bank_start, _) = inferred_register_counts(signature, abi);
    let mixed = bank_start != 0
        && signature
            .parameters
            .iter()
            .any(|p| p.register.starts_with('v'));
    let parameters: Vec<_> = signature
        .parameters
        .iter()
        .filter_map(|p| {
            Some(Argument {
                source_position: None,
                field: None,
                offset: None,
                abi_register: view(&p.register, p.observed_bits),
                position: if let Some(v) = p.register.strip_prefix('v') {
                    bank_start + v.parse::<usize>().ok()?
                } else {
                    abi.args.iter().position(|&r| r == p.register)?
                },
                register: p.register.clone(),
                bits: p.observed_bits,
                pointer: p.address_operand,
                pointer_die: None,
                name: None,
                type_name: None,
            })
        })
        .collect();
    Some(Prototype {
        callback_parameters: Vec::new(),
        variadic: false,
        unnamed_stack_start: None,
        object_parameters: program.object_parameters.clone(),
        stack_parameters: program.stack_parameters.clone(),
        result_storage: program.result_storage.clone(),
        formals: vec![],
        result_lanes: program.signature.result_lanes.clone(),
        unmapped_return: false,
        source_order_unknown: mixed || !program.stack_parameters.is_empty(),
        inferred_fp_result_bits: signature.fp_result_bits,
        name: image
            .name(target)
            .map_or_else(|| format!("sub_{target:x}"), str::to_owned),
        target: Some(target),
        parameters,
        return_type: None,
        complete: false,
        register_arguments_only: crate::frame::private_leaf(program),
        observed_caller_stack: program
            .frame
            .slots
            .iter()
            .any(|s| i128::from(s.offset) + i128::from(s.bits.div_ceil(8)) > 0),
        provenance: "callee incoming register use (inferred)".into(),
    })
}

pub(crate) fn recover(
    engine: &mut Engine,
    f: &Function,
    limit: usize,
    debug: Option<&Image>,
    abi: Abi,
) -> Result<Interfaces> {
    let source = debug.or_else(|| engine.image.header.debug.then_some(&engine.image));
    let recorded = source
        .filter(|image| image.header.kind != "Relocatable")
        .map(crate::debug_types::Index::call_index)
        .transpose()?;
    let stubs = engine.image.object()?.sections().filter(|s| {
        matches!(s.flags(), object::SectionFlags::MachO { flags, .. } if flags.typ() == object::macho::S_SYMBOL_STUBS)
    }).map(|s| s.index().0).collect();
    let mut analysis = Recovery {
        engine,
        abi,
        recorded,
        stubs,
        limit,
        remaining: 16384,
        functions: 128,
        active: BTreeSet::from([f.entry]),
        known: BTreeMap::new(),
    };
    let mut result = analysis.interfaces(f, 0)?;
    analysis.active.remove(&f.entry);
    let mut layouts = BTreeMap::new();
    if let Some(index) = &analysis.recorded {
        let params = result
            .declaration
            .iter()
            .flat_map(|d| &d.parameters)
            .filter_map(|a| a.pointer_die);
        let returns = result
            .sites
            .values()
            .filter_map(|d| d.return_type.as_ref()?.pointer_die);
        for id in params.chain(returns) {
            layouts
                .entry(id)
                .or_insert_with(|| index.pointer_layout(id));
        }
    }
    result.layouts = Some(layouts);
    // A missing caller observation cannot determine the callee's source type.
    // Keep the inspected function available if an unrelated caller exceeds a limit.
    if let Err(err) = analysis.observe_callers(f.entry, &mut result) {
        crate::analysis::checkpoint()?;
        result.caller_diagnostic = Some(err.to_string());
    }
    Ok(result)
}

// Summarize each direct target once, in callee-first order. A recursive edge
// without a declaration and targets beyond the work budget stay unresolved.
struct Recovery<'a> {
    engine: &'a mut Engine,
    abi: Abi,
    recorded: Option<crate::debug_types::Index>,
    stubs: BTreeSet<usize>,
    limit: usize,
    remaining: usize,
    functions: usize,
    active: BTreeSet<u64>,
    known: BTreeMap<u64, Option<Prototype>>,
}
impl Recovery<'_> {
    fn declaration(&self, entry: u64) -> Option<Prototype> {
        self.recorded.as_ref()?.at_entry(entry, &self.abi)
    }
    fn interfaces(&mut self, f: &Function, depth: usize) -> Result<Interfaces> {
        let mut sites = BTreeMap::new();
        for i in f.blocks.iter().flat_map(|b| &b.instructions) {
            if let Some(target) = direct(&self.engine.image, i, &self.stubs)
                && let Some(proto) = self.summary(target, depth)?
            {
                sites.insert(i.address, proto);
            }
        }
        let mut import_declarations = BTreeMap::new();
        if let Some(index) = &self.recorded {
            for r in &f.references {
                if r.objc_dispatch.is_some() {
                    continue;
                }
                let Some(name) = r.import_stub.as_ref().and_then(|s| s.symbol.as_ref()) else {
                    continue;
                };
                let (dies, result) = index.external(name, &self.abi);
                let status = match result {
                    Ok(proto) => {
                        sites.insert(r.from, proto);
                        ImportPrototype::Declared
                    }
                    Err(status) => status,
                };
                import_declarations.insert(r.from, (status, dies.to_vec()));
            }
        }
        // Restrict tail interfaces to resolved, nonlocal branch edges into a
        // known function body. Imports, veneers and indirect transfers stay explicit.
        for b in &f.blocks {
            if let Some(i) = b.instructions.last()
                && i.mnemonic == "b"
                && i.relocation.is_none()
                && let Some(target) = i.target
                && self.engine.image.starts.contains_key(&target)
                && b.edges
                    .iter()
                    .any(|e| e.kind == "tail_call_candidate" && e.target == Some(target))
                && self.engine.image.code(target).is_some_and(|(s, _)| {
                    !self.stubs.contains(&s.index) && s.name != "__stub_helper"
                })
                && let Some(proto) = self.summary(target, depth)?
                && proto.result_storage.is_some()
            {
                sites.insert(i.address, proto);
            }
        }
        let mut interfaces = Interfaces {
            import_declarations,
            macho: true,
            declaration: self.declaration(f.entry),
            sites,
            ..Default::default()
        };
        for r in &f.references {
            if let Some(dispatch) = &r.objc_dispatch {
                interfaces
                    .messages
                    .insert(r.from, ir::objc::Message::new(r.from, dispatch));
            }
        }
        if !interfaces.messages.is_empty() {
            let probe = ir::lift_with_calls(
                f,
                self.abi,
                self.engine.components.lifter.as_ref(),
                &interfaces,
            )?;
            ir::objc::bind(
                &self.engine.image,
                &probe,
                &mut interfaces,
                self.recorded.as_ref(),
                &self.abi,
            )?;
        }
        if interfaces.declaration.as_ref().is_some_and(|d| {
            !d.callback_parameters.is_empty()
                || d.object_parameters
                    .iter()
                    .any(|p| p.fields.iter().any(|f| f.callback.is_some()))
        }) && f.blocks.iter().flat_map(|b| &b.instructions).any(|i| {
            ir::a64_auth::call_target(i, &f.arch).is_some()
                || ir::a64_auth::target(i, &f.arch).is_some()
        }) && let Some(index) = self.recorded.as_ref()
        {
            let probe = ir::lift_with_calls(
                f,
                self.abi,
                self.engine.components.lifter.as_ref(),
                &interfaces,
            )?;
            ir::callbacks::bind(f, &probe, &mut interfaces, index, &self.abi);
        }
        // A callee containing only register shuffles gives no scalar width.
        // Sample this caller's actual post-call consumers before summarizing
        // the inputs that reach each consumed lane in the target.
        let unresolved: BTreeMap<_, _> = f
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .filter(|i| {
                interfaces
                    .sites
                    .get(&i.address)
                    .is_none_or(|p| p.provenance != "DWARF subprogram entry")
            })
            .filter_map(|i| Some((i.address, direct(&self.engine.image, i, &self.stubs)?)))
            .collect();
        if !unresolved.is_empty() {
            let probe = ir::lift_with_calls(
                f,
                self.abi,
                self.engine.components.lifter.as_ref(),
                &interfaces,
            )?;
            let observed =
                ir::fp_abi::caller_uses(f.entry, &probe, &unresolved.keys().copied().collect());
            let mut by_call = BTreeMap::<u64, Vec<_>>::new();
            for u in observed {
                by_call.entry(u.call_instruction).or_default().push(u);
            }
            for (pc, uses) in by_call {
                let target = unresolved[&pc];
                if ir::fp_abi::observed_lanes(&uses).is_empty()
                    || self.remaining == 0
                    || self.functions == 0
                    || self.active.contains(&target)
                {
                    continue;
                }
                self.functions -= 1;
                let Ok(callee) = self
                    .engine
                    .function(target, self.limit.min(self.remaining).min(2048))
                else {
                    continue;
                };
                self.remaining = self
                    .remaining
                    .saturating_sub(callee.blocks.iter().map(|b| b.instructions.len()).sum());
                let known = callee
                    .blocks
                    .iter()
                    .flat_map(|b| &b.instructions)
                    .filter_map(|i| {
                        let dest = direct(&self.engine.image, i, &self.stubs)?;
                        Some((
                            i.address,
                            self.declaration(dest)
                                .or_else(|| self.known.get(&dest)?.clone())?,
                        ))
                    })
                    .collect();
                let context = Interfaces {
                    macho: true,
                    sites: known,
                    fp_caller_uses: uses,
                    ..Default::default()
                };
                let p = ir::lift_with_calls(
                    &callee,
                    self.abi,
                    self.engine.components.lifter.as_ref(),
                    &context,
                )?;
                if let Some(proto) = inferred(&self.engine.image, target, &p, &self.abi) {
                    interfaces.sites.insert(pc, proto);
                }
            }
        }
        Ok(interfaces)
    }
    fn observe_callers(&mut self, target: u64, result: &mut Interfaces) -> Result<()> {
        let limit = self.limit.min(2048);
        let symbol = self.engine.image.name(target).map(str::to_owned);
        let links = self
            .engine
            .xrefs(Some(target), symbol.as_deref(), limit, 1)?;
        let mut callers = BTreeMap::<u64, BTreeSet<u64>>::new();
        for link in links.into_iter().filter(|l| l.reference.kind == "call") {
            callers
                .entry(link.function)
                .or_default()
                .insert(link.reference.from);
        }
        let mut remaining = 16384usize;
        for (index, (entry, sites)) in callers.into_iter().enumerate() {
            if remaining == 0 || index >= 128 {
                result.caller_diagnostic = Some("direct caller analysis budget reached".into());
                break;
            }
            let observed = (|| -> Result<()> {
                let f = self.engine.function(entry, limit.min(remaining))?;
                remaining =
                    remaining.saturating_sub(f.blocks.iter().map(|b| b.instructions.len()).sum());
                let verified = f
                    .blocks
                    .iter()
                    .flat_map(|b| &b.instructions)
                    .filter(|i| {
                        sites.contains(&i.address)
                            && direct(&self.engine.image, i, &self.stubs) == Some(target)
                    })
                    .map(|i| i.address)
                    .collect::<BTreeSet<_>>();
                if verified.is_empty() {
                    return Ok(());
                }
                let interfaces = self.interfaces(&f, 0)?;
                let program = ir::lift_with_calls(
                    &f,
                    self.abi,
                    self.engine.components.lifter.as_ref(),
                    &interfaces,
                )?;
                for call in program
                    .object_calls
                    .iter()
                    .filter(|c| verified.contains(&c.site.instruction))
                {
                    if result.object_callers.len() >= 128 {
                        result.caller_diagnostic =
                            Some("object argument caller limit reached".into());
                        break;
                    }
                    result.object_callers.push(call.clone());
                }
                for call in program
                    .stack_calls
                    .iter()
                    .filter(|c| verified.contains(&c.instruction))
                {
                    if result.stack_callers.len() >= 128 {
                        result.caller_diagnostic =
                            Some("stack argument caller limit reached".into());
                        break;
                    }
                    result.stack_callers.push(call.clone());
                }
                for a in program.storage_accesses.iter().filter(|a| {
                    a.kind == "load" && a.call_site.is_some_and(|pc| verified.contains(&pc))
                }) {
                    if result.storage_reads.len() >= 512 {
                        result.caller_diagnostic =
                            Some("result storage caller-read limit reached".into());
                        break;
                    }
                    result.storage_reads.push(ir::result_storage::CallerRead {
                        caller: entry,
                        access: a.clone(),
                    });
                }
                result
                    .fp_caller_uses
                    .extend(ir::fp_abi::caller_uses(entry, &program, &verified));
                result.caller_uses.extend(crate::returns::caller_uses(
                    entry,
                    &program.blocks,
                    &verified,
                ));
                Ok(())
            })();
            if let Err(err) = observed {
                crate::analysis::checkpoint()?;
                result.caller_diagnostic = Some(format!(
                    "incomplete direct caller analysis at {entry:#x}: {err}"
                ));
            }
        }
        Ok(())
    }

    fn summary(&mut self, target: u64, depth: usize) -> Result<Option<Prototype>> {
        if let Some(p) = self.known.get(&target) {
            return Ok(p.clone());
        }
        let declared = self.declaration(target);
        if declared.as_ref().is_some_and(|d| {
            !d.variadic
                && d.result_storage.is_none()
                && d.stack_parameters.is_empty()
                && d.object_parameters.is_empty()
        }) {
            self.known.insert(target, declared.clone());
            return Ok(declared);
        }
        if self.remaining == 0 || self.functions == 0 || depth >= 4 || !self.active.insert(target) {
            return Ok(declared);
        }
        self.functions -= 1;
        let limit = self.remaining.min(self.limit).min(2048);
        let result = (|| -> Result<Option<Prototype>> {
            let f = self.engine.function(target, limit)?;
            self.remaining = self.remaining.saturating_sub(
                f.blocks
                    .iter()
                    .map(|b| b.instructions.len())
                    .sum::<usize>()
                    .max(1),
            );
            let nested = self.interfaces(&f, depth + 1)?;
            let p = ir::lift_with_calls(
                &f,
                self.abi,
                self.engine.components.lifter.as_ref(),
                &nested,
            )?;
            if let Some(mut signature) = declared.clone() {
                signature.object_parameters = p.object_parameters;
                signature.result_storage = p.result_storage;
                signature.observed_caller_stack =
                    p.stack_parameters.iter().any(|s| !s.reads.is_empty());
                signature.stack_parameters = p.stack_parameters;
                Ok(Some(signature))
            } else {
                Ok(inferred(&self.engine.image, target, &p, &self.abi))
            }
        })();
        self.active.remove(&target);
        crate::analysis::checkpoint()?;
        let proto = result.unwrap_or(declared);
        self.known.insert(target, proto.clone());
        Ok(proto)
    }
}
