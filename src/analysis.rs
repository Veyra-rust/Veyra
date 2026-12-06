use crate::{
    Result,
    decode::{self, Arg, Decoder, Flow, Instruction},
    graph,
    image::Image,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::atomic::{AtomicBool, Ordering},
};
pub static CANCEL: AtomicBool = AtomicBool::new(false);
pub fn checkpoint() -> Result<()> {
    if CANCEL.load(Ordering::Relaxed) {
        Err("analysis cancelled".into())
    } else {
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Edge {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_expression: Option<crate::ir::Expr>,
    pub kind: String,
    pub target: Option<u64>,
    pub local: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Block {
    pub address: u64,
    pub instructions: Vec<Instruction>,
    pub edges: Vec<Edge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_table: Option<crate::jump_table::JumpTable>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reference {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objc_dispatch: Option<Box<crate::macho::objc::Dispatch>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_stub: Option<Box<crate::macho::stubs::ImportStub>>,
    pub from: u64,
    pub to: Option<u64>,
    pub kind: String,
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_mode: Option<crate::arm::Mode>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Function {
    pub entry: u64,
    pub arch: String,
    pub blocks: Vec<Block>,
    pub references: Vec<Reference>,
    pub diagnostics: Vec<String>,
    pub graph: graph::Properties,
}
fn successors(i: &Instruction) -> Vec<(&'static str, Option<u64>)> {
    match i.flow {
        Flow::Next | Flow::Call => vec![("fallthrough", Some(i.end()))],
        Flow::Jump => vec![("jump", i.target)],
        Flow::Conditional => vec![
            (
                if i.conditional_return() {
                    "return"
                } else {
                    "taken"
                },
                i.target,
            ),
            ("fallthrough", Some(i.end())),
        ],
        _ => vec![],
    }
}
pub fn analyze(image: &Image, entry: u64, limit: usize) -> Result<Function> {
    let arch = decode::architecture(image, entry);
    let mut decoder = decode::native_for_image(image, entry)?;
    traverse(decoder.as_mut(), image, entry, limit, arch)
}
pub fn traverse(
    d: &mut dyn Decoder,
    image: &Image,
    entry: u64,
    limit: usize,
    arch: &str,
) -> Result<Function> {
    let (section, _) = image
        .code(entry)
        .ok_or("start is outside executable file-backed data")?;
    let start = section.address;
    let end = start + section.size.min(section.file_size);
    // The recorded extent (when available) and known starts bound inferred functions.
    let next = image
        .starts
        .range((std::ops::Bound::Excluded(entry), std::ops::Bound::Unbounded))
        .next()
        .map_or(end, |(&a, _)| a.min(end));
    let end = image
        .symbols_at(entry)
        .filter(|s| s.address == Some(entry) && s.kind == "Text" && s.size > 0)
        .filter_map(|s| entry.checked_add(s.size))
        .min()
        .unwrap_or(next)
        .min(next);
    let local = |a: u64| entry <= a && a < end;
    // An unconditional transfer to an independently known function entry is
    // evidence of a tail call. Shared tails can have the same encoding.
    let tail_candidate = |i: &Instruction| {
        i.flow == Flow::Jump
            && i.target.is_some_and(|t| {
                !local(t) && image.starts.contains_key(&t) && image.code(t).is_some()
            })
    };
    let mut pending = VecDeque::from([(
        entry,
        match arch {
            "arm32" => Some(crate::arm::Mode::Arm),
            "thumb" => Some(crate::arm::Mode::Thumb),
            _ => None,
        },
    )]);
    let mut leaders = BTreeSet::from([entry]);
    let mut code: BTreeMap<u64, Instruction> = BTreeMap::new();
    let mut refs = vec![];
    let mut tables = BTreeMap::new();
    let mut table_budget = limit;
    let mut diagnostics = BTreeSet::new();
    'walk: while let Some((mut pc, mut expected)) = pending.pop_front() {
        loop {
            checkpoint()?;
            if let Some(old) = code.get(&pc)
                && expected.is_some()
                && old.arm_mode != expected
            {
                diagnostics.insert(format!("conflicting instruction-set states at {pc:#x}"));
            }
            if !local(pc) || code.contains_key(&pc) {
                break;
            }
            if code.len() >= limit {
                diagnostics.insert(format!("instruction limit {limit} reached"));
                break 'walk;
            }
            if code
                .range(..pc)
                .next_back()
                .is_some_and(|(_, i)| i.end() > pc)
            {
                diagnostics.insert(format!("edge into an instruction at {pc:#x}"));
                break;
            }
            if let (Some(mode), Some(region)) = (expected, image.arm_region(pc))
                && (region.mapping || region.start == pc)
                && region.mode != mode
            {
                diagnostics.insert(format!(
                    "incoming {mode:?} state conflicts with {:?} at {pc:#x}",
                    region.mode
                ));
                break;
            }
            d.arm_mode_at(expected);
            let Some(i) = decode::at(d, image, pc) else {
                diagnostics.insert(format!("undecodable at {pc:#x}"));
                break;
            };
            if i.end() > end
                || code
                    .range((
                        std::ops::Bound::Excluded(pc),
                        std::ops::Bound::Excluded(i.end()),
                    ))
                    .next()
                    .is_some()
            {
                diagnostics.insert(format!("overlapping instruction or boundary at {pc:#x}"));
                break;
            }
            if matches!(i.flow, Flow::Jump | Flow::Conditional)
                && i.target.is_none()
                && !i.conditional_return()
            {
                if let Some(table) =
                    crate::jump_table::recover(image, &code, &i, entry..end, table_budget)
                {
                    table_budget -= table.targets.len();
                    for target in table.targets.iter().copied().collect::<BTreeSet<_>>() {
                        if leaders.insert(target) {
                            pending.push_back((target, None));
                        }
                        refs.push(Reference {
                            objc_dispatch: None,
                            import_stub: None,
                            from: pc,
                            to: Some(target),
                            kind: "jump_table_candidate".into(),
                            target_mode: None,
                            symbol: None,
                        });
                    }
                    diagnostics.insert(format!(
                        "inferred jump table at {:#x} for {pc:#x}; additional targets unresolved",
                        table.address
                    ));
                    tables.insert(pc, table);
                } else {
                    diagnostics.insert(format!("unresolved branch at {pc:#x}"));
                }
            }
            if matches!(i.flow, Flow::Jump | Flow::Call | Flow::Conditional)
                && !i.conditional_return()
            {
                let import_stub = crate::macho::stubs::call(image, &i).map(Box::new);
                refs.push(Reference {
                    from: pc,
                    to: i.target,
                    kind: if i.flow == Flow::Call {
                        "call"
                    } else if tail_candidate(&i) {
                        "tail_call_candidate"
                    } else {
                        "branch"
                    }
                    .into(),
                    target_mode: i.target_mode(),
                    symbol: import_stub
                        .as_ref()
                        .and_then(|s| s.symbol.clone())
                        .or_else(|| i.relocation.clone())
                        .or_else(|| i.target.and_then(|a| image.name(a).map(str::to_owned))),
                    objc_dispatch: crate::macho::objc::dispatch(image, &i, import_stub.as_deref())
                        .map(Box::new),
                    import_stub,
                });
            }
            if arch.starts_with("arm64")
                && i.relocation.is_none()
                && matches!(i.mnemonic.as_str(), "adr" | "adrp" | "ldr" | "ldrsw")
                && let Some(Arg::Imm { value }) = i.operands.get(1).map(|op| &op.arg)
            {
                refs.push(Reference {
                    objc_dispatch: None,
                    import_stub: None,
                    from: pc,
                    to: Some(*value as u64),
                    kind: if i.mnemonic == "adrp" { "page" } else { "data" }.into(),
                    target_mode: None,
                    symbol: None,
                });
            }
            for op in &i.operands {
                if let Arg::Mem {
                    base,
                    index,
                    displacement,
                    segment,
                    ..
                } = &op.arg
                    && base == "rip"
                    && index.is_empty()
                    && segment.is_empty()
                    && i.relocation.is_none()
                {
                    refs.push(Reference {
                        objc_dispatch: None,
                        import_stub: None,
                        from: pc,
                        to: i.end().checked_add_signed(*displacement),
                        kind: "data".into(),
                        target_mode: None,
                        symbol: None,
                    })
                }
            }
            if i.relocation.is_some() && i.flow == Flow::Next {
                refs.push(Reference {
                    objc_dispatch: None,
                    import_stub: None,
                    from: pc,
                    to: None,
                    kind: "relocation".into(),
                    target_mode: None,
                    symbol: i.relocation.clone(),
                });
            }
            let simple = matches!(i.flow, Flow::Call | Flow::Next);
            let after = i.end();
            if !simple {
                for (kind, to) in successors(&i) {
                    if let Some(a) = to.filter(|&a| local(a))
                        && leaders.insert(a)
                    {
                        pending.push_back((
                            a,
                            if kind == "fallthrough" {
                                i.arm_mode
                            } else {
                                i.target_mode()
                            },
                        ))
                    }
                }
            }
            expected = i.arm_mode;
            code.insert(pc, i);
            if !simple {
                break;
            }
            pc = after;
        }
    }
    if code.is_empty() {
        return Err(format!("no decodable instruction at {entry:#x}").into());
    }
    let modes = code
        .iter()
        .map(|(&a, i)| (a, i.arm_mode))
        .collect::<BTreeMap<_, _>>();
    if !tables.is_empty() {
        let entries: BTreeSet<_> = code
            .values()
            .filter_map(|i| i.target)
            .chain(tables.values().flat_map(|t| t.targets.iter().copied()))
            .collect();
        for (site, table) in &mut tables {
            table.guard_bypassed = entries
                .range((
                    std::ops::Bound::Excluded(table.selector_address),
                    std::ops::Bound::Included(*site),
                ))
                .next()
                .is_some();
        }
    }
    let mut blocks: Vec<Block> = vec![];
    for (a, i) in code {
        let new = leaders.contains(&a)
            || blocks
                .last()
                .and_then(|b| b.instructions.last())
                .is_none_or(|p| p.end() != a || !matches!(p.flow, Flow::Call | Flow::Next));
        if new {
            blocks.push(Block {
                address: a,
                instructions: vec![],
                edges: vec![],
                jump_table: None,
            });
        }
        blocks.last_mut().unwrap().instructions.push(i);
    }
    for b in &mut blocks {
        let last = b.instructions.last().unwrap();
        b.edges = successors(last)
            .into_iter()
            .map(|(kind, target)| Edge {
                target_expression: crate::ir::a64_auth::target(last, arch),
                kind: if tail_candidate(last) {
                    "tail_call_candidate"
                } else {
                    kind
                }
                .into(),
                target,
                local: target.is_some_and(|a| {
                    modes.get(&a).is_some_and(|&actual| {
                        actual
                            == if kind == "fallthrough" {
                                last.arm_mode
                            } else {
                                last.target_mode()
                            }
                    })
                }),
            })
            .collect();
        if let Some(table) = tables.remove(&last.address) {
            for target in table.targets.iter().copied().collect::<BTreeSet<_>>() {
                b.edges.push(Edge {
                    target_expression: None,
                    kind: "jump_table_candidate".into(),
                    target: Some(target),
                    local: modes.contains_key(&target),
                });
            }
            b.jump_table = Some(table);
        }
    }
    refs.sort_by_key(|x| (x.from, x.to));
    if image.header.format == "MachO" && arch.starts_with("arm64") {
        for b in &blocks {
            for (pos, i) in b
                .instructions
                .iter()
                .enumerate()
                .filter(|(_, i)| i.flow == Flow::Call && i.target.is_none())
            {
                if let Some(dispatch) = crate::macho::objc::indirect(image, &b.instructions[..=pos])
                {
                    let first = refs.partition_point(|r| r.from < i.address);
                    if let Some(r) = refs[first..]
                        .iter_mut()
                        .take_while(|r| r.from == i.address)
                        .find(|r| r.kind == "call")
                    {
                        r.symbol = Some(dispatch.dispatcher.clone());
                        r.objc_dispatch = Some(Box::new(dispatch));
                    }
                }
            }
        }
    }
    let graph = graph::properties(&blocks)?;
    Ok(Function {
        entry,
        arch: arch.into(),
        blocks,
        references: refs,
        diagnostics: diagnostics.into_iter().collect(),
        graph,
    })
}
pub fn linear(image: &Image, address: u64, limit: usize) -> Result<Vec<Instruction>> {
    let mut d = decode::native_for_image(image, address)?;
    linear_with(d.as_mut(), image, address, limit)
}
pub fn linear_with(
    d: &mut dyn Decoder,
    image: &Image,
    address: u64,
    limit: usize,
) -> Result<Vec<Instruction>> {
    Ok(linear_range(d, image, address, None, limit)?.instructions)
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinearStop {
    StopAddress,
    SectionEnd,
    InstructionLimit,
    Undecodable,
    MappedData,
    ConflictingMode,
}

pub struct LinearScan {
    pub instructions: Vec<Instruction>,
    pub next_address: u64,
    pub stop_reason: LinearStop,
}

/// Decode adjacent instructions within the starting executable section and optional exclusive end.
pub fn linear_range(
    d: &mut dyn Decoder,
    image: &Image,
    address: u64,
    stop: Option<u64>,
    limit: usize,
) -> Result<LinearScan> {
    let (_, code) = image.code(address).ok_or_else(|| {
        format!("start address {address:#x} is outside executable file-backed data")
    })?;
    let length = match stop {
        Some(end) if end <= address => return Err("stop address must exceed start address".into()),
        Some(end) => (end - address).min(code.len() as u64) as usize,
        None => code.len(),
    };
    d.arm_mode_at(None);
    let mut bytes = &code[..length];
    let mut pc = address;
    let mut out = vec![];
    let stop_reason = loop {
        if bytes.is_empty() {
            break if Some(pc) == stop {
                LinearStop::StopAddress
            } else {
                LinearStop::SectionEnd
            };
        }
        if out.len() >= limit {
            break LinearStop::InstructionLimit;
        }
        checkpoint()?;
        let Some(i) = decode::from_bytes(d, image, pc, bytes) else {
            break match image.arm_region(pc).map(|r| r.mode) {
                Some(crate::arm::Mode::Data) => LinearStop::MappedData,
                Some(crate::arm::Mode::Conflict) => LinearStop::ConflictingMode,
                _ => LinearStop::Undecodable,
            };
        };
        bytes = &bytes[usize::from(i.size)..];
        pc = i.end();
        out.push(i);
    };
    Ok(LinearScan {
        instructions: out,
        next_address: pc,
        stop_reason,
    })
}
