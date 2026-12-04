use crate::{
    Result,
    decode::{self, Arg, Capstone, Decoder, Flow, Instruction},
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
    pub from: u64,
    pub to: Option<u64>,
    pub kind: String,
    pub symbol: Option<String>,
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
        Flow::Conditional => vec![("taken", i.target), ("fallthrough", Some(i.end()))],
        _ => vec![],
    }
}
pub fn analyze(image: &Image, entry: u64, limit: usize) -> Result<Function> {
    let arch = decode::architecture(image, entry);
    let mut decoder = Capstone::new(arch, image.header.big_endian)?;
    traverse(&mut decoder, image, entry, limit, arch)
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
    let mut pending = VecDeque::from([entry]);
    let mut leaders = BTreeSet::from([entry]);
    let mut code: BTreeMap<u64, Instruction> = BTreeMap::new();
    let mut refs = vec![];
    let mut tables = BTreeMap::new();
    let mut table_budget = limit;
    let mut diagnostics = BTreeSet::new();
    'walk: while let Some(mut pc) = pending.pop_front() {
        loop {
            checkpoint()?;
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
            if matches!(i.flow, Flow::Jump | Flow::Conditional) && i.target.is_none() {
                if let Some(table) =
                    crate::jump_table::recover(image, &code, &i, entry..end, table_budget)
                {
                    table_budget -= table.targets.len();
                    for target in table.targets.iter().copied().collect::<BTreeSet<_>>() {
                        if leaders.insert(target) {
                            pending.push_back(target);
                        }
                        refs.push(Reference {
                            from: pc,
                            to: Some(target),
                            kind: "jump_table_candidate".into(),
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
            if matches!(i.flow, Flow::Jump | Flow::Call | Flow::Conditional) {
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
                    symbol: i
                        .relocation
                        .clone()
                        .or_else(|| i.target.and_then(|a| image.name(a).map(str::to_owned))),
                });
            }
            if arch.starts_with("arm64")
                && i.relocation.is_none()
                && matches!(i.mnemonic.as_str(), "adr" | "adrp" | "ldr" | "ldrsw")
                && let Some(Arg::Imm { value }) = i.operands.get(1).map(|op| &op.arg)
            {
                refs.push(Reference {
                    from: pc,
                    to: Some(*value as u64),
                    kind: if i.mnemonic == "adrp" { "page" } else { "data" }.into(),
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
                        from: pc,
                        to: i.end().checked_add_signed(*displacement),
                        kind: "data".into(),
                        symbol: None,
                    })
                }
            }
            if i.relocation.is_some() && i.flow == Flow::Next {
                refs.push(Reference {
                    from: pc,
                    to: None,
                    kind: "relocation".into(),
                    symbol: i.relocation.clone(),
                });
            }
            let simple = matches!(i.flow, Flow::Call | Flow::Next);
            let after = i.end();
            if !simple {
                for (_, to) in successors(&i) {
                    if let Some(a) = to.filter(|&a| local(a))
                        && leaders.insert(a)
                    {
                        pending.push_back(a)
                    }
                }
            }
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
    let addresses = code.keys().copied().collect::<BTreeSet<_>>();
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
                kind: if tail_candidate(last) {
                    "tail_call_candidate"
                } else {
                    kind
                }
                .into(),
                target,
                local: target.is_some_and(|a| addresses.contains(&a)),
            })
            .collect();
        if let Some(table) = tables.remove(&last.address) {
            for target in table.targets.iter().copied().collect::<BTreeSet<_>>() {
                b.edges.push(Edge {
                    kind: "jump_table_candidate".into(),
                    target: Some(target),
                    local: addresses.contains(&target),
                });
            }
            b.jump_table = Some(table);
        }
    }
    refs.sort_by_key(|x| (x.from, x.to));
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
    let mut d = Capstone::new(
        decode::architecture(image, address),
        image.header.big_endian,
    )?;
    linear_with(&mut d, image, address, limit)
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
            break LinearStop::Undecodable;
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
