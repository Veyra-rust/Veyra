//! Evidence about scalar stack operands, including writes without a callee read.
use super::{Analysis, Expr, IrBlock, Prototype, Reaching, Site, Term};
use crate::calls::Call;
use crate::ir::result_storage::Address;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Conversion {
    #[serde(flatten)]
    pub site: Site,
    pub operation: String,
    pub from_bits: u16,
    pub to_bits: u16,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ValueFlow {
    pub conversions: Vec<Conversion>,
    pub promoted_to: Option<String>,
    pub source_register: Option<String>,
    pub source_parameter: Option<String>,
    pub source_type: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Unconsumed {
    pub offset: u64,
    pub stored_bytes: u64,
    pub reaching: Reaching,
}

// Inspect the actual stored SSA expression. Integer carrier extension and an FP
// precision conversion are separate observations even if the slot sizes agree.
pub(super) fn value_flow(
    a: &Analysis<'_>,
    reaching: &Reaching,
    decl: Option<&Prototype>,
    slot: &super::Parameter,
) -> Option<ValueFlow> {
    let [w] = reaching.definitions.as_slice() else {
        return None;
    };
    if reaching.unknown
        || reaching.may_be_unwritten
        || !w.via_calls.is_empty()
        || w.offset != slot.offset
        || w.size > 8
    {
        return None;
    }
    let &(mut n, _) = a.defs.get(format!("memory_{}", w.ir).as_str())?;
    let Term::Apply(_, ops) = &n.expr.term else {
        return None;
    };
    let mut expr = &ops[2];
    let mut flow = ValueFlow::default();
    let mut budget = 128;
    let mut narrowest = slot.bits;
    let mut needed = slot.bits;
    for _ in 0..64 {
        if expr.bits > 0 {
            narrowest = narrowest.min(expr.bits);
            needed = needed.min(expr.bits);
        }
        match &expr.term {
            Term::Value(v) if v.ends_with("_in") => {
                let reg = v.strip_suffix("_in")?;
                flow.source_register = Some(reg.into());
                if let Some(p) = decl.and_then(|d| d.parameters.iter().find(|p| p.register == reg))
                {
                    flow.source_type = p.type_name.clone();
                    flow.source_parameter = p.name.clone();
                    // Darwin callers extend narrow integer formals on entry.
                    // Accept a narrower load only if its extension agrees with
                    // the declaration. Arbitrary casts remain machine evidence.
                    if slot.unnamed_slot_bytes.is_some()
                        && slot.bits == 32
                        && p.bits < 32
                        && narrowest >= p.bits
                        && let Some(ty) = p.type_name.as_deref()
                    {
                        let ext = match ty {
                            "short" | "short int" | "signed short" | "signed char" | "char" => {
                                Some("sext")
                            }
                            "unsigned short" | "unsigned short int" | "unsigned char" => {
                                Some("zext")
                            }
                            _ => None,
                        };
                        if let Some(ext) = ext
                            && flow.conversions.iter().all(|c| {
                                c.from_bits >= 32 || (c.from_bits == p.bits && c.operation == ext)
                            })
                            && (narrowest >= 32
                                || flow.conversions.iter().any(|c| {
                                    c.from_bits == p.bits && c.operation == ext && c.to_bits >= 32
                                }))
                        {
                            flow.promoted_to = Some("int".into());
                        }
                    }
                }
                break;
            }
            Term::Value(v) => {
                let Some(&(def, _)) = a.defs.get(v.as_str()) else {
                    break;
                };
                if def.dest.as_ref() != Some(v)
                    || !matches!(def.kind.as_str(), "assign" | "fp_eval")
                {
                    break;
                }
                n = def;
                expr = &n.expr;
            }
            Term::Apply(op, ops) if op == "load" => {
                let Some((stored, store, 0)) = a.spill_slice(ops, 0, expr.bits, &mut budget) else {
                    break;
                };
                if stored.bits != expr.bits {
                    break;
                }
                expr = stored;
                n = store;
            }
            Term::Apply(op, ops)
                if matches!(op.as_str(), "sext" | "zext" | "trunc" | "fp_result") =>
            {
                if op == "sext" || (op == "zext" && ops[0].bits < 32 && expr.bits <= 32) {
                    flow.conversions.push(Conversion {
                        site: Site::from(n),
                        operation: op.clone(),
                        from_bits: ops[0].bits,
                        to_bits: expr.bits,
                    });
                }
                expr = &ops[0];
            }
            Term::Apply(op, ops) if op == "arm_scalar_fp_write" && needed <= ops[2].bits => {
                expr = &ops[2]
            }
            Term::Apply(op, ops) if op.starts_with("aarch64_fcvt_f") => {
                let bits = op.strip_prefix("aarch64_fcvt_f")?.parse().ok()?;
                flow.conversions.push(Conversion {
                    site: Site::from(n),
                    operation: "fcvt".into(),
                    from_bits: ops[2].bits,
                    to_bits: bits,
                });
                expr = &ops[2];
            }
            _ => break,
        }
    }
    flow.conversions.reverse();
    if slot.unnamed_slot_bytes.is_some()
        && slot.bits == 64
        && flow.source_type.as_deref() == Some("float")
        && matches!(flow.conversions.as_slice(), [c] if c.operation=="fcvt" && c.from_bits==32 && c.to_bits==64)
    {
        flow.promoted_to = Some("double".into());
    }
    (flow.source_register.is_some() || !flow.conversions.is_empty()).then_some(flow)
}

pub(super) fn candidate_start(proto: &Prototype) -> Option<u64> {
    if proto.variadic {
        return proto.unnamed_stack_start;
    }
    // No declaration establishes an ellipsis. Report only physical evidence
    // adjacent to a proven incoming stack read.
    (proto.formals.is_empty() && proto.stack_parameters.iter().any(|s| !s.reads.is_empty()))
        .then_some(0)
}

pub(super) fn caller_reads(a: &Analysis<'_>, blocks: &[IrBlock]) -> Vec<(i64, u64)> {
    let mut ranges = Vec::new();
    for n in blocks.iter().flat_map(|b| &b.nodes) {
        n.expr.walk(&mut |e| {
            if let Term::Apply(op, args) = &e.term
                && op == "load"
                && let Some(addr) = a.address(&args[1], &mut 96)
                && addr.base == "sp_in"
            {
                ranges.push((addr.off, u64::from(e.bits.div_ceil(8))));
            }
        });
    }
    ranges.sort_unstable();
    ranges.dedup();
    ranges
}

pub(super) fn unconsumed(
    a: &Analysis<'_>,
    call: &Call,
    sp: &Expr,
    operands: &[Expr],
    locals: &[(i64, u64)],
) -> Vec<Unconsumed> {
    let mut found = vec![];
    let Some(mut offset) = candidate_start(&call.prototype) else {
        return found;
    };
    let Some(base) = a.address(sp, &mut 96).filter(|a| a.base == "sp_in") else {
        return found;
    };
    let Term::Value(token) = &operands[0].term else {
        return found;
    };
    // Scalar slots only. A gap, ambiguous write, caller-read local, or caller's
    // frame boundary ends the scan. A dead local is indistinguishable from an
    // unread extra, so these records never determine the arity.
    for _ in 0..32 {
        if !call
            .prototype
            .stack_parameters
            .iter()
            .any(|s| s.offset == offset)
        {
            let Some(off) = base.off.checked_add_unsigned(offset) else {
                break;
            };
            let address = Address {
                base: base.base.clone(),
                off,
            };
            if !address.private(8)
                || locals.iter().any(|&(start, size)| {
                    i128::from(start) < i128::from(off) + 8
                        && i128::from(off) < i128::from(start) + i128::from(size)
                })
            {
                break;
            }
            let (r, _) = a.read_access(token, &address, offset, 4);
            let [w] = r.definitions.as_slice() else {
                break;
            };
            if r.unknown
                || r.may_be_unwritten
                || w.offset != offset
                || !matches!(w.size, 4 | 8)
                || !w.via_calls.is_empty()
            {
                break;
            }
            let size = w.size;
            let (reaching, _) = a.read_access(token, &address, offset, size);
            if reaching.unknown
                || reaching.may_be_unwritten
                || reaching.definitions.as_slice() != std::slice::from_ref(w)
            {
                break;
            }
            found.push(Unconsumed {
                offset,
                stored_bytes: size,
                reaching,
            });
        }
        let Some(next) = offset.checked_add(8) else {
            break;
        };
        offset = next;
    }
    found
}
