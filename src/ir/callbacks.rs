//! Match the runtime target of an indirect call to a declared entry parameter.
use super::{Program, Term, object_args::address_sites, result_storage::Analysis};
use crate::{
    analysis::Function,
    calls::{CallbackOrigin, Interfaces},
};
use std::collections::BTreeMap;

pub(crate) fn bind(f: &Function, probe: &Program, interfaces: &mut Interfaces) {
    let Some(decl) = &interfaces.declaration else {
        return;
    };
    let mut analysis = Analysis::new(f.entry, &probe.blocks);
    analysis.result_pointer_known = decl.result_storage.is_some();
    let instructions: BTreeMap<_, _> = f
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .map(|i| (i.address, i))
        .collect();
    for n in probe
        .blocks
        .iter()
        .flat_map(|b| &b.nodes)
        .filter(|n| n.kind == "call" && n.call.is_none())
    {
        let Term::Apply(op, parts) = &n.expr.term else {
            continue;
        };
        if op != "indirect_call" {
            continue;
        }
        let target = &parts[0];
        let pointer = match &target.term {
            Term::Apply(auth, args)
                if matches!(auth.as_str(), "ptrauth_auth_ia" | "ptrauth_auth_ib") =>
            {
                &args[0]
            }
            _ => target,
        };
        let Some(address) = analysis.address(pointer, &mut 128).filter(|a| a.off == 0) else {
            continue;
        };
        let Some(reg) = address.base.strip_suffix("_in") else {
            continue;
        };
        let Some(param) = decl
            .callback_parameters
            .iter()
            .find(|p| p.entry_register == reg)
        else {
            continue;
        };
        let Some(instruction) = n.sources.first().and_then(|pc| instructions.get(pc)) else {
            continue;
        };
        let pc = instruction.address;
        let mut definitions = BTreeMap::new();
        address_sites(&analysis, pointer, &mut definitions, &mut 96);
        interfaces.callback_origins.insert(
            pc,
            CallbackOrigin {
                parameter_position: param.position,
                entry_register: reg.into(),
                subroutine_die: param.subroutine_die,
                instruction: pc,
                mnemonic: instruction.mnemonic.clone(),
                definitions: definitions.into_values().collect(),
            },
        );
        interfaces.sites.insert(pc, param.signature.clone());
    }
}
