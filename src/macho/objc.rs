//! Match Apple linker message stubs and import-pointer loads to their dispatcher.
use crate::{
    decode::{self, Arg, Instruction},
    image::Image,
    macho::stubs::ImportStub,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Dispatch {
    pub dispatcher: String,
    pub library: Option<String>,
    pub stub_address: Option<u64>,
    pub stub_section: Option<String>,
    pub dispatcher_pointer: Option<ImportStub>,
    pub pointer_instructions: Vec<u64>,
    pub stub_selector: Option<String>,
    pub stub_selref: Option<u64>,
    pub stub_instructions: Vec<u64>,
    pub implementation_address: Option<u64>,
}

fn msgsend(s: &ImportStub) -> bool {
    s.symbol.as_deref() == Some("_objc_msgSend")
        && s.library.as_deref().is_none_or(|lib| {
            matches!(
                lib.rsplit('/').next(),
                Some("libobjc.A.dylib" | "libobjc.dylib")
            )
        })
}
fn reg(i: &Instruction, n: usize) -> Option<&str> {
    match &i.operands.get(n)?.arg {
        Arg::Reg { name } => Some(name),
        _ => None,
    }
}
fn imm(i: &Instruction, n: usize) -> Option<u64> {
    let operand = i.operands.get(n)?;
    if operand.modified || operand.transform.is_some() {
        return None;
    }
    match operand.arg {
        Arg::Imm { value } => Some(value as u64),
        _ => None,
    }
}
fn load(i: &Instruction, base: &str) -> Option<i64> {
    match &i.operands.get(1)?.arg {
        Arg::Mem {
            base: b,
            index,
            displacement,
            ..
        } if i.mnemonic == "ldr" && i.writeback == 0 && b == base && index.is_empty() => {
            Some(*displacement)
        }
        _ => None,
    }
}

/// Only preceding instructions in this basic block can establish this target.
pub(crate) fn indirect(image: &Image, block: &[Instruction]) -> Option<Dispatch> {
    let (call, before) = block.split_last()?;
    let (load_target, before) = before.split_last()?;
    if !matches!(
        call.mnemonic.as_str(),
        "blr" | "blraa" | "blrab" | "blraaz" | "blrabz"
    ) || reg(call, 0) != reg(load_target, 0)
        || call.relocation.is_some()
    {
        return None;
    }
    let (base, off, count) = match before {
        [.., p, a] if a.mnemonic == "add" && reg(a, 1) == reg(p, 0) => (
            p,
            imm(a, 2)?.checked_add_signed(load(load_target, reg(a, 0)?)?)?,
            3,
        ),
        [.., p] => (p, u64::try_from(load(load_target, reg(p, 0)?)?).ok()?, 2),
        _ => return None,
    };
    if base.mnemonic != "adrp"
        || block[block.len() - count - 1..]
            .iter()
            .any(|i| i.relocation.is_some() || i.modified)
    {
        return None;
    }
    let ptr = image.import_pointer(imm(base, 1)?.checked_add(off)?)?;
    if !msgsend(&ptr) {
        return None;
    }
    Some(Dispatch {
        dispatcher: "_objc_msgSend".into(),
        library: ptr.library.clone(),
        stub_address: None,
        stub_section: None,
        dispatcher_pointer: Some(ptr),
        pointer_instructions: block[block.len() - count - 1..block.len() - 1]
            .iter()
            .map(|i| i.address)
            .collect(),
        stub_selector: None,
        stub_selref: None,
        stub_instructions: vec![],
        implementation_address: None,
    })
}

pub(crate) fn dispatch(
    image: &Image,
    i: &Instruction,
    import: Option<&ImportStub>,
) -> Option<Dispatch> {
    if !matches!(image.header.arch.as_str(), "arm64" | "arm64e")
        || i.mnemonic != "bl"
        || i.relocation.is_some()
        || image.header.format != "MachO"
        || image.header.kind == "Relocatable"
    {
        return None;
    }
    let target = i.target?;
    let (section, _) = image.code(target)?;
    let mut d = Dispatch {
        dispatcher: "_objc_msgSend".into(),
        library: None,
        stub_address: Some(target),
        stub_section: Some(section.name.clone()),
        dispatcher_pointer: None,
        pointer_instructions: vec![],
        stub_selector: None,
        stub_selref: None,
        stub_instructions: vec![],
        implementation_address: None,
    };
    if let Some(s) = import.filter(|s| msgsend(s)) {
        d.library = s.library.clone();
        return Some(d);
    }
    if section.name != "__objc_stubs" {
        return None;
    }
    let mut decoder = decode::native_for_image(image, target).ok()?;
    let ins: Vec<_> = (0..6)
        .map_while(|n| {
            let addr = target.checked_add(n * 4)?;
            if addr.checked_sub(section.address)?.checked_add(4)? > section.file_size {
                return None;
            }
            decode::at(decoder.as_mut(), image, addr)
        })
        .collect();
    let [page, sel, rest @ ..] = ins.as_slice() else {
        return None;
    };
    if page.mnemonic != "adrp" || reg(page, 0) != Some("x1") || reg(sel, 0) != Some("x1") {
        return None;
    }
    let slot = imm(page, 1)?.checked_add_signed(load(sel, "x1")?)?;
    let (bound, n) = match rest {
        [b, ..] if b.mnemonic == "b" => (image.import_stub(b.target?)?, 3),
        [p, l, b, ..] if p.mnemonic == "adrp" && b.mnemonic == "br" && reg(b, 0) == reg(l, 0) => (
            image.import_pointer(imm(p, 1)?.checked_add_signed(load(l, reg(p, 0)?)?)?)?,
            5,
        ),
        [p, a, l, b]
            if p.mnemonic == "adrp"
                && a.mnemonic == "add"
                && reg(p, 0) == reg(a, 1)
                && matches!(b.mnemonic.as_str(), "braa" | "brab")
                && reg(b, 0) == reg(l, 0)
                && reg(b, 1) == reg(a, 0) =>
        {
            (
                image.import_pointer(
                    imm(p, 1)?
                        .checked_add(imm(a, 2)?)?
                        .checked_add_signed(load(l, reg(a, 0)?)?)?,
                )?,
                6,
            )
        }
        _ => return None,
    };
    if !msgsend(&bound)
        || ins[..n]
            .iter()
            .any(|op| op.modified || op.relocation.is_some())
    {
        return None;
    }
    d.library = bound.library;
    d.stub_selref = Some(slot);
    d.stub_instructions = ins[..n].iter().map(|op| op.address).collect();
    d.stub_selector = image
        .symbols_at(target)
        .find_map(|s| s.name.strip_prefix("_objc_msgSend$"))
        .map(str::to_owned);
    Some(d)
}
