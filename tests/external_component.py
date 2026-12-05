"""Build an independent Cargo consumer against the checked-out public Rust interface."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as temp:
    consumer = Path(temp)
    (consumer / "src").mkdir()
    (consumer / "Cargo.toml").write_text(
        '[package]\nname="veyra-consumer"\nversion="0.0.0"\nedition="2024"\n'
        '[dependencies]\nserde_json="1"\nveyra={path=' + json.dumps(str(root)) + '}\n')
    (consumer / "src/main.rs").write_text('''
use serde_json::{Value, json};
use veyra::{Result, components::Components, engine::Engine, image::{Image, LoadOptions}, metadata::MetadataParser};
struct Size;
impl MetadataParser for Size {
    fn inspect(&self, image: &Image) -> Result<Value> { Ok(json!(image.data().len())) }
}
fn main() -> Result<()> {
    let mut extensions = Components { revision: "external-fixture".into(), ..Components::default() };
    extensions.metadata.insert("input_size".into(), Box::new(Size));
    let load = LoadOptions { slice: None, raw: true, arch: Some("x86-64".into()), base: 0 };
    let mut engine = Engine::with_components("sample.bin".as_ref(), &load, None, extensions)?;
    assert_eq!(veyra::cli::query(&mut engine, "input_size", &Default::default(), None)?, json!(1));
    Ok(())
}
''')
    (consumer / "sample.bin").write_bytes(b"\xc3")
    subprocess.run(["cargo", "run", "--offline", "--quiet"], cwd=consumer, check=True,
                   env={**os.environ, "CARGO_TARGET_DIR": str(root / "target")})
