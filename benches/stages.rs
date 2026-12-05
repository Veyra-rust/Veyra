// SPDX-License-Identifier: MIT
use std::{fs, hint::black_box, time::Instant};
use tempfile::TempDir;
use veyra::{
    analysis,
    decode::builtin,
    image::{Image, LoadOptions},
    ir,
    render::{CLike, Renderer},
};
fn measure(name: &str, units: usize, mut f: impl FnMut()) {
    f();
    let mut samples = vec![];
    for _ in 0..11 {
        let start = Instant::now();
        f();
        samples.push(start.elapsed().as_nanos() as u64)
    }
    samples.sort();
    println!(
        "{}",
        serde_json::json!({"stage":name,"units":units,"median_ns":samples[5],"units_per_second":units as f64*1e9/samples[5] as f64,"samples_ns":samples})
    );
}
fn main() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("scalar.bin");
    // Ten thousand independent supported leaf functions, sixteen instructions apiece.
    let mut data = Vec::with_capacity(460000);
    for _ in 0..10000 {
        for _ in 0..15 {
            data.extend_from_slice(&[0x83, 0xc0, 3]);
        }
        data.push(0xc3)
    }
    fs::write(&path, &data).unwrap();
    let opts = LoadOptions {
        slice: None,
        arch: Some("x86-64".into()),
        base: 0x1000,
        raw: true,
    };
    measure("map_and_open_raw", 1, || {
        black_box(Image::open(&path, &opts).unwrap());
    });
    let image = Image::open(&path, &opts).unwrap();
    let mut d = builtin("x86-64", false).unwrap();
    measure("normalized_decode", 160000, || {
        let mut pos = 0;
        while pos < data.len() {
            let i = d.decode(&data[pos..], 0x1000 + pos as u64).unwrap();
            pos += black_box(i).size as usize
        }
    });
    measure("function_cfg", 1000, || {
        for i in 0..1000 {
            black_box(analysis::analyze(&image, 0x1000 + i * 46, 50).unwrap());
        }
    });
    measure("decode_to_pseudocode", 100, || {
        for i in 0..100 {
            let f = analysis::analyze(&image, 0x1000 + i * 46, 50).unwrap();
            let mut p = ir::lift(&f, "Raw", &ir::ScalarLifter).unwrap();
            ir::optimize(&mut p);
            black_box(CLike.render(&f, &p, "add_many"));
        }
    });
}
