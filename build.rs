#[cfg(not(feature = "legacy-capstone"))]
fn main() {}

#[cfg(feature = "legacy-capstone")]
fn main() {
    println!("cargo:rerun-if-changed=native/decoder.c");
    println!("cargo:rerun-if-changed=native/bridge.h");
    println!("cargo:rerun-if-env-changed=VEYRA_CAPSTONE_ROOT");
    let mut bridge = cc::Build::new();
    bridge.file("native/decoder.c").std("c11").warnings(true);
    if let Some(root) = std::env::var_os("VEYRA_CAPSTONE_ROOT") {
        let root = std::path::PathBuf::from(root);
        bridge
            .include(root.join("include/capstone"))
            .compile("rea_decode");
        println!(
            "cargo:rustc-link-search=native={}",
            root.join("lib").display()
        );
        println!("cargo:rustc-link-lib=static=capstone");
    } else {
        let lib = pkg_config::Config::new()
            .range_version("5".."6")
            .cargo_metadata(false)
            .probe("capstone")
            .expect("install Capstone 5 with pkg-config, or set VEYRA_CAPSTONE_ROOT to its static install prefix");
        bridge.includes(lib.include_paths).compile("rea_decode");
        for path in lib.link_paths {
            println!("cargo:rustc-link-search=native={}", path.display());
        }
        for library in lib.libs {
            println!("cargo:rustc-link-lib={library}");
        }
    }
}
