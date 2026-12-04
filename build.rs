fn main() {
    println!("cargo:rerun-if-changed=native/decoder.c");
    println!("cargo:rerun-if-changed=native/bridge.h");
    let lib = pkg_config::Config::new()
        .range_version("5".."6")
        .cargo_metadata(false)
        .probe("capstone")
        .expect("install pkg-config and the Capstone 5 development package");
    cc::Build::new()
        .file("native/decoder.c")
        .includes(lib.include_paths)
        .std("c11")
        .warnings(true)
        .compile("rea_decode");
    for path in lib.link_paths {
        println!("cargo:rustc-link-search=native={}", path.display());
    }
    for library in lib.libs {
        println!("cargo:rustc-link-lib={library}");
    }
}
