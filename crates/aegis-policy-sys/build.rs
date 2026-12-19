use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let spark_dir = manifest_dir
        .parent()
        .expect("crates dir")
        .join("aegis-policy-spark");
    let lib_dir = spark_dir.join("lib");

    println!("cargo:rerun-if-changed={}", spark_dir.join("src").display());
    println!(
        "cargo:rerun-if-changed={}",
        spark_dir.join("aegis_policy.gpr").display()
    );

    let dll_name = if cfg!(target_os = "windows") {
        "libaegis_policy.dll"
    } else if cfg!(target_os = "macos") {
        "libaegis_policy.dylib"
    } else {
        "libaegis_policy.so"
    };

    let dll_src = lib_dir.join(dll_name);
    println!("cargo:rerun-if-changed={}", dll_src.display());
    println!("cargo:rustc-link-search=native={}", lib_dir.display());

    if !dll_src.exists() {
        panic!(
            "SPARK policy shared library not found at {}. Build `crates/aegis-policy-spark` with `alr build` first.",
            dll_src.display()
        );
    }

    // Copy the shared library next to test/binary artifacts in target/<profile>/ and target/<profile>/deps/
    // so `cargo test` and workspace binaries can load it without modifying system PATH.
    if let Ok(out_dir) = env::var("OUT_DIR") {
        let out_path = Path::new(&out_dir);
        // OUT_DIR is typically: target/<profile>/build/<pkg>-<hash>/out
        if let Some(profile_dir) = out_path
            .ancestors()
            .nth(3)
        {
            let deps_dir = profile_dir.join("deps");
            for dest_dir in [profile_dir, deps_dir.as_path()] {
                if dest_dir.exists() {
                    let dest = dest_dir.join(dll_name);
                    fs::copy(&dll_src, &dest).unwrap_or_else(|e| {
                        panic!(
                            "Failed to copy {} to {}: {}",
                            dll_src.display(),
                            dest.display(),
                            e
                        )
                    });
                }
            }
        }
    }
}
