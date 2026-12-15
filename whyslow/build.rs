use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=WHYSLOW_EBPF_BIN");
    println!(
        "cargo:rerun-if-changed=../whyslow-ebpf/target/bpfel-unknown-none/release/whyslow-ebpf"
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let dest = out_dir.join("whyslow-ebpf.elf");

    let candidate = env::var("WHYSLOW_EBPF_BIN")
        .map(PathBuf::from)
        .ok()
        .filter(|p| p.exists())
        .or_else(|| {
            let p = PathBuf::from("../whyslow-ebpf/target/bpfel-unknown-none/release/whyslow-ebpf");
            if p.exists() {
                Some(p)
            } else {
                None
            }
        });

    if let Some(src) = candidate {
        fs::copy(&src, &dest).expect("failed to copy compiled eBPF ELF");
        println!(
            "cargo:warning=Embedding eBPF bytecode from {}",
            src.display()
        );
    } else {
        // Empty stub so contributors can run `cargo test` without bpf-linker/nightly.
        fs::write(&dest, []).expect("failed to write empty eBPF stub");
        println!(
            "cargo:warning=No prebuilt whyslow-ebpf ELF found; building in /proc+PSI+cgroup fallback mode"
        );
    }
}
