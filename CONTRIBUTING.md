# Contributing to `whyslow`

Thank you for considering contributing to **whyslow**! The project is intentionally modular so you can add a new diagnostic rule, telemetry collector, or output format without touching the eBPF kernel code.

## Local Development Setup

### Fast path (userspace rules, collectors, HTML/Markdown/JSON reports)
You only need stable Rust (`rustc >= 1.80`):
```bash
cargo test
cargo run -- -d 3s --no-ebpf
```
If no prebuilt eBPF ELF is present, `build.rs` automatically compiles a fallback stub so `cargo test` always works out of the box.

### Full eBPF build (kernel probes + static musl binary)
```bash
rustup toolchain install nightly --component rust-src
rustup target add x86_64-unknown-linux-musl
# Install bpf-linker from https://github.com/aya-rs/bpf-linker/releases

# 1. Compile kernel-space eBPF probes
cd whyslow-ebpf
RUSTUP_TOOLCHAIN=nightly cargo build --target bpfel-unknown-none -Z build-std=core --release
cd ..

# 2. Build static userspace binary (automatically embeds the eBPF ELF)
cargo build --release --target x86_64-unknown-linux-musl
```

## How to Add a New Diagnostic Rule

1. Create a new file in `whyslow/src/rules/<your_rule>.rs`.
2. Implement the `DiagnosticRule` trait:
   ```rust
   pub trait DiagnosticRule {
       fn id(&self) -> &'static str;
       fn evaluate(&self, snap: &TelemetrySnapshot) -> Vec<Finding>;
   }
   ```
3. Register it in `RuleEngine::default_rules()` inside `whyslow/src/rules/mod.rs`.
4. Add unit tests using synthetic `TelemetrySnapshot` structs so your rule is verified in CI without needing root.

## Pull Request Expectations

- Run `cargo fmt --check`, `cargo clippy --all-targets`, and `cargo test`.
- Keep PRs focused on a single logical change and link related issues (`Closes #...`).
- Preserve zero-overhead kernel aggregation (never stream high-frequency tracepoint events per-packet to userspace).
