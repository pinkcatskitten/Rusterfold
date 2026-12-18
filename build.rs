use embed_manifest::{embed_manifest, manifest::ExecutionLevel, new_manifest};

fn main() {
    // Rusterfold never needs administrator rights: it works on folders you own and
    // registers its menu entries under HKEY_CURRENT_USER. Say so explicitly, so Windows
    // never elevates it and it can never run with more privilege than the person using it.
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let manifest =
            new_manifest("Rusterfold").requested_execution_level(ExecutionLevel::AsInvoker);
        embed_manifest(manifest).expect("failed to embed the Windows manifest");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
