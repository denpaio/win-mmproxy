use embed_manifest::manifest::ExecutionLevel;
use embed_manifest::{embed_manifest, new_manifest};

fn main() {
    // Packet interception needs administrator rights, so Windows asks for them
    // when the program is started by double-click.
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let manifest = new_manifest("WinMmproxy")
            .requested_execution_level(ExecutionLevel::RequireAdministrator);
        embed_manifest(manifest).expect("embedding the application manifest");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
