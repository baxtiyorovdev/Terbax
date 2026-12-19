use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR should be set"),
    );
    let desktop_ui = manifest_dir.join("../desktop/ui");

    let config = slint_build::CompilerConfiguration::new()
        .with_include_paths(vec![manifest_dir.join("ui"), desktop_ui]);

    slint_build::compile_with_config("ui/mobile_app.slint", config)
        .expect("failed to compile mobile Slint UI");
}
