use std::path::PathBuf;

fn main() {
    // `android-activity` compiles C++ glue code against the NDK's libc++. Rust does not
    // link a C++ runtime by itself, so without this `libterbax_mobile.so` fails to load
    // on device with `cannot locate symbol "_ZNSt6__ndk1..."` and the app crashes at
    // launch. `libc++_shared.so` must be packaged next to it in the APK
    // (see `android/copy_libcxx.sh`).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rustc-link-lib=dylib=c++_shared");
    }

    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR should be set"),
    );
    let desktop_ui = manifest_dir.join("../desktop/ui");

    let config = slint_build::CompilerConfiguration::new()
        .with_include_paths(vec![manifest_dir.join("ui"), desktop_ui]);

    slint_build::compile_with_config("ui/mobile_app.slint", config)
        .expect("failed to compile mobile Slint UI");
}
