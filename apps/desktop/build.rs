fn main() {
    slint_build::compile("ui/app.slint").expect("failed to compile Slint UI");

    #[cfg(windows)]
    embed_windows_resources();
}

#[cfg(windows)]
fn embed_windows_resources() {
    if std::env::var_os("CARGO_CFG_TARGET_OS").as_deref() != Some(std::ffi::OsStr::new("windows")) {
        return;
    }

    let icon_path = "assets/icons/terbax.ico";
    println!("cargo:rerun-if-changed={icon_path}");

    let mut res = winresource::WindowsResource::new();
    res.set_icon(icon_path)
        .set("ProductName", "Terbax")
        .set("FileDescription", "Terbax — Lightweight cross-platform SSH client")
        .set("OriginalFilename", "terbax.exe")
        .set("InternalName", "terbax")
        .set("CompanyName", "baxtiyorov.dev")
        .set("LegalCopyright", "Copyright (c) 2026 baxtiyorov.dev");

    res.compile()
        .expect("failed to compile Windows icon and version resources");
}
