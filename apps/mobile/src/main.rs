//! Binary entrypoint for Terbax Mobile.
//!
//! - On **Android**: Android loads the `cdylib` (`android_main` in `android_bridge.rs`)
//!   directly; this `main()` is unused on Android.
//! - On **Desktop** (Linux / macOS / Windows): launches a 390×844 mobile UI preview
//!   window backed by local sandboxed storage for rapid development & visual testing.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "android")]
    {
        // Android launches through `android_main` exported by the cdylib target.
        Ok(())
    }

    #[cfg(not(target_os = "android"))]
    {
        use platform::{
            DesktopClipboard, DesktopPlatformPaths, UnsupportedDocumentPicker,
            UnsupportedShareService,
        };
        use std::sync::Arc;
        use terbax_mobile::device::PreviewDevice;
        use terbax_mobile::{MobilePlatformBundle, run_mobile_app};

        let platform_context = DesktopPlatformPaths.resolve_context("terbax-mobile-preview")?;
        let bundle = MobilePlatformBundle {
            platform_context,
            clipboard: Arc::new(DesktopClipboard),
            document_picker: Arc::new(UnsupportedDocumentPicker),
            share_service: Arc::new(UnsupportedShareService),
            device: Arc::new(PreviewDevice),
        };
        run_mobile_app(bundle)
    }
}
