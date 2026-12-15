# Keep JNI entrypoints and NativeActivity callbacks referenced from Rust `libterbax_mobile.so`
-keep class dev.terbax.mobile.** { *; }

-keep class dev.terbax.mobile.MainActivity {
    public java.lang.String readClipboardText();
    public void writeClipboardText(java.lang.String);
    public byte[] openDocumentBlocking(java.lang.String);
    public java.lang.String lastPickedDisplayName();
    public boolean saveDocumentBlocking(java.lang.String, java.lang.String, byte[]);
    public void shareFileBytes(java.lang.String, java.lang.String, java.lang.String, byte[]);
}

-keep class dev.terbax.mobile.TerbaxBridge {
    native <methods>;
}
