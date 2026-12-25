fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "AegisVault Pro");
        res.set(
            "FileDescription",
            "AegisVault Pro v2 - Pure-Rust Zero-WebView Zero-Knowledge Password Manager",
        );
        res.compile()
            .expect("Failed to compile Windows icon resource");
    }
}
