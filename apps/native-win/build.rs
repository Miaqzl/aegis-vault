fn main() {
    println!("cargo:rerun-if-changed=../tauri-app/src-tauri/icons/icon.ico");
    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("../tauri-app/src-tauri/icons/icon.ico");
        res.set("ProductName", "AegisVault");
        res.set("FileDescription", "AegisVault Zero-Knowledge Hardened Password Manager");
        res.compile().expect("Failed to compile Windows icon resource");
    }
}
