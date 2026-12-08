fn main() {
    println!("cargo:rerun-if-env-changed=ANNEX_RELEASE_ROOT_SHA256");
    let root = std::env::var("ANNEX_RELEASE_ROOT_SHA256").unwrap_or_default();
    assert!(root.is_empty() || (root.len()==64 && root.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))),"Invalid independent release root pin");
    println!("cargo:rustc-env=ANNEX_RELEASE_ROOT_SHA256={root}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/macos_installer.m");
        cc::Build::new()
            .file("src/macos_installer.m")
            .flag("-fblocks")
            .flag("-mmacosx-version-min=11.0")
            .compile("annex_installer_client");
        for framework in ["Foundation", "Security"] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    }
    // On Linux, verify that WebKitGTK is new enough for WebRTC support.
    // getDisplayMedia() and getUserMedia() require WebKitGTK >= 2.40.
    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = std::process::Command::new("pkg-config")
            .args(["--modversion", "webkit2gtk-4.1"])
            .output()
        {
            if output.status.success() {
                let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let parts: Vec<u32> = version.split('.').filter_map(|s| s.parse().ok()).collect();
                if parts.len() >= 2 {
                    let (major, minor) = (parts[0], parts[1]);
                    if major < 2 || (major == 2 && minor < 40) {
                        println!(
                            "cargo:warning=WebKitGTK {version} detected. \
                             WebRTC (getUserMedia, getDisplayMedia) requires >= 2.40. \
                             Screen sharing and camera/mic access may not work."
                        );
                    }
                }
            }
        }
    }

    tauri_build::build();
}
