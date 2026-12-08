use std::env;
use std::path::PathBuf;

#[path = "../tools/release/build_gate.rs"]
mod release_gate;
mod owned_provider;

const PROVIDER_REVISION: &str = "9c0e2c3d9b4a4ba34906f49a611514e32a2a422b";

fn main() {
    let crate_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    release_gate::admit_annex_source(&crate_root.join("../../.."));
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    let provider_source = owned_provider::materialize(&crate_root, &out_dir)
        .expect("the admitted offline BoringSSL source must match its immutable pin");
    let provider = provider_source.path();
    if !provider.join("CMakeLists.txt").is_file()
        || !provider.join("include/openssl/prefix_symbols.h").is_file()
    {
        panic!("the admitted pinned BoringSSL source dependency must be materialized");
    }
    println!("cargo:rerun-if-changed=native");
    println!("cargo:rerun-if-changed=vendor/boringssl-source");
    println!("cargo:rerun-if-changed=owned_provider.rs");
    println!("cargo:rerun-if-changed=../tools/release/build_gate.rs");
    println!("cargo:rerun-if-env-changed=CXXSTDLIB");
    let target = env::var("TARGET").expect("Cargo TARGET");
    let static_crt = env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default()
        .split(',').any(|feature| feature == "crt-static");
    let mut build = cmake::Config::new(crate_root.join("native"));
    build.generator("Ninja")
        .profile("Release")
        .static_crt(static_crt)
        .define("BUILD_TESTING", "OFF")
        .define("BUILD_SHARED_LIBS", "OFF")
        .define("BORINGSSL_PREFIX", "ki_rtc_bssl_9c0e2c3d")
        .define("KI_RTC_BORINGSSL_SOURCE", provider)
        .define("CMAKE_POSITION_INDEPENDENT_CODE", "ON")
        .build_target("ki_rtc_dtls_native")
        .build_arg("-j2");
    let output = build.build();
    println!("cargo:rustc-link-search=native={}", output.join("build/ki-lib").display());
    println!("cargo:rustc-link-lib=static=ki_rtc_dtls_native");
    println!("cargo:rustc-link-lib=static=ki_rtc_bssl_ssl_9c0e2c3d");
    println!("cargo:rustc-link-lib=static=ki_rtc_bssl_crypto_9c0e2c3d");
    if target.contains("windows") {
        println!("cargo:rustc-link-lib=ws2_32");
    }
    if !target.contains("msvc") {
        let runtime = env::var("CXXSTDLIB").unwrap_or_else(|_| {
            if target.contains("apple") || target.contains("freebsd") || target.contains("openbsd") {
                "c++".to_owned()
            } else if target.contains("android") {
                "c++_static".to_owned()
            } else {
                "stdc++".to_owned()
            }
        });
        if runtime.is_empty() || !runtime.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+')) {
            panic!("invalid native C++ runtime selection");
        }
        println!("cargo:rustc-link-lib={runtime}");
    }
    println!("cargo:rustc-env=KI_RTC_BORINGSSL_REVISION={PROVIDER_REVISION}");
}
