//! Build script: embed the procedural application icon and Windows DPI manifest into the executables.

#[path = "build_support/catalog.rs"]
mod catalog;

fn main() {
    catalog::build();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
        && std::env::var_os("CARGO_FEATURE_MACOS_PROTECTED_CAPTURE").is_some()
    {
        build_capture();
    }

    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/app.manifest");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if !std::path::Path::new("assets/icon.ico").exists() {
        println!(
            "cargo:warning=assets/icon.ico missing - run `cargo run --example gen_icon` to generate it"
        );
        return;
    }

    let mut res = winres::WindowsResource::new();
    res.set_icon("assets/icon.ico");
    res.set_manifest_file("assets/app.manifest");
    if let Err(e) = res.compile() {
        println!("cargo:warning=resource compilation failed ({e}); icon/manifest not embedded");
    }
}

fn build_capture() {
    use std::process::Command;
    let source = "src/app/macos_capture/bridge.m";
    let out = std::env::var("OUT_DIR").unwrap();
    let obj = format!("{out}/capture.o");
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        _ => panic!("Unsupported macOS capture architecture"),
    };
    println!("cargo:rerun-if-changed={source}");
    println!("cargo:rerun-if-changed=src/app/macos_capture/frame_plan.h");
    let mut clang = Command::new("xcrun");
    clang.args(["clang", "-arch", arch, "-fobjc-arc", "-O2"]);
    if std::env::var("PROFILE").as_deref() == Ok("debug") {
        clang.arg("-DRP_ALLOW_TEST_FAILURE");
    }
    let status = clang
        .args(["-c", source, "-o", &obj])
        .status()
        .expect("macOS capture requires Xcode command line tools");
    assert!(status.success(), "Failed to compile capture bridge");
    let archive = format!("{out}/librp_capture.a");
    let status = Command::new("xcrun")
        .args(["libtool", "-static", "-o", &archive, &obj])
        .status()
        .expect("Failed to run libtool");
    assert!(status.success(), "Failed to archive capture bridge");
    println!("cargo:rustc-link-search=native={out}");
    println!("cargo:rustc-link-lib=static=rp_capture");
    for framework in [
        "AppKit",
        "QuartzCore",
        "AVFoundation",
        "CoreVideo",
        "CoreMedia",
        "OpenGL",
        "Foundation",
        "CoreGraphics",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
