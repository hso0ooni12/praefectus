use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
        && std::env::var("CARGO_FEATURE_SCREENCAPTUREKIT").is_ok()
    {
        println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
        println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift-5.0");
    }
    if matches!(
        env::var("CARGO_CFG_TARGET_OS").as_deref(),
        Ok("ios" | "visionos")
    ) && env::var_os("CARGO_FEATURE_IPHONE").is_some()
    {
        build_video();
    }
}

fn build_video() {
    println!("cargo:rerun-if-changed=src/iphone/video.m");
    println!("cargo:rerun-if-env-changed=IPHONEOS_DEPLOYMENT_TARGET");
    println!("cargo:rerun-if-env-changed=XROS_DEPLOYMENT_TARGET");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let (sdk, arch, suffix, minimum) = match env::var("TARGET").unwrap().as_str() {
        "aarch64-apple-ios" => ("iphoneos", "arm64", "", "11.0"),
        "aarch64-apple-ios-sim" => ("iphonesimulator", "arm64", "-simulator", "14.0"),
        "x86_64-apple-ios" => ("iphonesimulator", "x86_64", "-simulator", "11.0"),
        "aarch64-apple-visionos" => ("xros", "arm64", "", "1.0"),
        "aarch64-apple-visionos-sim" => ("xrsimulator", "arm64", "-simulator", "1.0"),
        target => panic!("unsupported video target: {target}"),
    };
    let (os, deployment) = if matches!(sdk, "xros" | "xrsimulator") {
        ("xros", "XROS_DEPLOYMENT_TARGET")
    } else {
        ("ios", "IPHONEOS_DEPLOYMENT_TARGET")
    };
    let version = env::var(deployment).unwrap_or_else(|_| minimum.into());
    let target = format!("{arch}-apple-{os}{version}{suffix}");
    let run = |args: &[&str], files: &[&str]| {
        let status = Command::new("xcrun")
            .args(["--sdk", sdk])
            .args(args)
            .args(files.iter().map(|f| out.join(f)))
            .status()
            .expect("run xcrun");
        assert!(status.success(), "{} failed", args[0]);
    };
    let flags = [
        "clang",
        "-target",
        &target,
        "-fobjc-arc",
        "-O2",
        "-c",
        "src/iphone/video.m",
        "-o",
    ];
    run(&flags, &["video.o"]);
    run(&["ar", "rcs"], &["libpfvideo.a", "video.o"]);
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=pfvideo");
    println!("cargo:rustc-link-lib=objc");
    for framework in [
        "Foundation",
        "CoreFoundation",
        "CoreMedia",
        "CoreVideo",
        "VideoToolbox",
        "CoreImage",
        "CoreGraphics",
        "ImageIO",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
