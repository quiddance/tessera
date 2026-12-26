fn main() {
    println!("cargo::rustc-check-cfg=cfg(tessera_service_only)");
    println!("cargo::rerun-if-env-changed=TESSERA_SERVICE_ONLY");
    if let Some(mode) = std::env::var_os("TESSERA_SERVICE_ONLY") {
        assert!(mode == "1" && cfg!(feature = "native"));
        assert!(
            std::env::var_os("CARGO_FEATURE_PAIRING_PREVIEW").is_none()
                && std::env::var_os("CARGO_FEATURE_SYNC_PREVIEW").is_none()
                && std::env::var_os("CARGO_FEATURE_HOST_COMMANDS").is_none(),
            "incompatible service features"
        );
        println!("cargo::rustc-cfg=tessera_service_only");
    }
    println!("cargo::rustc-check-cfg=cfg(tessera_platform)");
    println!("cargo::rustc-check-cfg=cfg(tessera_local_tls)");
    println!("cargo::rerun-if-env-changed=TESSERA_DEV_CA");
    println!("cargo::rerun-if-env-changed=TESSERA_PROVIDER");
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=TESSERA_DEV_PAIR_LAB");
    if let Some(flag) = std::env::var_os("TESSERA_DEV_PAIR_LAB") {
        assert!(
            flag == "1"
                && std::env::var_os("TESSERA_DEV_CA").is_some()
                && std::env::var_os("CARGO_FEATURE_PAIRING_PREVIEW").is_some(),
            "Use the isolated pairing lab only with development TLS and preview enrollment"
        );
    }
    println!("cargo::rerun-if-env-changed=TESSERA_DEV_PORT");
    if let Ok(port) = std::env::var("TESSERA_DEV_PORT") {
        assert!(
            port.parse::<u16>().is_ok_and(|v| v != 0)
                && std::env::var_os("TESSERA_DEV_CA").is_some()
                && std::env::var_os("TESSERA_DEV_PAIR_LAB").is_none(),
            "Development ports require isolated loopback TLS"
        );
    }
    if let Some(ca) = std::env::var_os("TESSERA_DEV_CA") {
        assert_eq!(
            std::env::var("TESSERA_PROVIDER").as_deref(),
            Ok("https://identity.localhost"),
            "TESSERA_DEV_CA is only valid for the loopback development provider"
        );
        let path = std::path::PathBuf::from(ca);
        assert!(path.is_absolute(), "Use an absolute public CA path");
        let pem = std::fs::read_to_string(&path).expect("Read public development CA");
        assert!(
            pem.len() < 16384
                && pem.trim().starts_with("-----BEGIN CERTIFICATE-----")
                && pem.trim().ends_with("-----END CERTIFICATE-----")
                && pem.matches("-----BEGIN").count() == 1
                && pem.matches("-----END").count() == 1,
            "Expected exactly one public PEM certificate"
        );
        let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
        std::fs::write(out.join("loopback-ca.pem"), pem).unwrap();
        println!("cargo::rerun-if-changed={}", path.display());
        println!("cargo::rustc-cfg=tessera_local_tls");
    }
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    if os == "linux" {
        // Keep the SDK relocatable even when the host linker passes a full path.
        println!("cargo::rustc-cdylib-link-arg=-Wl,-soname,libtessera.so");
    }
    #[cfg(feature = "mobile-credentials")]
    if matches!(os.as_str(), "android" | "ios")
        && std::env::var_os("CARGO_FEATURE_NATIVE").is_some()
    {
        let file = format!("native/{os}/keys.c");
        println!("cargo::rerun-if-changed={file}");
        cc::Build::new().file(file).compile("tessera_mobile");
        if os == "ios" {
            println!("cargo::rustc-link-lib=framework=Security");
            println!("cargo::rustc-link-lib=framework=CoreFoundation");
        }
        println!("cargo::rustc-cfg=tessera_platform");
    }
    let credentials = std::env::var_os("CARGO_FEATURE_DESKTOP_CREDENTIALS").is_some();
    if os == "macos" || (credentials && matches!(os.as_str(), "windows" | "linux")) {
        println!("cargo::rustc-cfg=tessera_platform");
    }
}
