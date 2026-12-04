//! Link options for the `fastdpi` executable.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    // The engine runs this executable with administrator rights (and the
    // service as SYSTEM). Resolve its DLL imports from System32 only, never
    // from the folder it was started from, where any program running as the
    // user could plant one (Windows 10 1607 and later honour the flag).
    let windows = std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|env| env == "msvc");
    if windows && msvc {
        // LOAD_LIBRARY_SEARCH_SYSTEM32
        println!("cargo::rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
}
