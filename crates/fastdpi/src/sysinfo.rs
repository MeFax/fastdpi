//! Operating system facts for `fastdpi doctor`.

/// Windows version as reported by the registry.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsVersion {
    /// `Windows 11 Pro` (corrected: the registry says "Windows 10" on 11).
    pub product: String,
    /// `25H2` (empty on old releases).
    pub display: String,
    pub build: u32,
    /// Update build revision.
    pub ubr: u32,
}

impl WindowsVersion {
    /// Windows 11 starts at build 22000.
    pub fn label(&self) -> String {
        let mut out = self.product.clone();
        if !self.display.is_empty() {
            out.push(' ');
            out.push_str(&self.display);
        }
        out.push_str(&format!(" (build {}.{})", self.build, self.ubr));
        out
    }
}

/// Fixes the product name: Windows 11 still reports "Windows 10 …".
#[cfg_attr(not(windows), allow(dead_code))]
pub fn product_name(raw: &str, build: u32) -> String {
    let raw = raw.trim();
    let raw = if raw.is_empty() { "Windows" } else { raw };
    if build >= 22_000 && raw.contains("Windows 10") {
        raw.replacen("Windows 10", "Windows 11", 1)
    } else {
        raw.to_owned()
    }
}

#[cfg(windows)]
pub fn windows_version() -> Option<WindowsVersion> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    const KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    fn read_string(name: &str) -> Option<String> {
        let key = wide(KEY);
        let value = wide(name);
        let mut buf = [0u16; 256];
        let mut size = u32::try_from(std::mem::size_of_val(&buf)).ok()?;
        // SAFETY: valid NUL-terminated key/value names; `buf` is writable
        // for `size` bytes and `size` is updated with the bytes written.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc != 0 {
            return None;
        }
        let len = (size as usize / 2).min(buf.len());
        let text = String::from_utf16_lossy(&buf[..len]);
        Some(text.trim_end_matches('\0').to_owned())
    }

    fn read_dword(name: &str) -> Option<u32> {
        let key = wide(KEY);
        let value = wide(name);
        let mut data: u32 = 0;
        let mut size = 4u32;
        // SAFETY: as above; `data` is a writable 4-byte buffer.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&mut data as *mut u32).cast(),
                &mut size,
            )
        };
        (rc == 0).then_some(data)
    }

    let build: u32 = read_string("CurrentBuildNumber")
        .or_else(|| read_string("CurrentBuild"))?
        .trim()
        .parse()
        .ok()?;
    Some(WindowsVersion {
        product: product_name(&read_string("ProductName").unwrap_or_default(), build),
        display: read_string("DisplayVersion").unwrap_or_default(),
        build,
        ubr: read_dword("UBR").unwrap_or(0),
    })
}

#[cfg(not(windows))]
pub fn windows_version() -> Option<WindowsVersion> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_names() {
        assert_eq!(product_name("Windows 10 Pro", 26_200), "Windows 11 Pro");
        assert_eq!(product_name("Windows 10 Pro", 19_045), "Windows 10 Pro");
        assert_eq!(product_name("", 7601), "Windows");
        let v = WindowsVersion {
            product: "Windows 11 Pro".into(),
            display: "25H2".into(),
            build: 26_200,
            ubr: 7171,
        };
        assert_eq!(v.label(), "Windows 11 Pro 25H2 (build 26200.7171)");
    }

    #[cfg(windows)]
    #[test]
    fn reads_this_machine() {
        let v = windows_version().expect("registry readable");
        assert!(v.build > 7000);
        assert!(v.product.starts_with("Windows"));
    }
}
