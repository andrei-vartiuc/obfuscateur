//! Copie d'un secret dans le presse-papier Windows, comme le font les gestionnaires de mots de passe :
//! - exclu de l'historique du presse-papier (Win+V) et de la synchro cloud ;
//! - signalé aux gestionnaires de presse-papier tiers comme « à ne pas enregistrer » ;
//! - effacé automatiquement après un délai, s'il n'a pas été remplacé entre-temps.

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use zeroize::Zeroize;

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(owner: *mut c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(format: u32, mem: *mut c_void) -> *mut c_void;
        fn GetClipboardSequenceNumber() -> u32;
        fn RegisterClipboardFormatW(name: *const u16) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
        fn GlobalLock(mem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(mem: *mut c_void) -> i32;
        fn GlobalFree(mem: *mut c_void) -> *mut c_void;
    }

    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn set(format: u32, bytes: &[u8]) -> bool {
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1));
        if mem.is_null() {
            return false;
        }
        let p = GlobalLock(mem) as *mut u8;
        if p.is_null() {
            GlobalFree(mem);
            return false;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
        GlobalUnlock(mem);
        if SetClipboardData(format, mem).is_null() {
            GlobalFree(mem);
            return false;
        }
        true
    }

    fn open() -> bool {
        for _ in 0..10 {
            if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }

    pub fn copy_secret(text: &str) -> Result<u32, String> {
        if !open() {
            return Err("Le presse-papier est occupé par une autre application, réessaie.".into());
        }
        let mut utf16 = wide(text);
        let ok = unsafe {
            EmptyClipboard();
            let mut bytes: Vec<u8> = utf16.iter().flat_map(|c| c.to_le_bytes()).collect();
            let ok = set(CF_UNICODETEXT, &bytes);
            bytes.zeroize();
            let zero = 0u32.to_le_bytes();
            for name in ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"] {
                let f = RegisterClipboardFormatW(wide(name).as_ptr());
                if f != 0 {
                    set(f, &zero);
                }
            }
            CloseClipboard();
            ok
        };
        utf16.zeroize();
        if ok {
            Ok(unsafe { GetClipboardSequenceNumber() })
        } else {
            Err("Impossible de copier dans le presse-papier.".into())
        }
    }

    /// Vide le presse-papier seulement s'il contient encore ce qu'on y a mis.
    pub fn clear_if_unchanged(seq: u32) {
        if unsafe { GetClipboardSequenceNumber() } == seq && open() {
            unsafe {
                EmptyClipboard();
                CloseClipboard();
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn copy_secret(_text: &str) -> Result<u32, String> {
        Err("Copie sécurisée disponible uniquement sous Windows.".into())
    }
    pub fn clear_if_unchanged(_seq: u32) {}
}

pub use imp::{clear_if_unchanged, copy_secret};
