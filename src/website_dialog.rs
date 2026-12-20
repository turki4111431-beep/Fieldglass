use anyhow::{Context, Result};
use std::ffi::c_void;
use url::Url;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::*,
};

struct Form {
    initial: String,
    result: Option<Url>,
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

unsafe extern "system" fn dialog(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> isize {
    // The dialog is modal. The caller retains this Form until DialogBoxParamW returns.
    unsafe {
        match msg {
            WM_INITDIALOG => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, l);
                let form = &*(l as *const Form);
                SendDlgItemMessageW(hwnd, 101, 0x00C5, 2048, 0); // EM_SETLIMITTEXT
                SetDlgItemTextW(hwnd, 101, wide(&form.initial).as_ptr());
                1
            }
            WM_COMMAND if w & 0xffff == IDOK as usize => {
                let mut input = [0u16; 2049];
                let n = GetDlgItemTextW(hwnd, 101, input.as_mut_ptr(), input.len() as i32);
                let s = String::from_utf16_lossy(&input[..n as usize]);
                match crate::website::page_url(&s) {
                    Ok(u) => {
                        let form = &mut *(GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Form);
                        form.result = Some(u);
                        EndDialog(hwnd, IDOK as isize);
                    }
                    Err(e) => {
                        SetDlgItemTextW(hwnd, 102, wide(&e.to_string()).as_ptr());
                    }
                }
                1
            }
            WM_COMMAND if w & 0xffff == IDCANCEL as usize => {
                EndDialog(hwnd, IDCANCEL as isize);
                1
            }
            WM_CLOSE => {
                EndDialog(hwnd, IDCANCEL as isize);
                1
            }
            _ => 0,
        }
    }
}
pub fn approved_url(parent: isize, initial: String) -> Result<Option<Url>> {
    let mut form = Form {
        initial,
        result: None,
    };
    let res = unsafe {
        DialogBoxParamW(
            GetModuleHandleW(std::ptr::null()),
            201usize as *const u16,
            parent as *mut c_void,
            Some(dialog),
            (&mut form as *mut Form) as isize,
        )
    };
    if res == -1 {
        return Err(std::io::Error::last_os_error())
            .context("Unable to open the website URL dialog");
    }
    Ok(form.result)
}
