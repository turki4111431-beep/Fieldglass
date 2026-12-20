use anyhow::{Context, Result};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};

pub fn transform(input: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    let data = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into()?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut result = CRYPT_INTEGER_BLOB::default();
    // DPAPI allocates the result for this user. Copy it before returning ownership to Windows.
    unsafe {
        let ok = if encrypt {
            CryptProtectData(
                &data,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut result,
            )
        } else {
            CryptUnprotectData(
                &data,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut result,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("Windows data protection failed");
        }
        let bytes = std::slice::from_raw_parts(result.pbData, result.cbData as usize).to_vec();
        LocalFree(result.pbData.cast());
        Ok(bytes)
    }
}
pub fn seal<T: serde::Serialize>(v: &T) -> Result<Vec<u8>> {
    transform(&serde_json::to_vec(v)?, true)
}
pub fn open<T: serde::de::DeserializeOwned>(v: Vec<u8>) -> Result<T> {
    Ok(serde_json::from_slice(&transform(&v, false)?)?)
}
