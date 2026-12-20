use crate::{
    model::{Analysis, Coverage},
    profile::{Profile, ScanOptions, checkpoint},
};
use anyhow::{Result, ensure};
use serde_json::{Map, Value};
use std::{
    io::{BufRead, Read},
    sync::atomic::AtomicBool,
};
use struson::reader::{JsonReader, JsonStreamReader, ValueType};

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Entry,
    Request,
    Response,
    Content,
    RequestHeaders,
    ResponseHeaders,
    Header,
    Scalar,
    Body,
}
impl Field {
    fn child(self, key: &str) -> Option<Self> {
        use Field::*;
        Some(match (self, key) {
            (Entry, "request") => Request,
            (Entry, "response") => Response,
            (Request, "url" | "method")
            | (Response, "status" | "redirectURL")
            | (Content, "mimeType" | "encoding" | "size")
            | (Header, "name" | "value") => Scalar,
            (Request, "headers") => RequestHeaders,
            (Response, "headers") => ResponseHeaders,
            (Response, "content") => Content,
            (Content, "text") => Body,
            _ => return None,
        })
    }
}
fn project(
    r: &mut impl JsonReader,
    f: Field,
    opts: &ScanOptions,
    stop: &AtomicBool,
) -> Result<Value> {
    use Field::*;
    let ty = r.peek()?;
    match (ty, f) {
        (ValueType::Object, Entry | Request | Response | Content | Header) => {
            r.begin_object()?;
            let mut map = Map::new();
            while r.has_next()? {
                let name = r.next_name()?;
                if let Some(child) = f.child(name) {
                    let key = name.to_owned();
                    let val = project(r, child, opts, stop)?;
                    if map.contains_key(&key) {
                        map.insert(key, Value::Null);
                    } else {
                        map.insert(key, val);
                    }
                } else {
                    r.skip_value()?;
                }
            }
            r.end_object()?;
            Ok(map.into())
        }
        (ValueType::Array, RequestHeaders | ResponseHeaders) => {
            r.begin_array()?;
            let mut headers = Vec::new();
            let mut bytes = 0;
            let mut valid = true;
            while r.has_next()? {
                let h = project(r, Header, opts, stop)?;
                let Some((k, v)) = h["name"]
                    .as_str()
                    .zip(h["value"].as_str())
                    .filter(|(k, v)| crate::imports::valid_header(k, v))
                else {
                    valid = false;
                    continue;
                };
                let k = k.to_ascii_lowercase();
                let value = if f == RequestHeaders {
                    match k.as_str() {
                        "authorization" | "cookie" if !v.is_empty() => "present",
                        "content-type" | "origin" => v,
                        _ if crate::representation::preserve_request_header(&k) => v,
                        _ => continue,
                    }
                } else if crate::imports::used_header(&k) {
                    v
                } else {
                    continue;
                };
                bytes += k.len() + value.len();
                if bytes <= 1024 * 1024 && headers.len() < 4096 {
                    headers.push(serde_json::json!({"name":k,"value":value}));
                } else {
                    valid = false;
                }
            }
            r.end_array()?;
            Ok(if valid { headers.into() } else { Value::Null })
        }
        (ValueType::String, Scalar | Body) => {
            // Standard and preflight keep zero body bytes, but still distinguish
            // a genuinely empty string from present content.
            let metadata_only = f == Body && opts.profile == Profile::Standard;
            let limit = if metadata_only {
                0
            } else if f == Body {
                opts.body_mib as usize * 1024 * 1024
            } else {
                1024 * 1024
            };
            let mut reader = r.next_string_reader()?;
            let mut data = Vec::new();
            let mut block = [0; 16384];
            let mut oversized = false;
            loop {
                checkpoint(stop)?;
                let n = reader.read(&mut block)?;
                if n == 0 {
                    break;
                }
                if !oversized && data.len() + n <= limit {
                    data.extend_from_slice(&block[..n]);
                } else {
                    oversized = true;
                }
            }
            if oversized {
                Ok(if f == Body {
                    Value::Bool(metadata_only)
                } else {
                    Value::Null
                })
            } else {
                Ok(String::from_utf8(data)?.into())
            }
        }
        (ValueType::Number, Scalar) => Ok(r
            .next_number::<u64>()?
            .ok()
            .map(Value::from)
            .unwrap_or_default()),
        _ => {
            r.skip_value()?;
            Ok(Value::Null)
        }
    }
}
type SavePrefix<'a> = dyn FnMut(&Analysis) -> Result<()> + 'a;

struct Progress<'a> {
    a: Analysis,
    opts: &'a ScanOptions,
    stop: &'a AtomicBool,
    replay: u64,
    next_save: u64,
    last_saved: u64,
    save: Option<&'a mut SavePrefix<'a>>,
    save_error: Option<anyhow::Error>,
    preflight_only: bool,
}
impl Progress<'_> {
    fn entry(&mut self, reader: &mut impl JsonReader) -> Result<()> {
        checkpoint(self.stop)?;
        if self.replay > 0 {
            reader.skip_value()?;
            self.replay -= 1;
            return Ok(());
        }
        let entry = project(reader, Field::Entry, self.opts, self.stop)?;
        if self.preflight_only {
            let coverage = self.a.coverage.as_mut().unwrap();
            coverage.imported += 1;
            coverage
                .preflight
                .get_or_insert_with(Default::default)
                .observe(&entry, self.opts);
            return Ok(());
        }
        crate::imports::entry_with(&entry, &mut self.a, self.opts, self.stop);
        let count = self.a.coverage.as_ref().unwrap().imported;
        if count >= self.next_save && !self.stop.load(std::sync::atomic::Ordering::Relaxed) {
            if let Some(save) = self.save.as_mut()
                && let Err(error) = save(&self.a)
            {
                self.save_error = Some(error);
                anyhow::bail!("Could not persist the capture checkpoint");
            }
            self.last_saved = count;
            self.next_save = count.saturating_mul(2).min(count.saturating_add(16384));
        }
        Ok(())
    }
}

fn container(r: &mut impl JsonReader, key: &str, progress: &mut Progress<'_>) -> Result<()> {
    r.begin_object()?;
    let mut seen = false;
    while r.has_next()? {
        if r.next_name()? != key {
            r.skip_value()?;
            continue;
        }
        ensure!(!seen, "duplicate container");
        seen = true;
        if key == "log" {
            container(r, "entries", progress)?;
        } else {
            r.begin_array()?;
            while r.has_next()? {
                progress.entry(r)?;
            }
            r.end_array()?;
        }
    }
    r.end_object()?;
    ensure!(seen, "missing container");
    Ok(())
}

pub(crate) fn preflight(
    mut input: impl BufRead,
    opts: &ScanOptions,
) -> (crate::quality::Preflight, bool) {
    let mut opts = opts.clone();
    opts.profile = Profile::Standard;
    let stop = AtomicBool::new(false);
    let mut p = Progress {
        a: Analysis {
            coverage: Some(Coverage::default()),
            ..Default::default()
        },
        opts: &opts,
        stop: &stop,
        replay: 0,
        next_save: 0,
        last_saved: 0,
        save: None,
        save_error: None,
        preflight_only: true,
    };
    if input
        .fill_buf()
        .is_ok_and(|b| b.starts_with(&[0xef, 0xbb, 0xbf]))
    {
        input.consume(3);
    }
    let mut reader = JsonStreamReader::new(input);
    let indexed = container(&mut reader, "log", &mut p).is_ok()
        && reader.consume_trailing_whitespace().is_ok();
    (p.a.coverage.unwrap().preflight.unwrap_or_default(), indexed)
}

pub fn read_with(input: impl BufRead, opts: &ScanOptions, stop: &AtomicBool) -> Analysis {
    read_incremental(input, opts, stop, None, None)
        .expect("an in-memory scan does not persist checkpoints")
}

pub(crate) fn read_incremental<'a>(
    mut input: impl BufRead,
    opts: &'a ScanOptions,
    stop: &'a AtomicBool,
    previous: Option<Analysis>,
    save: Option<&'a mut SavePrefix<'a>>,
) -> Result<Analysis> {
    let a = previous.unwrap_or_else(|| Analysis {
        coverage: Some(Coverage::default()),
        ..Default::default()
    });
    let starting = a.coverage.as_ref().unwrap().imported;
    let mut progress = Progress {
        a,
        opts,
        stop,
        replay: starting,
        next_save: starting.saturating_add(1024),
        last_saved: starting,
        save,
        save_error: None,
        preflight_only: false,
    };
    if input
        .fill_buf()
        .is_ok_and(|b| b.starts_with(&[0xef, 0xbb, 0xbf]))
    {
        input.consume(3);
    }
    let mut reader = JsonStreamReader::new(input);
    let result = container(&mut reader, "log", &mut progress);
    if let Some(error) = progress.save_error {
        return Err(error);
    }
    let pos = reader.current_position(false).data_pos;
    let mut a = progress.a;
    let coverage = a.coverage.as_mut().unwrap();
    if stop.load(std::sync::atomic::Ordering::Relaxed) {
        // Only persist completed entries. A decoder can observe cancellation
        // after metadata; omit that in-progress row by retaining the last
        // periodic checkpoint when the final entry was interrupted.
        let interrupted = coverage.bodies.contains_key("Analysis interrupted");
        if !interrupted
            && coverage.imported > progress.last_saved
            && let Some(save) = progress.save.as_mut()
        {
            save(&a)?;
        }
        return Ok(a);
    }
    ensure!(
        progress.replay == 0,
        "Capture checkpoint exceeded the available entry prefix"
    );
    if result.is_ok() && reader.consume_trailing_whitespace().is_ok() {
        coverage.enumerated = true;
    } else {
        a.incomplete = true;
        a.notes.insert(format!("HAR import stopped near byte {}. Invalid JSON, encoding, or HAR structure. Counts cover fully read entries.",pos.unwrap_or(0)));
    }
    a.response_representations.clear();
    Ok(a)
}
pub(crate) fn fingerprint(
    file: &mut std::fs::File,
    stop: &AtomicBool,
) -> std::io::Result<(String, Option<u64>)> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut buf = vec![0; 64 * 1024 + 3];
    let mut digest = Sha256::new();
    let mut total = 0u64;
    let mut carry = 0usize;
    let mut invalid = None;
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(std::io::Error::other(
                "Analysis cancelled before saving a run",
            ));
        }
        let n = file.read(&mut buf[carry..])?;
        if n == 0 {
            if carry > 0 {
                invalid.get_or_insert(total - carry as u64);
            }
            break;
        }
        digest.update(&buf[carry..carry + n]);
        let end = carry + n;
        if invalid.is_none() {
            match std::str::from_utf8(&buf[..end]) {
                Ok(_) => carry = 0,
                Err(e) if e.error_len().is_none() => {
                    let start = e.valid_up_to();
                    buf.copy_within(start..end, 0);
                    carry = end - start;
                }
                Err(e) => {
                    invalid = Some(total - carry as u64 + e.valid_up_to() as u64);
                    carry = 0;
                }
            }
        }
        total += n as u64;
    }
    Ok((format!("{:x}", digest.finalize()), invalid))
}

#[cfg(test)]
mod resume_tests {
    use super::*;
    use std::{io::Cursor, sync::atomic::Ordering};

    #[test]
    fn interrupted_capture_resumes_after_the_latest_saved_prefix() {
        let entries=(0..1100).map(|n|serde_json::json!({"request":{"method":"GET","url":format!("https://example.invalid/route/{n}")},
            "response":{"status":200,"headers":[],"content":{"text":"{}","mimeType":"application/json"}}})).collect::<Vec<_>>();
        let data = serde_json::to_vec(&serde_json::json!({"log":{"entries":entries}})).unwrap();
        let stop = AtomicBool::new(false);
        let opts = ScanOptions {
            profile: Profile::MaximumQuality,
            ..Default::default()
        };
        let mut saved = None;
        let mut persist = |a: &Analysis| {
            saved = Some(a.clone());
            stop.store(true, Ordering::Relaxed);
            Ok(())
        };
        let result =
            read_incremental(Cursor::new(&data), &opts, &stop, None, Some(&mut persist)).unwrap();
        assert_eq!(result.coverage.unwrap().imported, 1024);
        let saved = saved.unwrap();
        let stopped = saved.coverage.as_ref().unwrap().imported;
        assert_eq!(stopped, 1024);
        stop.store(false, Ordering::Relaxed);
        let resumed =
            read_incremental(Cursor::new(&data), &opts, &stop, Some(saved), None).unwrap();
        let fresh = read_with(Cursor::new(&data), &opts, &stop);
        assert_eq!(resumed.documents.len(), 1100);
        assert_eq!(
            serde_json::to_value(resumed).unwrap(),
            serde_json::to_value(fresh).unwrap()
        );
    }
}
