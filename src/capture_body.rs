//! Bounded decoding of recorded bodies. These paths never contact the origin.
use base64::{Engine, engine::general_purpose::STANDARD};
use encoding_rs::{Encoding, UTF_8};
use std::{
    borrow::Cow,
    io::Read,
    sync::atomic::{AtomicBool, Ordering},
};

pub(crate) type Fields = [(String, String)];

pub(crate) fn values<'a>(fields: &'a Fields, name: &'a str) -> impl Iterator<Item = &'a str> {
    fields
        .iter()
        .filter(move |(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Failure {
    pub reason: &'static str,
    pub recovery: &'static str,
}

const BUDGET: Failure = Failure {
    reason: "Body budget exceeded",
    recovery: "Raise the per-body budget or split the capture.",
};
const CODING: Failure = Failure {
    reason: "Unsupported content encoding",
    recovery: "Export the browser-decoded response or use a supported HTTP coding.",
};
const CORRUPT: Failure = Failure {
    reason: "Malformed compressed response",
    recovery: "Export the complete response. The compressed stream failed decoding.",
};
const FRAMING: Failure = Failure {
    reason: "Malformed or incomplete response framing",
    recovery: "Supply the complete HTTP message with consistent length or chunk framing.",
};
const STOPPED: Failure = Failure {
    reason: "Analysis interrupted",
    recovery: "Resume using the original capture.",
};

fn zlib_magic(b: &[u8]) -> bool {
    b.len() >= 2
        && b[0] & 0x0f == 8
        && b[0] >> 4 <= 7
        && u16::from_be_bytes([b[0], b[1]]).is_multiple_of(31)
}

fn read_bounded(
    mut decoder: impl Read,
    limit: usize,
    stop: &AtomicBool,
) -> Result<Vec<u8>, Failure> {
    let mut data = Vec::new();
    let mut buf = [0; 16 * 1024];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err(STOPPED);
        }
        let n = decoder.read(&mut buf).map_err(|_| CORRUPT)?;
        if n == 0 {
            return Ok(data);
        }
        if n > limit - data.len() {
            return Err(BUDGET);
        }
        data.extend_from_slice(&buf[..n]);
    }
}

fn inflate_zlib(source: &[u8], limit: usize, stop: &AtomicBool) -> Result<Vec<u8>, Failure> {
    use flate2::{Decompress, FlushDecompress, Status};
    let mut decoder = Decompress::new(true);
    let mut result = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err(STOPPED);
        }
        let consumed = decoder.total_in();
        let written = decoder.total_out();
        let status = decoder
            .decompress(
                &source[consumed as usize..],
                &mut buf,
                FlushDecompress::None,
            )
            .map_err(|_| CORRUPT)?;
        let n = (decoder.total_out() - written) as usize;
        if n > limit - result.len() {
            return Err(BUDGET);
        }
        result.extend_from_slice(&buf[..n]);
        if status == Status::StreamEnd {
            return if decoder.total_in() == source.len() as u64 {
                Ok(result)
            } else {
                Err(CORRUPT)
            };
        }
        if n == 0 && consumed == decoder.total_in() {
            return Err(CORRUPT);
        }
    }
}

fn decode_bytes<'a>(
    mut body: Cow<'a, [u8]>,
    fields: &Fields,
    wire: bool,
    limit: usize,
    stop: &AtomicBool,
) -> Result<(Cow<'a, [u8]>, bool), Failure> {
    let mut chain = values(fields, "content-encoding")
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s != "identity")
        .take(5)
        .collect::<Vec<_>>();
    if chain.is_empty() {
        return Ok((body, false));
    }
    if chain.len() > 4 {
        return Err(CODING);
    }
    // The HAR flag only indicates serialization. Browsers often export an
    // already-decoded body while retaining the original HTTP headers.
    if !wire
        && !matches!(chain.last().unwrap().as_str(),
        "gzip"|"x-gzip" if body.starts_with(&[0x1f,0x8b]))
        && !matches!(chain.last().unwrap().as_str(),"zstd" if body.starts_with(&[0x28,0xb5,0x2f,0xfd]))
        && !matches!(chain.last().unwrap().as_str(),"deflate" if zlib_magic(&body))
    {
        return Ok((body, false));
    }
    while let Some(codec) = chain.pop() {
        let source = body.as_ref();
        let decoded = match codec.as_str() {
            "gzip" | "x-gzip" => {
                read_bounded(flate2::read::MultiGzDecoder::new(source), limit, stop)?
            }
            "deflate" => inflate_zlib(source, limit, stop)?,
            "br" => read_bounded(brotli::Decompressor::new(source, 16 * 1024), limit, stop)?,
            "zstd" => {
                let mut decoder = zstd::stream::read::Decoder::new(source).map_err(|_| CORRUPT)?;
                // Bound the window separately from decompressed output.
                let window = usize::BITS - (limit.max(8 * 1024 * 1024) - 1).leading_zeros();
                decoder.window_log_max(window).map_err(|_| CORRUPT)?;
                read_bounded(decoder, limit, stop)?
            }
            _ => return Err(CODING),
        };
        body = Cow::Owned(decoded);
    }
    Ok((body, true))
}

fn dechunk(mut raw: &[u8], limit: usize, stop: &AtomicBool) -> Result<Vec<u8>, Failure> {
    fn line<'a>(raw: &mut &'a [u8]) -> Result<&'a [u8], Failure> {
        let end = raw
            .iter()
            .take(8194)
            .position(|b| *b == b'\n')
            .ok_or(FRAMING)?;
        let result = raw[..end].strip_suffix(b"\r").ok_or(FRAMING)?;
        *raw = &raw[end + 1..];
        Ok(result)
    }
    let mut decoded = Vec::new();
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err(STOPPED);
        }
        let field = line(&mut raw)?;
        let hex = field
            .split(|b| *b == b';')
            .next()
            .filter(|s| !s.is_empty() && s.iter().all(u8::is_ascii_hexdigit))
            .ok_or(FRAMING)?;
        let size = usize::from_str_radix(std::str::from_utf8(hex).map_err(|_| FRAMING)?, 16)
            .map_err(|_| FRAMING)?;
        if size == 0 {
            loop {
                let trailer = line(&mut raw)?;
                if trailer.is_empty() {
                    return if raw.is_empty() {
                        Ok(decoded)
                    } else {
                        Err(FRAMING)
                    };
                }
                if !trailer.contains(&b':') {
                    return Err(FRAMING);
                }
            }
        }
        if size > limit - decoded.len() {
            return Err(BUDGET);
        }
        if raw.get(size..size + 2) != Some(b"\r\n") {
            return Err(FRAMING);
        }
        decoded.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
}

pub(crate) enum Input<'a> {
    Text(&'a str),
    Base64(&'a str),
    Wire(&'a [u8]),
}

pub(crate) struct Decoded<'a> {
    pub text: Cow<'a, str>,
    pub encoding: String,
    pub exact_bytes: Option<usize>,
}

pub(crate) fn charset(media: &str) -> Option<&str> {
    media.split(';').skip(1).find_map(|p| {
        let (key, value) = p.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case("charset")
            .then(|| value.trim().trim_matches('"'))
    })
}

pub(crate) fn decode<'a>(
    input: Input<'a>,
    fields: &Fields,
    mime: &str,
    limit: usize,
    stop: &AtomicBool,
) -> Result<Decoded<'a>, Failure> {
    let (bytes, wire, origin) = match input {
        Input::Text(s) => {
            if s.len() > limit {
                return Err(BUDGET);
            }
            return Ok(Decoded {
                text: Cow::Borrowed(s.trim_start_matches('\u{feff}')),
                encoding: "HAR text → UTF-8".into(),
                exact_bytes: None,
            });
        }
        Input::Wire(bytes) => {
            let mut transfer = values(fields, "transfer-encoding")
                .flat_map(|v| v.split(','))
                .map(str::trim)
                .filter(|v| !v.eq_ignore_ascii_case("identity"));
            let (bytes, origin) = match (transfer.next(), transfer.next()) {
                (Some(v), None) if v.eq_ignore_ascii_case("chunked") => {
                    if values(fields, "content-length").next().is_some() {
                        return Err(FRAMING);
                    }
                    (Cow::Owned(dechunk(bytes, limit, stop)?), "HTTP chunked")
                }
                (None, None) => {
                    if bytes.len() > limit {
                        return Err(BUDGET);
                    }
                    if values(fields, "content-length")
                        .any(|v| v.parse::<usize>().ok() != Some(bytes.len()))
                    {
                        return Err(FRAMING);
                    }
                    (Cow::Borrowed(bytes), "HTTP bytes")
                }
                _ => return Err(FRAMING),
            };
            (bytes, true, origin)
        }
        Input::Base64(s) => {
            let compact: Vec<_> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
            let bytes = STANDARD.decode(compact).map_err(|_| Failure {
                reason: "Malformed base64",
                recovery: "Re-export a valid Base64 response body.",
            })?;
            (Cow::Owned(bytes), false, "Base64")
        }
    };
    if bytes.len() > limit {
        return Err(BUDGET);
    }
    let (bytes, compressed) = decode_bytes(bytes, fields, wire, limit, stop)?;
    if !wire
        && !compressed
        && values(fields, "content-encoding").any(|v| !v.eq_ignore_ascii_case("identity"))
        && Encoding::for_bom(&bytes).is_none()
        && std::str::from_utf8(&bytes).is_err()
    {
        return Err(Failure {
            reason: "Ambiguous binary HAR body with HTTP encoding",
            recovery: "Use a wire-format Burp export or re-export the decoded browser body.",
        });
    }
    let declared = charset(mime);
    let (enc, offset) = Encoding::for_bom(&bytes)
        .or_else(|| {
            declared.map_or(Some((UTF_8, 0)), |v| {
                Encoding::for_label(v.as_bytes()).map(|e| (e, 0))
            })
        })
        .ok_or(Failure {
            reason: "Unsupported text encoding",
            recovery: "Supply UTF-8 or a supported declared charset.",
        })?;
    let decoded = enc
        .decode_without_bom_handling_and_without_replacement(&bytes[offset..])
        .ok_or(Failure {
            reason: "Malformed text encoding",
            recovery: "Check the charset or re-export the complete decoded response.",
        })?;
    if decoded.len() > limit {
        return Err(BUDGET);
    }
    Ok(Decoded {
        text: Cow::Owned(decoded.into_owned()),
        encoding: format!(
            "{origin}{} → {}",
            if compressed {
                " → HTTP decompression"
            } else {
                ""
            },
            enc.name()
        ),
        exact_bytes: Some(bytes.len()),
    })
}
