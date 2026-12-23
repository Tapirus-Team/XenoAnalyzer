use crate::error::HarnessError;
use crate::ledger::decoded_dir_rel;
use crate::sandbox::{ensure_under, safe_name};
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use base64::Engine;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use ctr::Ctr128BE;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::Crc;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::io::Read;
use std::path::Path;

pub const MAX_DECODE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DECODE_OPS: usize = 32;

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum FieldSpec {
    Named {
        #[serde(default)]
        name: Option<String>,
        #[serde(rename = "type", alias = "kind")]
        kind: String,
    },
    Kind(String),
}

impl FieldSpec {
    fn kind(&self) -> &str {
        match self {
            FieldSpec::Named { kind, .. } => kind.as_str(),
            FieldSpec::Kind(k) => k.as_str(),
        }
    }
    fn name(&self, idx: usize) -> String {
        match self {
            FieldSpec::Named { name: Some(n), .. } if !n.is_empty() => n.clone(),
            _ => format!("field_{}", idx),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DecodeOp {
    Slice { offset: usize, length: usize },
    Xor { key_hex: String },
    RollingXor { seed: u8, #[serde(default)] step: u8 },
    Add { value: u8 },
    Sub { value: u8 },
    Rol { bits: u32 },
    Ror { bits: u32 },
    Rc4 { key_hex: String },
    AesEcb {
        key_hex: String,
        #[serde(default)]
        decrypt: bool,
        #[serde(default)]
        pkcs7: bool,
    },
    AesCbc {
        key_hex: String,
        iv_hex: String,
        #[serde(default)]
        decrypt: bool,
        #[serde(default)]
        pkcs7: bool,
    },
    AesCtr { key_hex: String, iv_hex: String },
    ChaCha20 {
        key_hex: String,
        nonce_hex: String,
        #[serde(default)]
        counter: u32,
    },
    Base64Decode,
    HexDecode,
    ZlibDecompress,
    GzipDecompress,
    RawDeflate,
    UnpackStruct { format: Vec<FieldSpec> },
    Sha256,
    Crc32,
    RegexExtract {
        pattern: String,
        #[serde(default)]
        max_matches: Option<usize>,
    },
}

#[derive(Debug, Clone, Deserialize)]
pub struct DecodeRequest {
    #[serde(default)]
    pub input_path: Option<String>,
    #[serde(default)]
    pub input_hex: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default)]
    pub ops: Vec<DecodeOp>,
    #[serde(default)]
    pub save_as: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DecodePolicy {
    #[serde(default)]
    pub allow_decode_script: bool,
}

pub fn decode_enabled(policy: &DecodePolicy) -> bool {
    policy.allow_decode_script || env::var("XA_ALLOW_DECODE_SCRIPT").ok().as_deref() == Some("1")
}

fn decode_err(msg: impl Into<String>) -> HarnessError {
    HarnessError::new("decode.failed", msg.into())
}

fn parse_hex_bytes(s: &str, what: &str) -> Result<Vec<u8>, HarnessError> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let cleaned = cleaned.strip_prefix("0x").unwrap_or(&cleaned);
    hex::decode(cleaned).map_err(|e| decode_err(format!("invalid {}: {}", what, e)))
}

fn check_size(data: &[u8]) -> Result<(), HarnessError> {
    if data.len() > MAX_DECODE_BYTES {
        return Err(HarnessError::new(
            "decode.too_large",
            format!("decode buffer exceeds {} bytes", MAX_DECODE_BYTES),
        ));
    }
    Ok(())
}

enum AesKind {
    K128(Aes128),
    K192(Aes192),
    K256(Aes256),
}

impl AesKind {
    fn from_key(key: &[u8]) -> Result<Self, HarnessError> {
        match key.len() {
            16 => Ok(AesKind::K128(Aes128::new(GenericArray::from_slice(key)))),
            24 => Ok(AesKind::K192(Aes192::new(GenericArray::from_slice(key)))),
            32 => Ok(AesKind::K256(Aes256::new(GenericArray::from_slice(key)))),
            n => Err(decode_err(format!("invalid AES key length: {}", n))),
        }
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(block);
        match self {
            AesKind::K128(c) => c.encrypt_block(b),
            AesKind::K192(c) => c.encrypt_block(b),
            AesKind::K256(c) => c.encrypt_block(b),
        }
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(block);
        match self {
            AesKind::K128(c) => c.decrypt_block(b),
            AesKind::K192(c) => c.decrypt_block(b),
            AesKind::K256(c) => c.decrypt_block(b),
        }
    }
}

fn pkcs7_pad(mut data: Vec<u8>) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    data.extend(std::iter::repeat(pad as u8).take(pad));
    data
}

fn pkcs7_unpad(data: Vec<u8>) -> Result<Vec<u8>, HarnessError> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err(decode_err("invalid pkcs7 block length"));
    }
    let pad = *data.last().unwrap() as usize;
    if pad == 0 || pad > 16 || pad > data.len() {
        return Err(decode_err("invalid pkcs7 padding"));
    }
    if !data[data.len() - pad..].iter().all(|&b| b == pad as u8) {
        return Err(decode_err("invalid pkcs7 padding bytes"));
    }
    Ok(data[..data.len() - pad].to_vec())
}

fn aes_ecb(mut data: Vec<u8>, key: &[u8], decrypt: bool, pkcs7: bool) -> Result<Vec<u8>, HarnessError> {
    let cipher = AesKind::from_key(key)?;
    if pkcs7 && !decrypt {
        data = pkcs7_pad(data);
    }
    if data.len() % 16 != 0 {
        return Err(decode_err("AES-ECB data length must be a multiple of 16"));
    }
    let mut out = data.clone();
    for chunk in out.chunks_exact_mut(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        if decrypt {
            cipher.decrypt_block(&mut block);
        } else {
            cipher.encrypt_block(&mut block);
        }
        chunk.copy_from_slice(&block);
    }
    if pkcs7 && decrypt {
        pkcs7_unpad(out)
    } else {
        Ok(out)
    }
}

fn aes_cbc(
    mut data: Vec<u8>,
    key: &[u8],
    iv: &[u8],
    decrypt: bool,
    pkcs7: bool,
) -> Result<Vec<u8>, HarnessError> {
    if iv.len() != 16 {
        return Err(decode_err(format!("AES-CBC iv must be 16 bytes, got {}", iv.len())));
    }
    let cipher = AesKind::from_key(key)?;
    if pkcs7 && !decrypt {
        data = pkcs7_pad(data);
    }
    if data.len() % 16 != 0 {
        return Err(decode_err("AES-CBC data length must be a multiple of 16"));
    }
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    let mut out = data.clone();
    for chunk in out.chunks_exact_mut(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        if decrypt {
            let mut dec = block;
            cipher.decrypt_block(&mut dec);
            for i in 0..16 {
                block[i] = dec[i] ^ prev[i];
            }
            prev.copy_from_slice(chunk);
            chunk.copy_from_slice(&block);
        } else {
            for i in 0..16 {
                block[i] ^= prev[i];
            }
            cipher.encrypt_block(&mut block);
            chunk.copy_from_slice(&block);
            prev = block;
        }
    }
    if pkcs7 && decrypt {
        pkcs7_unpad(out)
    } else {
        Ok(out)
    }
}

fn aes_ctr(mut data: Vec<u8>, key: &[u8], iv: &[u8]) -> Result<Vec<u8>, HarnessError> {
    if iv.len() != 16 {
        return Err(decode_err(format!("AES-CTR iv must be 16 bytes, got {}", iv.len())));
    }
    match key.len() {
        16 => {
            let mut c = Ctr128BE::<Aes128>::new_from_slices(key, iv)
                .map_err(|e| decode_err(format!("aes-ctr init: {}", e)))?;
            c.apply_keystream(&mut data);
        }
        24 => {
            let mut c = Ctr128BE::<Aes192>::new_from_slices(key, iv)
                .map_err(|e| decode_err(format!("aes-ctr init: {}", e)))?;
            c.apply_keystream(&mut data);
        }
        32 => {
            let mut c = Ctr128BE::<Aes256>::new_from_slices(key, iv)
                .map_err(|e| decode_err(format!("aes-ctr init: {}", e)))?;
            c.apply_keystream(&mut data);
        }
        n => return Err(decode_err(format!("invalid AES key length: {}", n))),
    }
    Ok(data)
}

fn rc4(mut data: Vec<u8>, key: &[u8]) -> Result<Vec<u8>, HarnessError> {
    if key.is_empty() {
        return Err(decode_err("rc4 key must not be empty"));
    }
    let mut s: [u8; 256] = [0; 256];
    for (i, b) in s.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut j: u8 = 0;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut i: u8 = 0;
    j = 0;
    for b in data.iter_mut() {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[s[i as usize].wrapping_add(s[j as usize]) as usize];
        *b ^= k;
    }
    Ok(data)
}

fn chacha20(mut data: Vec<u8>, key: &[u8], nonce: &[u8], counter: u32) -> Result<Vec<u8>, HarnessError> {
    if key.len() != 32 {
        return Err(decode_err(format!("chacha20 key must be 32 bytes, got {}", key.len())));
    }
    if nonce.len() != 12 {
        return Err(decode_err(format!("chacha20 nonce must be 12 bytes, got {}", nonce.len())));
    }
    let mut cipher = ChaCha20::new_from_slices(key, nonce)
        .map_err(|e| decode_err(format!("chacha20 init: {}", e)))?;
    cipher.seek(counter as u64 * 64);
    cipher.apply_keystream(&mut data);
    Ok(data)
}

fn decompress_with<R: Read>(mut reader: R, what: &str) -> Result<Vec<u8>, HarnessError> {
    let mut out = Vec::new();
    let mut limited = (&mut reader).take((MAX_DECODE_BYTES as u64) + 1);
    limited
        .read_to_end(&mut out)
        .map_err(|e| decode_err(format!("{}: {}", what, e)))?;
    if out.len() > MAX_DECODE_BYTES {
        return Err(HarnessError::new(
            "decode.too_large",
            format!("{} output exceeds {} bytes", what, MAX_DECODE_BYTES),
        ));
    }
    Ok(out)
}

fn parse_usize_arg(spec: &str, prefix: &str) -> Option<Result<usize, HarnessError>> {
    let inner = spec.strip_prefix(prefix)?;
    let inner = inner.strip_prefix('(')?;
    let inner = inner.strip_suffix(')')?;
    Some(
        inner
            .trim()
            .parse::<usize>()
            .map_err(|e| decode_err(format!("invalid field spec {}: {}", spec, e))),
    )
}

fn unpack_struct(data: &[u8], format: &[FieldSpec]) -> Result<Value, HarnessError> {
    let mut pos = 0usize;
    let mut fields = Vec::new();
    for (idx, spec) in format.iter().enumerate() {
        let raw = spec.kind().trim();
        let name = spec.name(idx);
        let (kind_norm, value, consumed) = if raw == "u8" {
            let b = *data.get(pos).ok_or_else(|| decode_err("unpack_struct: out of bounds"))?;
            ("u8".to_string(), json!(b), 1usize)
        } else if raw == "u16le" || raw == "u16be" {
            if pos + 2 > data.len() {
                return Err(decode_err("unpack_struct: out of bounds"));
            }
            let bytes = [data[pos], data[pos + 1]];
            let v = if raw == "u16le" { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) };
            (raw.to_string(), json!(v), 2usize)
        } else if raw == "u32le" || raw == "u32be" {
            if pos + 4 > data.len() {
                return Err(decode_err("unpack_struct: out of bounds"));
            }
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(&data[pos..pos + 4]);
            let v = if raw == "u32le" { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) };
            (raw.to_string(), json!(v), 4usize)
        } else if raw == "u64le" || raw == "u64be" {
            if pos + 8 > data.len() {
                return Err(decode_err("unpack_struct: out of bounds"));
            }
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&data[pos..pos + 8]);
            let v = if raw == "u64le" { u64::from_le_bytes(bytes) } else { u64::from_be_bytes(bytes) };
            (raw.to_string(), json!(v), 8usize)
        } else if let Some(parsed) = parse_usize_arg(raw, "bytes") {
            let n = parsed?;
            if pos + n > data.len() {
                return Err(decode_err("unpack_struct: out of bounds"));
            }
            (format!("bytes({})", n), json!(hex::encode(&data[pos..pos + n])), n)
        } else if raw == "cstring" {
            let start = pos;
            while pos < data.len() && data[pos] != 0 {
                pos += 1;
            }
            if pos >= data.len() {
                return Err(decode_err("unpack_struct: cstring not terminated"));
            }
            let s = String::from_utf8_lossy(&data[start..pos]).to_string();
            ("cstring".to_string(), json!(s), pos + 1 - start)
        } else if let Some(parsed) = parse_usize_arg(raw, "utf16le") {
            let units = parsed?;
            let bytes_len = units * 2;
            if pos + bytes_len > data.len() {
                return Err(decode_err("unpack_struct: out of bounds"));
            }
            let mut u16s = Vec::with_capacity(units);
            for i in 0..units {
                u16s.push(u16::from_le_bytes([data[pos + i * 2], data[pos + i * 2 + 1]]));
            }
            let s = String::from_utf16_lossy(&u16s);
            (format!("utf16le({})", units), json!(s), bytes_len)
        } else if raw == "utf16le" {
            let remaining = data.len() - pos;
            let units = remaining / 2;
            let mut u16s = Vec::with_capacity(units);
            for i in 0..units {
                u16s.push(u16::from_le_bytes([data[pos + i * 2], data[pos + i * 2 + 1]]));
            }
            let s = String::from_utf16_lossy(&u16s);
            ("utf16le".to_string(), json!(s), units * 2)
        } else {
            return Err(decode_err(format!("unsupported unpack_struct field: {}", raw)));
        };
        fields.push(json!({
            "name": name,
            "type": kind_norm,
            "offset": pos,
            "value": value
        }));
        pos += consumed;
    }
    Ok(json!({"fields": fields, "consumed": pos}))
}

fn apply_op(
    mut data: Vec<u8>,
    op: &DecodeOp,
    parsed: &mut Vec<Value>,
) -> Result<Vec<u8>, HarnessError> {
    match op {
        DecodeOp::Slice { offset, length } => {
            if *offset > data.len() {
                return Err(decode_err("slice offset out of bounds"));
            }
            let end = offset.saturating_add(*length).min(data.len());
            Ok(data[*offset..end].to_vec())
        }
        DecodeOp::Xor { key_hex } => {
            let key = parse_hex_bytes(key_hex, "xor key")?;
            if key.is_empty() {
                return Err(decode_err("xor key must not be empty"));
            }
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= key[i % key.len()];
            }
            Ok(data)
        }
        DecodeOp::RollingXor { seed, step } => {
            let mut k = *seed;
            for b in data.iter_mut() {
                *b ^= k;
                k = k.wrapping_add(*step);
            }
            Ok(data)
        }
        DecodeOp::Add { value } => {
            for b in data.iter_mut() {
                *b = b.wrapping_add(*value);
            }
            Ok(data)
        }
        DecodeOp::Sub { value } => {
            for b in data.iter_mut() {
                *b = b.wrapping_sub(*value);
            }
            Ok(data)
        }
        DecodeOp::Rol { bits } => {
            let r = bits % 8;
            if r != 0 {
                for b in data.iter_mut() {
                    *b = b.rotate_left(r);
                }
            }
            Ok(data)
        }
        DecodeOp::Ror { bits } => {
            let r = bits % 8;
            if r != 0 {
                for b in data.iter_mut() {
                    *b = b.rotate_right(r);
                }
            }
            Ok(data)
        }
        DecodeOp::Rc4 { key_hex } => {
            let key = parse_hex_bytes(key_hex, "rc4 key")?;
            rc4(data, &key)
        }
        DecodeOp::AesEcb { key_hex, decrypt, pkcs7 } => {
            let key = parse_hex_bytes(key_hex, "aes key")?;
            aes_ecb(data, &key, *decrypt, *pkcs7)
        }
        DecodeOp::AesCbc { key_hex, iv_hex, decrypt, pkcs7 } => {
            let key = parse_hex_bytes(key_hex, "aes key")?;
            let iv = parse_hex_bytes(iv_hex, "aes iv")?;
            aes_cbc(data, &key, &iv, *decrypt, *pkcs7)
        }
        DecodeOp::AesCtr { key_hex, iv_hex } => {
            let key = parse_hex_bytes(key_hex, "aes key")?;
            let iv = parse_hex_bytes(iv_hex, "aes iv")?;
            aes_ctr(data, &key, &iv)
        }
        DecodeOp::ChaCha20 { key_hex, nonce_hex, counter } => {
            let key = parse_hex_bytes(key_hex, "chacha20 key")?;
            let nonce = parse_hex_bytes(nonce_hex, "chacha20 nonce")?;
            chacha20(data, &key, &nonce, *counter)
        }
        DecodeOp::Base64Decode => {
            let text = String::from_utf8_lossy(&data);
            let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            base64::engine::general_purpose::STANDARD
                .decode(cleaned.as_bytes())
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cleaned.as_bytes()))
                .map_err(|e| decode_err(format!("base64 decode: {}", e)))
        }
        DecodeOp::HexDecode => {
            let text = String::from_utf8_lossy(&data);
            parse_hex_bytes(&text, "hex input")
        }
        DecodeOp::ZlibDecompress => decompress_with(ZlibDecoder::new(&data[..]), "zlib_decompress"),
        DecodeOp::GzipDecompress => decompress_with(GzDecoder::new(&data[..]), "gzip_decompress"),
        DecodeOp::RawDeflate => decompress_with(DeflateDecoder::new(&data[..]), "raw_deflate"),
        DecodeOp::UnpackStruct { format } => {
            let result = unpack_struct(&data, format)?;
            parsed.push(json!({"op": "unpack_struct", "result": result}));
            Ok(data)
        }
        DecodeOp::Sha256 => {
            let mut h = Sha256::new();
            h.update(&data);
            parsed.push(json!({"op": "sha256", "value": hex::encode(h.finalize())}));
            Ok(data)
        }
        DecodeOp::Crc32 => {
            let mut crc = Crc::new();
            crc.update(&data);
            parsed.push(json!({"op": "crc32", "value": crc.sum()}));
            Ok(data)
        }
        DecodeOp::RegexExtract { pattern, max_matches } => {
            let re = regex::Regex::new(pattern)
                .map_err(|e| decode_err(format!("invalid regex: {}", e)))?;
            let cap = max_matches.unwrap_or(20).min(200);
            let text = String::from_utf8_lossy(&data);
            let mut matches = Vec::new();
            let mut truncated = false;
            for m in re.find_iter(&text) {
                if matches.len() >= cap {
                    truncated = true;
                    break;
                }
                matches.push(json!({"text": m.as_str(), "offset": m.start()}));
            }
            parsed.push(json!({
                "op": "regex_extract",
                "pattern": pattern,
                "matches": matches,
                "truncated": truncated
            }));
            Ok(data)
        }
    }
}

pub fn run_decode(
    ws_root: &Path,
    session_id: &str,
    policy: &DecodePolicy,
    request: &DecodeRequest,
) -> Result<Value, HarnessError> {
    if !decode_enabled(policy) {
        return Err(HarnessError::gate(
            "agent.decode_script",
            "agent.decode_denied",
            "requires --allow-decode-script",
        ));
    }
    if request.ops.len() > MAX_DECODE_OPS {
        return Err(decode_err(format!(
            "too many decode ops: {} (max {})",
            request.ops.len(),
            MAX_DECODE_OPS
        )));
    }
    let mut data = match (&request.input_path, &request.input_hex) {
        (Some(path), None) => {
            let resolved = ensure_under(ws_root, path)?;
            if !resolved.is_file() {
                return Err(HarnessError::new("artifact.missing", format!("not a file: {}", path)));
            }
            let raw = fs::read(&resolved).map_err(HarnessError::from)?;
            let offset = request.offset.unwrap_or(0) as usize;
            if offset > raw.len() {
                return Err(decode_err("offset out of bounds"));
            }
            let end = match request.length {
                Some(len) => offset.saturating_add(len).min(raw.len()),
                None => raw.len(),
            };
            raw[offset..end].to_vec()
        }
        (None, Some(hex_str)) => {
            let mut raw = parse_hex_bytes(hex_str, "input_hex")?;
            let offset = request.offset.unwrap_or(0) as usize;
            if offset > raw.len() {
                return Err(decode_err("offset out of bounds"));
            }
            let end = match request.length {
                Some(len) => offset.saturating_add(len).min(raw.len()),
                None => raw.len(),
            };
            raw = raw[offset..end].to_vec();
            raw
        }
        (Some(_), Some(_)) => {
            return Err(decode_err("provide either input_path or input_hex, not both"))
        }
        (None, None) => return Err(decode_err("input_path or input_hex is required")),
    };
    check_size(&data)?;

    let mut parsed: Vec<Value> = Vec::new();
    for op in &request.ops {
        data = apply_op(data, op, &mut parsed)?;
        check_size(&data)?;
    }
    let digest = crate::sandbox::sha256_bytes(&data);
    let mut result = serde_json::Map::new();
    result.insert("ok".into(), json!(true));
    result.insert("output_len".into(), json!(data.len()));
    result.insert("sha256".into(), json!(digest));
    result.insert(
        "preview_utf8".into(),
        json!(String::from_utf8_lossy(&data[..data.len().min(2000)]).to_string()),
    );
    result.insert(
        "preview_hex".into(),
        json!(hex::encode(&data[..data.len().min(512)])),
    );
    if !parsed.is_empty() {
        result.insert("parsed".into(), Value::Array(parsed));
    }
    if let Some(save_as) = &request.save_as {
        let name = safe_name(save_as);
        let rel = format!("{}/{}", decoded_dir_rel(session_id), name);
        let path = ensure_under(ws_root, &rel)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(HarnessError::from)?;
        }
        fs::write(&path, &data).map_err(HarnessError::from)?;
        result.insert("artifact".into(), json!(rel));
    }
    result.insert("untrusted_content".into(), json!(true));
    Ok(Value::Object(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;
    use std::path::PathBuf;

    fn temp_ws(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xa_harness_decode_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("artifacts")).unwrap();
        dir
    }

    fn allowed() -> DecodePolicy {
        DecodePolicy { allow_decode_script: true }
    }

    #[test]
    fn gate_denied_without_flag() {
        env::remove_var("XA_ALLOW_DECODE_SCRIPT");
        let ws = temp_ws("gate");
        let req = DecodeRequest {
            input_path: None,
            input_hex: Some("00".into()),
            offset: None,
            length: None,
            ops: vec![],
            save_as: None,
        };
        let err = run_decode(&ws, "s", &DecodePolicy::default(), &req).unwrap_err();
        assert_eq!(err.code, "agent.decode_denied");
        assert_eq!(err.gate.as_deref(), Some("agent.decode_script"));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn xor_zlib_unpack_struct_and_escape() {
        let ws = temp_ws("pipeline");
        let mut plain = Vec::new();
        plain.extend_from_slice(&0x11223344u32.to_le_bytes());
        plain.extend_from_slice(&0x1234u16.to_le_bytes());
        plain.extend_from_slice(b"hello\0");
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&plain).unwrap();
        let compressed = enc.finish().unwrap();
        let key = [0xaa, 0x55, 0x10];
        let xored: Vec<u8> = compressed
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % key.len()])
            .collect();
        let req = DecodeRequest {
            input_path: None,
            input_hex: Some(hex::encode(&xored)),
            offset: None,
            length: None,
            ops: vec![
                DecodeOp::Xor { key_hex: "aa5510".into() },
                DecodeOp::ZlibDecompress,
                DecodeOp::UnpackStruct {
                    format: vec![
                        FieldSpec::Kind("u32le".into()),
                        FieldSpec::Named { name: Some("tag".into()), kind: "u16le".into() },
                        FieldSpec::Kind("cstring".into()),
                    ],
                },
            ],
            save_as: Some("out.txt".into()),
        };
        let out = run_decode(&ws, "sess", &allowed(), &req).unwrap();
        assert_eq!(out["ok"], true);
        assert_eq!(out["output_len"], plain.len());
        assert_eq!(out["preview_utf8"], String::from_utf8_lossy(&plain).to_string());
        let fields = out["parsed"][0]["result"]["fields"].as_array().unwrap();
        assert_eq!(fields[0]["value"], 0x11223344u32);
        assert_eq!(fields[1]["name"], "tag");
        assert_eq!(fields[1]["value"], 0x1234);
        assert_eq!(fields[2]["value"], "hello");
        let artifact = out["artifact"].as_str().unwrap();
        assert_eq!(artifact, "artifacts/harness/sess/decoded/out.txt");
        assert!(ws.join(artifact).is_file());

        let bad = DecodeRequest {
            input_path: Some("../manifest.json".into()),
            input_hex: None,
            offset: None,
            length: None,
            ops: vec![],
            save_as: None,
        };
        assert_eq!(run_decode(&ws, "sess", &allowed(), &bad).unwrap_err().code, "path.escape");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn crypto_roundtrips_and_digest() {
        let ws = temp_ws("crypto");
        let msg = b"secret-config-payload-1234567890";
        let hex_in = hex::encode(msg);

        // RC4 roundtrip
        let enc = run_decode(
            &ws,
            "s",
            &allowed(),
            &DecodeRequest {
                input_path: None,
                input_hex: Some(hex_in.clone()),
                offset: None,
                length: None,
                ops: vec![DecodeOp::Rc4 { key_hex: "deadbeef".into() }],
                save_as: None,
            },
        )
        .unwrap();
        let dec = run_decode(
            &ws,
            "s",
            &allowed(),
            &DecodeRequest {
                input_path: None,
                input_hex: Some(enc["preview_hex"].as_str().unwrap().to_string()),
                offset: None,
                length: None,
                ops: vec![DecodeOp::Rc4 { key_hex: "deadbeef".into() }],
                save_as: None,
            },
        )
        .unwrap();
        assert_eq!(dec["preview_utf8"], String::from_utf8_lossy(msg).to_string());

        // AES-CBC roundtrip with save/read artifact
        let key = "00112233445566778899aabbccddeeff";
        let iv = "ffeeddccbbaa99887766554433221100";
        let enc = run_decode(
            &ws,
            "s",
            &allowed(),
            &DecodeRequest {
                input_path: None,
                input_hex: Some(hex_in),
                offset: None,
                length: None,
                ops: vec![DecodeOp::AesCbc { key_hex: key.into(), iv_hex: iv.into(), decrypt: false, pkcs7: true }],
                save_as: Some("cbc.bin".into()),
            },
        )
        .unwrap();
        let artifact = enc["artifact"].as_str().unwrap().to_string();
        let dec = run_decode(
            &ws,
            "s",
            &allowed(),
            &DecodeRequest {
                input_path: Some(artifact),
                input_hex: None,
                offset: None,
                length: None,
                ops: vec![DecodeOp::AesCbc { key_hex: key.into(), iv_hex: iv.into(), decrypt: true, pkcs7: true }],
                save_as: None,
            },
        )
        .unwrap();
        assert_eq!(dec["preview_utf8"], String::from_utf8_lossy(msg).to_string());

        // AES-ECB roundtrip
        let ecb = run_decode(
            &ws,
            "s",
            &allowed(),
            &DecodeRequest {
                input_path: None,
                input_hex: Some(hex::encode(b"0123456789abcdef")),
                offset: None,
                length: None,
                ops: vec![DecodeOp::AesEcb { key_hex: key.into(), decrypt: false, pkcs7: true }],
                save_as: None,
            },
        )
        .unwrap();
        let ecb_dec = run_decode(
            &ws,
            "s",
            &allowed(),
            &DecodeRequest {
                input_path: None,
                input_hex: Some(format!("{:0>32}", ecb["preview_hex"].as_str().unwrap())),
                offset: None,
                length: None,
                ops: vec![DecodeOp::AesEcb { key_hex: key.into(), decrypt: true, pkcs7: true }],
                save_as: None,
            },
        )
        .unwrap();
        assert_eq!(ecb_dec["preview_utf8"], "0123456789abcdef");

        // ChaCha20 roundtrip
        let ck = "00".repeat(32);
        let cn = "11".repeat(12);
        let ch = run_decode(
            &ws,
            "s",
            &allowed(),
            &DecodeRequest {
                input_path: None,
                input_hex: Some(hex::encode(b"chacha payload")),
                offset: None,
                length: None,
                ops: vec![DecodeOp::ChaCha20 { key_hex: ck.clone(), nonce_hex: cn.clone(), counter: 1 }],
                save_as: None,
            },
        )
        .unwrap();
        let ch_dec = run_decode(
            &ws,
            "s",
            &allowed(),
            &DecodeRequest {
                input_path: None,
                input_hex: Some(ch["preview_hex"].as_str().unwrap().to_string()),
                offset: None,
                length: None,
                ops: vec![DecodeOp::ChaCha20 { key_hex: ck, nonce_hex: cn, counter: 1 }],
                save_as: None,
            },
        )
        .unwrap();
        assert_eq!(ch_dec["preview_utf8"], "chacha payload");

        // base64 -> sha256 -> crc32
        let dig = run_decode(
            &ws,
            "s",
            &allowed(),
            &DecodeRequest {
                input_path: None,
                input_hex: Some(hex::encode(b"YWJj")),
                offset: None,
                length: None,
                ops: vec![DecodeOp::Base64Decode, DecodeOp::Sha256, DecodeOp::Crc32],
                save_as: None,
            },
        )
        .unwrap();
        assert_eq!(dig["preview_utf8"], "abc");
        assert_eq!(
            dig["parsed"][0]["value"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(dig["parsed"][1]["value"], 0x352441c2u32);
        let _ = fs::remove_dir_all(&ws);
    }
}
