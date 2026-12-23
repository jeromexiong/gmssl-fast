//! SM4 原语（CBC / CTR / GCM / ECB），算法由 `sm-core` 提供。
//!
//! ## 安全门（不得放宽）
//!
//! - **GCM 的 tag 长度硬编码 16 字节**，绝不暴露给调用方：GmSSL 只校验 taglen 的
//!   上界（`sm4_modes.c`），随后仅 `memcmp` 前 `taglen` 个字节——若允许调用方传短
//!   tag，1 字节 tag 即可伪造（约 1/256），AEAD 完整性会被击穿。
//! - **GCM 的 nonce 强制 12 字节**：GmSSL 完全不校验 ivlen（实测 1/8/16 字节都放行），
//!   非 12 字节会导致 IV 复用与跨库不互通。

use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sm_core::sm4::Sm4Options;

use crate::errors::{GmsslAuthError, GmsslValueError};

const BLOCK: usize = 16;
const GCM_TAG_LEN: usize = 16;
const GCM_NONCE_LEN: usize = 12;

fn key16(key: &[u8]) -> PyResult<[u8; BLOCK]> {
    key.try_into()
        .map_err(|_| GmsslValueError::new_err("SM4 密钥必须是 16 字节"))
}

fn block16(value: &[u8], what: &str) -> PyResult<[u8; BLOCK]> {
    value
        .try_into()
        .map_err(|_| GmsslValueError::new_err(format!("{what} 必须是 16 字节")))
}

fn check_ciphertext_len(ciphertext: &[u8]) -> PyResult<()> {
    if ciphertext.is_empty() || ciphertext.len() % BLOCK != 0 {
        return Err(GmsslValueError::new_err(
            "密文长度不是 SM4 分组（16 字节）的整数倍",
        ));
    }
    Ok(())
}

fn pkcs7_unpad(data: &[u8]) -> PyResult<&[u8]> {
    // sm-core 按 sm-crypto 0.5.9 的宽松语义解填充（末字节为 0x00 时不做校验），
    // 这里保留迁移前的严格 PKCS7 校验：1 <= pad <= 16 且尾部 pad 个字节全等于 pad。
    let n = data.len();
    if n == 0 || n % BLOCK != 0 {
        return Err(GmsslValueError::new_err(
            "密文长度不是 SM4 分组（16 字节）的整数倍",
        ));
    }
    let pad = data[n - 1] as usize;
    let valid =
        pad > 0 && pad <= BLOCK && pad <= n && data[n - pad..].iter().all(|&b| b as usize == pad);
    if !valid {
        return Err(GmsslValueError::new_err("PKCS7 填充非法"));
    }
    Ok(&data[..n - pad])
}

/// SM4-CBC 加密（PKCS7 填充）。
#[pyfunction]
pub fn sm4_cbc_encrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key = key16(key)?;
    let iv = block16(iv, "IV")?;
    let opt = Sm4Options {
        pad: true,
        cbc: true,
        iv: Some(iv),
    };
    let out = sm_core::sm4::encrypt(plaintext, &key, &opt).map_err(GmsslValueError::new_err)?;
    Ok(PyBytes::new(py, &out))
}

/// SM4-CBC 解密（校验并去除 PKCS7 填充）。
#[pyfunction]
pub fn sm4_cbc_decrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key = key16(key)?;
    let iv = block16(iv, "IV")?;
    check_ciphertext_len(ciphertext)?;
    let opt = Sm4Options {
        pad: false,
        cbc: true,
        iv: Some(iv),
    };
    let out = sm_core::sm4::decrypt(ciphertext, &key, &opt).map_err(GmsslValueError::new_err)?;
    Ok(PyBytes::new(py, pkcs7_unpad(&out)?))
}

/// SM4-ECB 加密（PKCS7 填充）。
#[pyfunction]
pub fn sm4_ecb_encrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    plaintext: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key = key16(key)?;
    let opt = Sm4Options {
        pad: true,
        cbc: false,
        iv: None,
    };
    let out = sm_core::sm4::encrypt(plaintext, &key, &opt).map_err(GmsslValueError::new_err)?;
    Ok(PyBytes::new(py, &out))
}

/// SM4-ECB 解密（校验并去除 PKCS7 填充）。
#[pyfunction]
pub fn sm4_ecb_decrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    ciphertext: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key = key16(key)?;
    check_ciphertext_len(ciphertext)?;
    let opt = Sm4Options {
        pad: false,
        cbc: false,
        iv: None,
    };
    let out = sm_core::sm4::decrypt(ciphertext, &key, &opt).map_err(GmsslValueError::new_err)?;
    Ok(PyBytes::new(py, pkcs7_unpad(&out)?))
}

/// SM4-CTR（加密与解密是同一操作）。
#[pyfunction]
pub fn sm4_ctr_xor<'py>(
    py: Python<'py>,
    key: &[u8],
    ctr: &[u8],
    data: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key = key16(key)?;
    let ctr = block16(ctr, "CTR 初始值")?;
    let out = sm_core::sm4::ctr_crypt(data, &key, &ctr).map_err(GmsslValueError::new_err)?;
    Ok(PyBytes::new(py, &out))
}

/// SM4-GCM 加密，返回 `(ciphertext, tag)`；**tag 固定 16 字节**。
#[pyfunction]
pub fn sm4_gcm_encrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let key = key16(key)?;
    let nonce: [u8; GCM_NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| GmsslValueError::new_err("SM4-GCM 的 nonce 必须是 12 字节"))?;
    let (ct, tag) = sm_core::sm4gcm::encrypt(&key, &nonce, aad, plaintext);
    Ok((PyBytes::new(py, &ct), PyBytes::new(py, &tag)))
}

/// SM4-GCM 解密；**tag 必须 16 字节**，校验失败抛 `GmsslAuthError`。
#[pyfunction]
pub fn sm4_gcm_decrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key = key16(key)?;
    let nonce: [u8; GCM_NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| GmsslValueError::new_err("SM4-GCM 的 nonce 必须是 12 字节"))?;
    let tag: [u8; GCM_TAG_LEN] = tag
        .try_into()
        .map_err(|_| GmsslValueError::new_err("SM4-GCM 的 tag 必须是 16 字节"))?;
    // AEAD 语义：任何失败都等价于认证失败
    let out = sm_core::sm4gcm::decrypt(&key, &nonce, aad, ciphertext, &tag)
        .ok_or_else(|| GmsslAuthError::new_err("SM4-GCM 完整性校验失败"))?;
    Ok(PyBytes::new(py, &out))
}
