//! SM3 原语（由 `sm-core` 提供）。

use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::errors::GmsslValueError;

/// SM3 摘要，返回 32 字节。
#[pyfunction]
pub fn sm3<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &sm_core::sm3::digest(data))
}

/// HMAC-SM3，返回 32 字节（key 在前，data 在后）。
#[pyfunction]
pub fn sm3_hmac<'py>(py: Python<'py>, key: &[u8], data: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &sm_core::sm3::hmac(data, key))
}

/// PBKDF2-HMAC-SM3 密钥派生。
///
/// `sm-core` 约束：`salt` 非空且 ≤ 64 字节、`iterations` ≥ 1，违反时抛 `GmsslValueError`。
#[pyfunction]
pub fn sm3_pbkdf2<'py>(
    py: Python<'py>,
    password: &[u8],
    salt: &[u8],
    iterations: usize,
    dklen: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    let iterations =
        u32::try_from(iterations).map_err(|_| GmsslValueError::new_err("iterations is invalid"))?;
    let mut out = vec![0u8; dklen];
    sm_core::sm3::pbkdf2(password, salt, iterations, &mut out).map_err(GmsslValueError::new_err)?;
    Ok(PyBytes::new(py, &out))
}
