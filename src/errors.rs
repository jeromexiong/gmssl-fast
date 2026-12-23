//! Python 异常定义与 `sm-core` 错误映射。
//!
//! 异常层次：
//! - `GmsslError(Exception)`：库错误基类（校验失败/验签失败等）
//! - `GmsslValueError(ValueError)`：参数非法。**是内建 `ValueError` 的子类**，
//!   以保证 `except ValueError` 仍然生效（消费方兼容）。
//! - `GmsslAuthError(GmsslError)`：GCM 完整性校验失败
//! - `GmsslVerificationError(GmsslError)`：签名校验失败

use pyo3::PyErr;

pyo3::create_exception!(_core, GmsslError, pyo3::exceptions::PyException);
pyo3::create_exception!(_core, GmsslValueError, pyo3::exceptions::PyValueError);
pyo3::create_exception!(_core, GmsslAuthError, GmsslError);
pyo3::create_exception!(_core, GmsslVerificationError, GmsslError);

/// 把 sm-core 的 &'static str 错误统一映射为 GmsslValueError。
pub fn core_err(msg: &'static str) -> PyErr {
    GmsslValueError::new_err(msg)
}
