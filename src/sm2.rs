//! SM2 原语（基于 `sm-core::sm2` 的 PyO3 绑定）。
//!
//! 对外**只使用裸格式**（密文裸 C1C3C2、签名裸 r‖s）；`sm-core` 原生输出/接收裸格式，
//! 不再需要 DER 转换层。
//!
//! - **只给私钥时**：由 `sm_core::sm2::pub_from_priv` 派生 `d·G`，因此调用方可以只提供私钥。
//! - **显式同时给私钥与公钥**：构造句柄时比对派生公钥，不匹配直接报错（含「不匹配」）。
//! - **加密明文上限 255 字节**：`sm-core` 本身不限制，这里是兼容既有 gmssl-fast 行为保留的绑定层限制。

use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sm_core::sm2::{SignOpts, VerifyOpts, DEFAULT_USER_ID};

use crate::errors::{core_err, GmsslValueError};

const MAX_PLAINTEXT_BYTES: usize = 255;

fn from_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for chunk in text.as_bytes().chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 解析 32 字节私钥标量（64 个十六进制字符），返回归一化小写 hex（保留前导零）。
pub(crate) fn parse_scalar(hex: &str) -> Result<String, &'static str> {
    let raw = from_hex(hex).ok_or("SM2 私钥不是合法十六进制")?;
    if raw.len() != 32 {
        return Err("SM2 私钥必须是 64 个十六进制字符（32 字节标量）");
    }
    Ok(hex.trim().to_ascii_lowercase())
}

/// 解析未压缩公钥点，接受 128（`X‖Y`）或 130（`04‖X‖Y`）字符，返回归一化小写 130 hex。
pub(crate) fn parse_point(hex: &str) -> Result<String, &'static str> {
    let trimmed = hex.trim();
    let normalized = match trimmed.len() {
        128 => format!("04{trimmed}"),
        130 if trimmed.as_bytes()[..2].eq_ignore_ascii_case(b"04") => trimmed.to_string(),
        130 => return Err("SM2 公钥必须以 04 开头（未压缩点）"),
        _ => return Err("SM2 公钥必须是 128 或 130 个十六进制字符（未压缩点）"),
    };
    let raw = from_hex(&normalized).ok_or("SM2 公钥不是合法十六进制")?;
    if raw.len() != 65 || raw[0] != 0x04 {
        return Err("SM2 公钥必须以 04 开头（未压缩点）");
    }
    let normalized = normalized.to_ascii_lowercase();
    if !sm_core::sm2::verify_public_key(&normalized) {
        return Err("SM2 公钥不是合法曲线点");
    }
    Ok(normalized)
}

/// 已解析的 SM2 密钥句柄。
///
/// 存在的理由：把私钥标量解析、公钥派生/曲线点校验挪到「构造一次」。
/// Python 侧由 `gmssl_fast.SM2` 与 `gmssl_fast.compat` 各缓存一份，使用者无需接触本类型。
#[pyclass(module = "gmssl_fast._core", frozen)]
pub struct Sm2KeyHandle {
    private_key_hex: Option<String>,
    public_key_hex: Option<String>,
    has_private: bool,
}

impl Sm2KeyHandle {
    fn require_private(&self) -> PyResult<&str> {
        if self.has_private {
            Ok(self.private_key_hex.as_deref().unwrap_or_default())
        } else {
            Err(GmsslValueError::new_err(
                "该 SM2 句柄只有公钥，不能做私钥操作（签名 / 解密）",
            ))
        }
    }

    fn public_key(&self) -> &str {
        self.public_key_hex.as_deref().unwrap_or_default()
    }

    fn encrypt_impl(&self, data: &[u8]) -> PyResult<Vec<u8>> {
        if data.len() > MAX_PLAINTEXT_BYTES {
            return Err(GmsslValueError::new_err(
                "SM2 明文上限 255 字节（兼容既有 gmssl-fast 行为保留的限制）",
            ));
        }
        let ct_hex = sm_core::sm2::encrypt(data, self.public_key(), 1).map_err(core_err)?;
        from_hex(&ct_hex).ok_or_else(|| GmsslValueError::new_err("SM2 加密输出非法"))
    }

    /// 两候选试解：原样优先，首字节为 0x04 时再尝试剥离一个 04 前缀。
    /// 不做「首字节是 0x04 就剥离」的启发式——合法裸密文的 x 首字节本身可能等于 0x04。
    fn decrypt_impl(&self, ciphertext: &[u8]) -> PyResult<Vec<u8>> {
        let priv_hex = self.require_private()?;
        let mut candidates: Vec<&[u8]> = vec![ciphertext];
        if ciphertext.first() == Some(&0x04) {
            candidates.push(&ciphertext[1..]);
        }
        for candidate in candidates {
            let cand_hex = to_hex(candidate);
            match sm_core::sm2::decrypt_bytes(&cand_hex, priv_hex, 1) {
                Ok(Some(msg)) => return Ok(msg),
                Ok(None) => continue,
                Err(err) => return Err(GmsslValueError::new_err(err)),
            }
        }
        Err(GmsslValueError::new_err(
            "SM2 解密失败（密文非法或校验不通过）",
        ))
    }

    fn sign_impl(&self, data: &[u8]) -> PyResult<Vec<u8>> {
        let priv_hex = self.require_private()?;
        let opts = SignOpts {
            hash: true,
            der: false,
            user_id: DEFAULT_USER_ID,
            public_key: self.public_key_hex.as_deref(),
        };
        let sig_hex = sm_core::sm2::sign(data, priv_hex, &opts).map_err(core_err)?;
        from_hex(&sig_hex).ok_or_else(|| GmsslValueError::new_err("SM2 签名输出非法"))
    }

    fn verify_impl(&self, data: &[u8], signature: &[u8]) -> PyResult<bool> {
        if signature.len() != 64 {
            return Err(GmsslValueError::new_err("裸签名必须是 64 字节（r‖s）"));
        }
        let sig_hex = to_hex(signature);
        let opts = VerifyOpts {
            hash: true,
            der: false,
            user_id: DEFAULT_USER_ID,
        };
        Ok(sm_core::sm2::verify(
            data,
            &sig_hex,
            self.public_key(),
            &opts,
        ))
    }
}

#[pymethods]
impl Sm2KeyHandle {
    #[new]
    #[pyo3(signature = (private_key_hex=None, public_key_hex=None))]
    fn new(private_key_hex: Option<&str>, public_key_hex: Option<&str>) -> PyResult<Self> {
        let private = match private_key_hex {
            Some(hex) => {
                let priv_hex = parse_scalar(hex).map_err(core_err)?;
                let derived = sm_core::sm2::pub_from_priv(&priv_hex).map_err(core_err)?;
                Some((priv_hex, derived))
            }
            None => None,
        };
        let explicit_public = match public_key_hex {
            Some(hex) => Some(parse_point(hex).map_err(core_err)?),
            None => None,
        };
        match (private, explicit_public) {
            (Some((priv_hex, derived)), Some(pub_hex)) => {
                if !derived.eq_ignore_ascii_case(&pub_hex) {
                    return Err(GmsslValueError::new_err("SM2 公钥与私钥不匹配"));
                }
                Ok(Self {
                    private_key_hex: Some(priv_hex),
                    public_key_hex: Some(pub_hex),
                    has_private: true,
                })
            }
            (Some((priv_hex, derived)), None) => Ok(Self {
                private_key_hex: Some(priv_hex),
                public_key_hex: Some(derived),
                has_private: true,
            }),
            (None, Some(pub_hex)) => Ok(Self {
                private_key_hex: None,
                public_key_hex: Some(pub_hex),
                has_private: false,
            }),
            (None, None) => Err(GmsslValueError::new_err("SM2 密钥句柄至少需要私钥或公钥")),
        }
    }

    /// 加密，返回裸 C1C3C2（只需公钥）。
    fn encrypt<'py>(&self, py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.encrypt_impl(data)?))
    }

    /// 解密裸 C1C3C2（两候选试解）。
    fn decrypt<'py>(&self, py: Python<'py>, ciphertext: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.decrypt_impl(ciphertext)?))
    }

    /// 签名，返回裸 r‖s（64 字节）。
    fn sign<'py>(&self, py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.sign_impl(data)?))
    }

    /// 校验裸 r‖s 签名。
    fn verify(&self, data: &[u8], signature: &[u8]) -> PyResult<bool> {
        self.verify_impl(data, signature)
    }
}

// ------------------------------------------------------------------ 自由函数

/// 生成密钥对，返回 `(private_key_hex, 130 字符 public_key_hex)`。
#[pyfunction]
pub fn sm2_generate() -> PyResult<(String, String)> {
    sm_core::sm2::generate_key_pair().map_err(core_err)
}

/// SM2 加密，返回裸 C1C3C2；明文上限 255 字节（绑定层保留的限制）。
#[pyfunction]
pub fn sm2_encrypt_raw<'py>(
    py: Python<'py>,
    public_key_hex: &str,
    data: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let pub_hex = parse_point(public_key_hex).map_err(core_err)?;
    if data.len() > MAX_PLAINTEXT_BYTES {
        return Err(GmsslValueError::new_err(
            "SM2 明文上限 255 字节（兼容既有 gmssl-fast 行为保留的限制）",
        ));
    }
    let ct_hex = sm_core::sm2::encrypt(data, &pub_hex, 1).map_err(core_err)?;
    let raw = from_hex(&ct_hex).ok_or_else(|| GmsslValueError::new_err("SM2 加密输出非法"))?;
    Ok(PyBytes::new(py, &raw))
}

/// SM2 解密裸 C1C3C2（两候选试解）。
#[pyfunction]
pub fn sm2_decrypt_raw<'py>(
    py: Python<'py>,
    private_key_hex: &str,
    public_key_hex: Option<&str>,
    ciphertext: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let handle = Sm2KeyHandle::new(Some(private_key_hex), public_key_hex)?;
    Ok(PyBytes::new(py, &handle.decrypt_impl(ciphertext)?))
}

/// SM2 签名，返回裸 r‖s（64 字节）。
#[pyfunction]
pub fn sm2_sign_raw<'py>(
    py: Python<'py>,
    private_key_hex: &str,
    public_key_hex: Option<&str>,
    data: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let handle = Sm2KeyHandle::new(Some(private_key_hex), public_key_hex)?;
    Ok(PyBytes::new(py, &handle.sign_impl(data)?))
}

/// 校验裸 r‖s 签名。
#[pyfunction]
pub fn sm2_verify_raw(public_key_hex: &str, data: &[u8], signature: &[u8]) -> PyResult<bool> {
    let handle = Sm2KeyHandle::new(None, Some(public_key_hex))?;
    handle.verify_impl(data, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 冻结的 golden 公钥，与 `tests/golden.py` 的 `GOLDEN_SM2_PUB` 一致。
    const GOLDEN_POINT: &str = "046574bf3f968a9fc217ce48f65543c64be1a6a8dc8325ffed3125e425fb09626\
b3996ca6e16bc109c3e43a1133a2c16485f4f67dd0d8dded6b837f4e9dca2ea21";

    #[test]
    fn parse_point_accepts_128_and_130_chars() {
        let expected = GOLDEN_POINT.to_ascii_lowercase();
        assert_eq!(parse_point(GOLDEN_POINT).unwrap(), expected);
        assert_eq!(parse_point(&GOLDEN_POINT[2..]).unwrap(), expected);
        assert_eq!(
            parse_point(&GOLDEN_POINT.to_ascii_uppercase()).unwrap(),
            expected
        );
    }

    #[test]
    fn parse_point_rejects_compressed_offcurve_and_non_hex() {
        let compressed = format!("02{}", &GOLDEN_POINT[2..66]);
        assert!(parse_point(&compressed).is_err());
        assert!(parse_point(&format!("04{}", "00".repeat(64))).is_err());
        assert!(parse_point(&"zz".repeat(64)).is_err());
        assert!(parse_point(&format!("05{}", &GOLDEN_POINT[2..])).is_err());
    }

    #[test]
    fn parse_scalar_rejects_short_and_non_hex() {
        assert!(parse_scalar(&"ab".repeat(31)).is_err());
        assert!(parse_scalar(&"zz".repeat(32)).is_err());
    }
}
