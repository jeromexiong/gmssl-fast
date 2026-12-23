# gmssl-fast

基于纯 Rust 核心 [`sm-core`](https://github.com/jeromexiong/sm-crypto-x)（RustCrypto SM2/SM3/SM4 + SM4-GCM）的国密算法（SM2 / SM3 / SM4）Python 扩展：
**静态编译进 wheel、零系统依赖、`pip install` 即用** —— 安装不需要预装任何系统库或编译器。

- **只暴露裸格式**：SM2 密文 = 裸 C1C3C2，签名 = 裸 `r‖s`（64 字节）。曲线参数、ZA 拼装、
  摘要推导、格式转换、PKCS7 填充、IV 拼接全部在库里，业务代码只需 `import gmssl_fast`。
- **兼容层** `gmssl_fast.compat`：类名与静态方法签名对齐存量 `snowland-smx` 版实现，
  迁移时把原算法模块缩成几行 re-export 即可，调用方零改动。

## 安装

```bash
pip install gmssl-fast          # abi3 wheel（cp38+），Python ≥ 3.8
```

CI 产出 **8 个 wheel**，全部原生构建，且每个轮子都经过「装真轮子 + 跑完整测试」验证：

| 平台 | 架构 / libc |
|---|---|
| Linux | x86_64、aarch64（各含 glibc 与 musl 两套） |
| macOS | arm64、x86_64 |
| Windows | x64、arm64 |

其他平台走源码安装：`pip install gmssl-fast` 会从 sdist 用 Rust 工具链现场构建。
实测标签：glibc 轮子是 **`manylinux_2_17`（manylinux2014）**，
即 CentOS 7 及以上都能直接用；musl 轮子是 **`musllinux_1_2`**（Alpine 3.12+）。

## 快速开始

```python
import gmssl_fast

# --- SM3 ---
gmssl_fast.sm3_hex(b"abc")                       # 64 字符十六进制

# --- 密码（格式 salt$hash）---
stored = gmssl_fast.sm3_password_hash("admin123")
gmssl_fast.sm3_password_verify("admin123", stored)   # True

# --- SM4-CBC（返回 iv(16)‖ciphertext）---
key = bytes.fromhex("0123456789abcdeffedcba9876543210")
sm4 = gmssl_fast.SM4(key, mode="cbc")            # 也可 mode="ctr" / "ecb"
blob = sm4.encrypt(b"hello")
sm4.decrypt(blob)                                # b"hello"

# --- SM4-GCM（带完整性校验）---
gcm = gmssl_fast.SM4GCM(key, b"\x00" * 12)       # nonce 强制 12 字节
ciphertext, tag = gcm.encrypt(b"hello")          # tag 固定 16 字节
gcm.decrypt(ciphertext, tag)                     # 失败抛 GmsslAuthError

# --- SM2 ---
pair = gmssl_fast.SM2.generate()
sm2 = gmssl_fast.SM2(private_key=pair.private_key_hex, public_key=pair.public_key_hex)
ciphertext = sm2.encrypt(b"short")               # 明文上限 255 字节
sm2.decrypt(ciphertext)                          # b"short"
signature = sm2.sign(b"message")                 # 64 字节裸 r‖s
sm2.verify(b"message", signature)                # True
```

公钥接受 **128**（`X‖Y`）与 **130**（`04‖X‖Y`）两种输入；只给私钥时库会自行派生公钥。

## 已知行为（务必读）

1. **SM2 明文上限 255 字节**：`gmssl-fast` 绑定层为兼容既有行为保留 255 字节上限（超限抛
   `GmsslValueError`，消息含 255 字节）；`sm-core` 本身不限制明文长度。长数据请用 `SM4GCM`
   或信封模式。
2. **CBC 不提供完整性保护**：错 IV / 错密钥不会报错，只会解出垃圾明文。需要完整性请用
   `SM4GCM`（失败时抛 `GmsslAuthError`）。
3. **源码构建需要 Rust 工具链**（wheel 不需要）。

## 从其他实现迁移

```python
from gmssl_fast import compat

compat.configure(sm2_public_key=settings.SM2_PUBLIC_KEY, sm4_key=settings.SM4_KEY)

Sm2Cipher = compat.Sm2Cipher
Sm3Cipher = compat.Sm3Cipher
Sm4Cipher = compat.Sm4Cipher
```

之后 `Sm2Cipher.encrypt/decrypt/sign/verify`、`Sm3Cipher.hash/hash_password/verify_password`、
`Sm4Cipher.get_config_key/generate_key/encrypt/decrypt` 的调用方式与原实现一致。

> `Sm2Cipher.decrypt(private_key, ciphertext)` 的旧签名不带公钥：未 `configure` 公钥时由
> `sm-core` 派生公钥；注入公钥会校验公钥与私钥匹配，并省去一次派生。

## 性能

口径：release 构建、一次性大缓冲、每项取多次最快值（`--repeat` 默认 3）；
SM3 / SM4 测吞吐（MiB/s），SM2 测短消息签名 / 验签（ops/s）。测试机为 **Apple M1 Pro
（arm64）**，**CPython 3.14.7**，macOS。复现命令：`python benches/bench.py`
（默认 64 MiB 缓冲 / 2000 次 SM2 / 100 次对照）。

| 操作 | 吞吐 |
|---|---|
| SM3 | 317.9 MiB/s |
| SM4-CBC | 54.7 MiB/s |
| SM4-GCM | 38.2 MiB/s |
| SM2 签名 / 验签 | 5343 / 3097 ops/s |

SM2 的密钥只解析一次并缓存（`Sm2KeyHandle`）。bench 脚本在装有 `snowland-smx` / `gmssl`
时还会输出纯 Python 对照（本机实测 SM3 约 824×、SM4-CBC 约 53×、SM2 签名/验签约 13×/15×）。
**任何对外引用的性能数字都必须来自 `python benches/bench.py`。**

## 维护者信息

**核心依赖**：算法实现来自纯 Rust crate `sm-core`
（`sm-core = { git = "https://github.com/jeromexiong/sm-crypto-x", package = "sm-core", branch = "main" }`），
具体 commit 由 `Cargo.lock` 锁定（`sm-crypto-x` 的 `main` 分支现已包含 `sm-core`）。
升级：`cargo update -p sm-core --git https://github.com/jeromexiong/sm-crypto-x`。

**发布**：推 `v*` 标签即触发 8 平台构建 + 上传（`workflow_dispatch` 只构建、不发）。
走 PyPI **Trusted Publishing（OIDC）**，仓库里**不需要任何 secret**，但目标站要先配好
pending publisher，四项必须对上：项目名 `gmssl-fast` / 仓库 `gmssl-fast` /
workflow `build.yml` / environment `pypi`（pypi.org 与 test.pypi.org 各配一次）。
上传内容是 **8 个 wheel + 1 个 sdist**——sdist 是「其他平台源码安装」的前提，
缺了它那些平台直接装不上。当前发布目标是正式 PyPI；要临时改发 TestPyPI，
在 publish 步加一行 `repository-url: https://test.pypi.org/legacy/` 即可。

同一 tag 还会自动创建 **GitHub Release**（`release` job，与 PyPI 发布并行）：正文取
`CHANGELOG.md` 中该版本条目，附件是本次构建的 8 个 wheel + sdist（`softprops/action-gh-release`）。
发版前在 `CHANGELOG.md` 顶部补好对应版本条目，并把 `pyproject.toml` / `Cargo.toml` 的
`version` 与 tag 对齐（`release` job 会校验，不一致直接失败）。

**开发**：

```bash
maturin develop --release
pytest -q                            # 含存量 golden 与与旧库的双向对拍
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
python scripts/lint_test_asserts.py  # 断言不得依赖概率（CI 也在跑）
```

- **测试断言规则（硬规则）**：随机性（盐 / IV / 临时密钥）只能**注入**后断言，字节级契约
  只对**固定向量**（`GOLDEN_*`）断言。禁止「两次随机值不相等」这类**概率断言**——它们会让
  CI 的红变得随机。`scripts/lint_test_asserts.py` 会机械检查。
- 测试分两层：Rust 单测（格式编解码，不需要 Python）与 Python 测试（API、安全门、对拍）。
- `tests/golden.py` 是冻结的存量数据（密文 / 签名 / 密码哈希 / SM4 块），**任何实现改动都
  必须让它继续通过**。
- `tests/test_cross_legacy.py` 与旧库 `snowland-smx` 做双向对拍；未安装该库时整文件跳过
  （`pip install -e '.[test]'`）。

## 许可

Apache-2.0。算法核心依赖 [`sm-core`](https://github.com/jeromexiong/sm-crypto-x)（MIT），
其下使用 RustCrypto 组件（MIT OR Apache-2.0）。
