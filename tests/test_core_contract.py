"""sm-core 迁移后的 gmssl-fast 契约回归（冻结 golden 来自 tests/golden.py）。"""

import pytest

import gmssl_fast
from golden import GOLDEN_SM2_CT, GOLDEN_SM2_PRIV, GOLDEN_SM2_PUB


def test_sm2_plaintext_limit_is_255_bytes_with_clear_message() -> None:
    sm2 = gmssl_fast.SM2(public_key=GOLDEN_SM2_PUB)
    with pytest.raises(gmssl_fast.GmsslValueError, match="255 字节"):
        sm2.encrypt(bytes(256))
    assert len(sm2.encrypt(bytes(255))) == 96 + 255


def test_sm2_binary_plaintext_roundtrip() -> None:
    sm2 = gmssl_fast.SM2(private_key=GOLDEN_SM2_PRIV, public_key=GOLDEN_SM2_PUB)
    data = b"\xff\x00\xfe\x80"
    assert sm2.decrypt(sm2.encrypt(data)) == data


def test_sm2_explicit_key_mismatch_raises_value_error() -> None:
    other = gmssl_fast.SM2.generate()
    sm2 = gmssl_fast.SM2(private_key=GOLDEN_SM2_PRIV, public_key=other.public_key_hex)
    with pytest.raises(gmssl_fast.GmsslValueError, match="不匹配"):
        sm2.sign(b"x")


def test_sm2_decrypt_tampered_ciphertext_raises_value_error() -> None:
    ct = bytearray(GOLDEN_SM2_CT)
    ct[-1] ^= 1
    sm2 = gmssl_fast.SM2(private_key=GOLDEN_SM2_PRIV, public_key=GOLDEN_SM2_PUB)
    with pytest.raises(gmssl_fast.GmsslValueError):
        sm2.decrypt(bytes(ct))


def test_sm2_verify_wrong_signature_length_raises_value_error() -> None:
    sm2 = gmssl_fast.SM2(public_key=GOLDEN_SM2_PUB)
    with pytest.raises(gmssl_fast.GmsslValueError, match="64 字节"):
        sm2.verify(b"x", b"\x00" * 32)
    assert sm2.verify(b"x", bytes(64)) is False


def test_gcm_matches_sm_core_golden_vector() -> None:
    key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    nonce = bytes.fromhex("000102030405060708090a0b")
    ct, tag = gmssl_fast.SM4GCM(key, nonce).encrypt(b"secret", aad=b"hdr")
    assert ct.hex() == "26447be3d4c5"
    assert tag.hex() == "5b8d08182ae6ce412e798b41a96be8cb"
