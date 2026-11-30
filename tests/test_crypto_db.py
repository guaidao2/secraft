"""新协议（数据库 / impacket）与 crypto 审计的测试。"""

import socket

import pytest

import secraft as sec
from secraft.brute.base import AuthFailed, brute


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_supported_covers_db_and_windows():
    names = sec.brute.supported()
    for expected in ("mysql", "postgres", "mongodb", "smb", "ldap", "mssql"):
        assert expected in names


@pytest.mark.parametrize("name,kwargs", [
    ("mysql", {"port": _closed_port()}),
    ("postgres", {"port": _closed_port()}),
    ("mongodb", {"port": _closed_port()}),
    ("smb", {"port": _closed_port()}),
    ("ldap", {"port": _closed_port()}),
    ("mssql", {"port": _closed_port()}),
])
def test_new_protocols_on_closed_port_never_raise(name, kwargs):
    func = getattr(sec, name)
    r = func("127.0.0.1", password="x", timeout=0.5, **kwargs)
    assert isinstance(r.failed, bool)
    assert r.action


def test_brute_skeleton_shared_by_new_protocols():
    """新协议也走同一个三态骨架。"""
    from secraft.brute.base import NoAuth

    def attempt(user, pwd):
        raise NoAuth()

    r = brute("t", "mysql", "h", 3306, ["root"], ["x"], attempt, 1.0)
    assert r.found and "no authentication" in r.message


# ---------------------------------------------------------------- crypto


def test_crypto_audit_weak_modulus(weak_key):
    r = sec.crypto.audit_key(weak_key["n"], effort="quick")
    assert r.ok
    assert r.found
    assert r.data["n_bits"] < 1024
    # 511 位和 512 位在 cryptoexp 里是两个不同的 finding id
    ids = {f["id"] for f in r.data["findings"]}
    assert ids & {"n_bits_small", "n_bits_very_small"}, ids


def test_crypto_audit_pem_text(weak_key):
    cryptoexp = pytest.importorskip("cryptoexp")
    from cryptoexp import keys

    pem = keys.pem_wrap("PUBLIC KEY", cryptoexp.rsa_public_der(
        weak_key["n"], weak_key["e"]))
    r = sec.crypto.audit_key(pem, effort="quick")
    assert r.found


def test_crypto_audit_pem_file(weak_key, tmp_path):
    cryptoexp = pytest.importorskip("cryptoexp")
    from cryptoexp import keys

    path = tmp_path / "pub.pem"
    path.write_text(keys.pem_wrap(
        "PUBLIC KEY", cryptoexp.rsa_public_der(weak_key["n"], weak_key["e"])),
        encoding="utf-8")
    r = sec.crypto.audit_key(str(path), effort="quick")
    assert r.found


def test_crypto_bad_effort(weak_key):
    r = sec.crypto.audit_key(weak_key["n"], effort="turbo")
    assert r.failed
    assert "effort" in r.error


def test_crypto_garbage_input():
    r = sec.crypto.audit_key("这不是一个密钥")
    assert r.failed


def test_crypto_empty_input():
    r = sec.crypto.audit_key("")
    assert r.failed


def test_crypto_fingerprint_accepts_pem(weak_key, tmp_path):
    cryptoexp = pytest.importorskip("cryptoexp")
    from cryptoexp import keys

    path = tmp_path / "pub.pem"
    path.write_text(keys.pem_wrap(
        "PUBLIC KEY", cryptoexp.rsa_public_der(weak_key["n"], weak_key["e"])),
        encoding="utf-8")
    r = sec.crypto.fingerprint(str(path))
    assert r.ok
    assert r.message.startswith("SHA256:")
    # PEM 与直接给模数应该得到同一个指纹
    assert sec.crypto.fingerprint(weak_key["n"]).message == r.message
