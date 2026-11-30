import socket

import pytest

import secraft as sec


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_ssh_no_password():
    r = sec.ssh("127.0.0.1", port=_closed_port(), user="root")
    assert r.failed
    assert "password" in r.error


def test_ssh_missing_wordlist():
    r = sec.ssh("127.0.0.1", port=_closed_port(), user="root",
                wordlist="./nope.txt")
    assert r.failed


def test_ssh_closed_port():
    r = sec.ssh("127.0.0.1", port=_closed_port(), user="root",
                password="123456", timeout=1.0)
    assert r.failed
    assert "cannot connect" in r.error


def test_ftp_closed_port():
    r = sec.ftp("127.0.0.1", port=_closed_port(), user="anonymous",
                password="a@b.com", timeout=1.0)
    assert r.failed


def test_http_basic_success(http_server):
    base, _port = http_server

    # 本地测试服务器对所有请求都回 200，说明它压根没做 Basic 认证
    r = sec.http_basic(base + "/", user="admin", password="123456")
    assert r.ok
    assert "unauthenticated" in r.message


def test_http_basic_no_password(http_server):
    base, _port = http_server
    r = sec.http_basic(base + "/", user="admin")
    assert r.failed
