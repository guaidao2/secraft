"""Banner fingerprint parsing."""

import secraft as sec


def test_openssh_with_distro():
    d = sec.identify("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")
    assert d["product"] == "OpenSSH"
    assert d["version"] == "8.2p1"
    assert d["os"] == "Ubuntu"


def test_vsftpd():
    d = sec.identify("220 (vsFTPd 3.0.3)")
    assert d["product"] == "vsftpd"
    assert d["version"] == "3.0.3"


def test_postfix_and_dovecot():
    assert sec.identify("220 mail.example.com ESMTP Postfix")["product"] == "Postfix"
    assert sec.identify("+OK Dovecot ready.")["product"] == "Dovecot"


def test_http_server_header():
    d = sec.identify("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n")
    assert d["product"] == "nginx"
    assert d["version"] == "1.18.0"
    assert d["os"] == "Ubuntu"


def test_mysql_version_far_from_name():
    d = sec.identify("J\x00\x00\x00\x0a5.7.33-log\x00")
    assert d["product"] in ("MySQL", "")
    if d["product"] == "MySQL":
        assert d["version"] == "5.7.33"


def test_unknown_banner_keeps_raw():
    r = sec.fingerprint("totally custom greeting v1")
    assert r.ok
    assert r.data["product"] == ""
    assert "custom greeting" in r.data["raw"]


def test_fingerprint_from_banner_result():
    from secraft.result import Result

    res = Result(action="banner", target="h", status="ok",
                 data=[{"port": 22, "state": "open", "service": "ssh",
                        "banner": "SSH-2.0-OpenSSH_8.9p1"}])
    out = sec.fingerprint(res)
    assert out.data[0]["product"] == "OpenSSH"
    assert out.data[0]["port"] == 22


def test_empty_banner_is_empty():
    assert sec.fingerprint("").empty
