"""JWT decode / none / sign / crack."""

import time

import secraft as sec


def _token(secret="secret123", **claims):
    payload = {"sub": "admin"}
    payload.update(claims)
    return sec.jwt.sign(payload, secret).data["token"]


def test_sign_then_decode():
    token = _token()
    r = sec.jwt.decode(token)
    assert r.ok
    assert r.data["algorithm"] == "HS256"
    assert r.data["payload"]["sub"] == "admin"
    assert r.data["expired"] is False


def test_decode_flags_expired():
    token = _token(exp=int(time.time()) - 60)
    assert sec.jwt.decode(token).data["expired"] is True


def test_malformed_token_is_result_not_raise():
    r = sec.jwt.decode("not-a-jwt")
    assert r.failed
    r2 = sec.jwt.decode("a.b.c")
    assert r2.failed


def test_none_alg_forgery():
    token = _token()
    r = sec.jwt.none(token, {"sub": "root"})
    assert r.ok
    forged = r.data["token"]
    assert forged.endswith(".")
    assert sec.jwt.decode(forged).data["payload"]["sub"] == "root"
    assert sec.jwt.decode(forged).data["algorithm"] == "none"


def test_crack_finds_secret():
    token = _token("hunter2")
    r = sec.jwt.crack(token, passwords=["a", "b", "hunter2"])
    assert r.found
    assert r.data["secret"] == "hunter2"


def test_crack_misses():
    token = _token("hunter2")
    r = sec.jwt.crack(token, passwords=["a", "b"])
    assert r.empty


def test_crack_without_candidates_fails():
    r = sec.jwt.crack(_token())
    assert r.failed


def test_sign_rejects_unknown_alg():
    r = sec.jwt.sign({"a": 1}, "k", algorithm="RS256")
    assert r.failed


def test_hs512_roundtrip():
    t = sec.jwt.sign({"x": 1}, "k", algorithm="HS512")
    assert sec.jwt.decode(t.data["token"]).data["algorithm"] == "HS512"
    assert sec.jwt.crack(t.data["token"], passwords=["k"]).found


def test_crack_rejects_bad_max_tries():
    token = _token()
    assert sec.jwt.crack(token, passwords=["a"], max_tries=0).failed
    assert sec.jwt.crack(token, passwords=["a"], max_tries=-1).failed
