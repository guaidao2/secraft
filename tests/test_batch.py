"""Batch: many targets in, one object out."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import secraft as sec
from secraft.batch import as_targets


class _Server(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def web_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


def test_as_targets_from_list_string_and_file(tmp_path):
    assert as_targets("10.0.0.1") == ["10.0.0.1"]
    assert as_targets(["10.0.0.1", " 10.0.0.2 "]) == ["10.0.0.1", "10.0.0.2"]
    assert as_targets(("10.0.0.1",)) == ["10.0.0.1"]

    path = tmp_path / "targets.txt"
    path.write_text("# comment\n10.0.0.1\n\n10.0.0.2\n", encoding="utf-8")
    assert as_targets(str(path)) == ["10.0.0.1", "10.0.0.2"]

    with pytest.raises(ValueError):
        as_targets([])
    with pytest.raises(ValueError):
        as_targets("")


def test_portscan_many_targets_returns_batch(web_server):
    host, port = web_server.split(":")
    b = sec.portscan([host, "127.0.0.2"], ports=[int(port)], timeout=0.5)
    assert isinstance(b, sec.Batch)
    assert len(b) == 2
    assert b.counts["ok"] == 1
    assert b.partial is True          # one hit, one nothing
    assert "127.0.0.2" in b
    assert b.open_ports[host] == [int(port)]
    assert "127.0.0.2" not in b.open_ports


def test_single_target_still_returns_result(web_server):
    host, port = web_server.split(":")
    r = sec.portscan(host, ports=[int(port)], timeout=0.5)
    assert isinstance(r, sec.Result)
    assert int(port) in r.ports


def test_batch_index_by_target(web_server):
    host, port = web_server.split(":")
    b = sec.portscan([host, "127.0.0.2"], ports=[int(port)], timeout=0.5)
    assert b[host].target.startswith(host)
    assert b[0] is b.items[0]
    with pytest.raises(KeyError):
        b["10.9.9.9"]


def test_portscan_accepts_file(tmp_path, web_server):
    host, port = web_server.split(":")
    path = tmp_path / "t.txt"
    path.write_text(f"{host}\n127.0.0.2\n", encoding="utf-8")
    b = sec.portscan(str(path), ports=[int(port)], timeout=0.5)
    assert isinstance(b, sec.Batch) and len(b) == 2


def test_banner_many_targets(web_server):
    host, port = web_server.split(":")
    b = sec.banner([host, "127.0.0.2"], ports=[int(port)], timeout=0.5)
    assert isinstance(b, sec.Batch)
    assert len(b) == 2


def test_batch_render_and_dict(web_server):
    host, port = web_server.split(":")
    b = sec.portscan([host], ports=[int(port)], timeout=0.5)
    text = b.render()
    assert "portscan batch" in text
    d = b.to_dict()
    assert d["counts"]["ok"] == 1 and len(d["items"]) == 1
    assert bool(b) is True


def test_batch_open_ports_uses_state(monkeypatch):
    from secraft.batch import Batch
    from secraft.result import Result

    r = Result(action="banner", target="10.0.0.5", status="ok",
               data=[{"port": 22, "state": "open", "service": "ssh",
                      "banner": "SSH-2.0-OpenSSH"}])
    b = Batch("banner", [r])
    assert b.open_ports == {"10.0.0.5": [22]}


def test_as_targets_binary_file_is_an_error(tmp_path):
    path = tmp_path / "targets.bin"
    path.write_bytes(b"\xff\xfe\x00\x01\x02\x03")
    with pytest.raises(ValueError):
        as_targets(str(path))


def test_portscan_workers_budget_not_exceeded(monkeypatch):
    import importlib

    mod = importlib.import_module("secraft.net.portscan")
    calls = []

    def fake_scan(host, ports, timeout, workers):
        calls.append(workers)
        from secraft.result import Result
        return Result(action="portscan", target=host, status="empty")

    monkeypatch.setattr(mod, "_scan_core", fake_scan)
    import secraft as sec

    b = sec.portscan(["h1", "h2", "h3", "h4", "h5"], workers=4,
                     hosts_at_once=8)
    # The budget is concurrency, not total calls: at most 4 hosts at once,
    # each with 1 probe, never 8 hosts x 1.
    assert max(calls) == 1
    assert b.params["hosts_at_once"] <= 4

    calls.clear()
    sec.portscan(["h1"], workers=64, hosts_at_once=8)
    assert calls == [64]      # a single host gets the whole budget


def test_brute_protocol_accepts_host_list():
    b = sec.ssh(["127.0.0.1", "127.0.0.2"], password="x", timeout=0.2,
                workers=1)
    assert isinstance(b, sec.Batch)
    assert len(b) == 2
    assert all(item.action.startswith("ssh") for item in b.items)


def test_brute_run_accepts_host_list():
    b = sec.brute.run("redis", ["127.0.0.1", "127.0.0.2"], password="x",
                      timeout=0.2, workers=1)
    assert isinstance(b, sec.Batch) and len(b) == 2


def test_brute_single_host_still_result():
    r = sec.redis("127.0.0.1", password="x", timeout=0.2, workers=1)
    assert isinstance(r, sec.Result)


def test_bad_target_list_returns_result_not_raise():
    r = sec.ssh([], password="x")
    assert isinstance(r, sec.Result) and r.failed
    r2 = sec.ssh(["", ""], password="x")
    assert isinstance(r2, sec.Result) and r2.failed


def test_brute_batch_keys_by_host_not_hostport():
    b = sec.ssh(["127.0.0.1:59923", "127.0.0.2"], password="x", timeout=0.2,
                workers=1)
    assert b.action == "ssh.brute"
    assert b.targets == ["127.0.0.1", "127.0.0.2"]
    assert "127.0.0.1" in b
    assert "127.0.0.1:59923" in b
    assert b["127.0.0.1"].target.startswith("127.0.0.1:")


def test_single_target_is_trimmed():
    r = sec.ssh(" 127.0.0.1 ", password="x", timeout=0.2)
    assert r.target.startswith("127.0.0.1:")


def test_portscan_hostname_batch_keys_by_host():
    b = sec.portscan(["localhost"], ports=[1], timeout=0.2)
    assert b.targets == ["localhost"]
    assert "localhost" in b
    assert b["localhost"].target.startswith("localhost")


def test_portscan_cidr_batch_expands_to_hosts():
    b = sec.portscan(["127.0.0.0/30"], ports=[1], timeout=0.2)
    assert b.targets == ["127.0.0.1", "127.0.0.2"]


def test_http_batch_keys_by_url():
    b = sec.http_basic(["http://example.invalid"], password="x", timeout=0.2,
                       workers=1)
    assert b.targets == ["http://example.invalid"]


def test_single_target_with_port_is_split():
    r = sec.ssh("127.0.0.1:59923", password="x", timeout=0.2)
    assert r.target == "127.0.0.1:59923"


def test_expand_targets_cidr_and_range():
    from secraft.batch import expand_targets

    assert expand_targets("127.0.0.0/30") == ["127.0.0.1", "127.0.0.2"]
    assert expand_targets("10.0.0.5-7") == ["10.0.0.5", "10.0.0.6",
                                            "10.0.0.7"]
    assert expand_targets("10.0.0.1-10.0.0.3") == ["10.0.0.1", "10.0.0.2",
                                                   "10.0.0.3"]
    assert expand_targets("example.com") == ["example.com"]
    assert expand_targets("http://h:8080/x") == ["http://h:8080/x"]


def test_ping_accepts_cidr_string():
    b = sec.ping("127.0.0.0/30", ports=[1], timeout=0.2)
    assert isinstance(b, sec.Batch)
    assert b.targets == ["127.0.0.1", "127.0.0.2"]


def test_portscan_accepts_range_string():
    b = sec.portscan("127.0.0.1-2", ports=[1], timeout=0.2)
    assert isinstance(b, sec.Batch)
    assert b.targets == ["127.0.0.1", "127.0.0.2"]


def test_bad_cidr_and_range_are_errors_not_hosts():
    from secraft.batch import expand_targets

    for bad in ("10.0.0.0/33", "10.0.0.5-999", "10.0.0.999-1000"):
        with pytest.raises(ValueError):
            expand_targets(bad)

    # A plain string with a slash is a hostname, not a network.
    assert expand_targets("foo/bar") == ["foo/bar"]


def test_bad_range_via_public_api_is_result_error():
    r = sec.portscan("10.0.0.5-999", ports=[1], timeout=0.2)
    assert isinstance(r, sec.Result) and r.failed


def test_ipv6_cidr_is_rejected_with_a_reason():
    r = sec.portscan("2001:db8::/64", ports=[1], timeout=0.2)
    assert isinstance(r, sec.Result) and r.failed
    assert "IPv6" in r.error


def test_malformed_range_shapes_raise():
    from secraft.batch import expand_targets

    for bad in ("1.2.3.4-", "1.2.3.4-abc", "1.2.3.4/abc"):
        with pytest.raises(ValueError):
            expand_targets(bad)
    # A hostname with a dash is still a hostname.
    assert expand_targets("my-host.example.com") == ["my-host.example.com"]


def test_single_address_range_returns_result():
    assert isinstance(sec.portscan("127.0.0.1/32", ports=[1], timeout=0.2),
                      sec.Result)
    assert isinstance(sec.portscan("127.0.0.1-1", ports=[1], timeout=0.2),
                      sec.Result)


def test_brute_run_single_address_range_returns_result():
    r = sec.brute.run("ssh", "127.0.0.1/32", password="x", timeout=0.2,
                      workers=1)
    assert isinstance(r, sec.Result)
    r2 = sec.brute.run("ssh", "127.0.0.1-1", password="x", timeout=0.2,
                       workers=1)
    assert isinstance(r2, sec.Result)
