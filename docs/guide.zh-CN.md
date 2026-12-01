# secraft 用户指南

`secraft` 简化网安工作流：端口扫描、banner、主机发现、Web 探测、DNS 侦察、弱口令检测，都是单个函数调用，并且每次调用都用同一种三态结构回答。

这份文档管用：每个函数做什么、返回什么、怎么串起来。

---

## 1. 安装

```
pip install secraft
```

Python 3.10+。依赖只有 requests、paramiko、pymysql、psycopg2-binary、pymongo、
impacket、cryptoexp。不需要 nmap，不需要外部二进制，不需要 root。

```python
import secraft as sec
```

---

## 2. 三态

每次调用都返回 `Result`，永远不会是 `None`，也绝不把"跑通了"和"什么都没有"
混在一起：

```python
r = sec.portscan("192.168.1.10", ports=[22, 80])

r.ok        # 调用执行了，而且找到了东西
r.empty     # 调用执行了，什么都没有
r.failed    # 调用没能执行；r.error 用人话说明原因
```

`bool(r)` 只在 failed 时为 False。也就是说 `if r:` 回答的是"跑没跑成"，不是
"有没有找到"——后者用 `r.found`。

常用属性：

| 属性 | 含义 |
| --- | --- |
| `r.data` | 载荷：扫描类是 dict 列表，单条事实是 dict |
| `r.text` / `r.content` / `r.status_code` / `r.json()` | 有 HTTP 响应时透传 |
| `r.raw` | 底层 `requests.Response`，需要原物时用 |
| `r.message` | 一行可读结论 |
| `r.reason` | 为什么是这个结论（证据、基线、聚合） |
| `r.error` / `r.hint` | 哪里错了、改什么 |
| `r.params` | 实际跑的时候用的参数 |
| `r.found` | 跑通了并且找到了东西（`r.ok` 的别名） |
| `r.table()` | 把 r.data 渲染成对齐的表格，`limit=` / `columns=` 可控 |
| `r.to_dict()` | 可直接 JSON 化的字典 |

自带渲染：

```python
print(r)
# ── portscan 192.168.1.10 ───────────────────────────────
#  Status   done
#  Elapsed  0.31s   engine connect
#  Message  2 port(s) open
#  Result   22 ssh  80 http
```

这一行摘要是故意压短的：八条之后就是省略号。要看全部，跟它要表格：

```python
r = sec.subdomain("example.com")
print(r.table())
# sub                ips
# -----------------  -----------------------
# ad.example.com     104.1.2.3, 104.1.2.4
# api.example.com    104.1.2.5
# … (55 rows, showing 20)

print(r.table(columns=["sub"], limit=5))   # 少几列、少几行
b.table()                                  # Batch 版，多一列 host
```

单元格超过 48 字（`max_col`）会被截断加省略号，嵌套字段不会把对齐冲垮。
命令行上同一个选择是个开关：`--table` 出表格，`--json` 出机器可读的结果。

---

## 3. 单目标与多目标

单目标返回 `Result`，多目标返回 `Batch`：

```python
r = sec.portscan("192.168.1.10")                     # Result
b = sec.portscan(["192.168.1.10", "192.168.1.11"])   # Batch
```

规则是"一台主机给 Result，多台给 Batch"：`"10.0.0.1/32"` 和 `"10.0.0.1-1"`
只展开出一台，返回 `Result`；列表或文件哪怕只有一行，也返回 `Batch`。

所有吃主机的扫描/发现/口令函数都接受：

- 单个字符串：`"192.168.1.10"`、`"example.com"`、`"192.168.1.0/24"`、
  `"192.168.1.10-20"`
- 列表：`["10.0.0.1", "10.0.0.2"]`
- 地址范围：`"10.0.0.5-10"` 或 `"10.0.0.5-10.0.0.20"`
  （网段/范围写错会直接报错，不会被当成主机名；单次上限 256 个地址）
- 文件，一行一个目标（`#` 开头是注释）

`Batch` 不装成 `Result`，因为要问的问题不一样：

```python
b.items              # [Result, Result]
b.open_ports         # {"192.168.1.10": [22, 80]}
b.counts             # {"ok": 1, "empty": 1, "error": 0}
b.partial            # 目标结果不一致时为 True
b.failures           # 出错的那几个 Result
"192.168.1.10" in b  # 这个目标在不在批量里（不是端口在不在）
b["192.168.1.10"]    # 该主机的 Result
print(b)             # 一行一台
b.table()            # 所有行打成表格，多一列 host
```

---

## 4. 网络

### `sec.portscan(target, ports=None, timeout=1.0, workers=200, hosts_at_once=4)`

TCP 连接扫描，不需要权限，不依赖 nmap。

```python
sec.portscan("10.0.0.5")                          # 约 90 个常见 TCP 端口
sec.portscan("10.0.0.5", ports="1-1024")
sec.portscan("10.0.0.5", ports="all")
sec.portscan("10.0.0.0/24", ports=[22, 80, 443])  # 返回 Batch
```

`workers` 是总探测预算，会在并发的主机之间分摊。

### `sec.synscan(target, ports=None, timeout=2.0, fallback=True)`

原生 SYN 半开扫描，用库自己的组包代码。只在 Linux + root（或 CAP_NET_RAW）
下生效，其它环境退回连接扫描，并在 `r.engine` 里明说（`connect(fallback)`）。

### `sec.banner(target, ports=None, timeout=2.0, hosts_at_once=4)`

读取每个开放端口自报家门的内容，并解析成产品指纹。

```python
r = sec.banner("10.0.0.5", ports=[22, 80])
r.data[0]["fingerprint"]["product"]   # "OpenSSH"
```

先连上的服务（SSH、SMTP、POP3、IMAP、FTP、Telnet、MySQL）被动读取；沉默的端口
再按 HTTP 探测，TLS 端口按 TLS 探测。

### `sec.ping(target, ports=None, timeout=1.0, workers=6, hosts_at_once=8)`

TCP 主机发现，不用 ICMP，不需要 root。`ports` 和 `sec.portscan` 同一套语法；
默认探测 80、443、22、445、3389、8080。

```python
r = sec.ping("10.0.0.5")
r = sec.ping("10.0.0.5", ports="22,445")
r.data["alive"]      # True
r.data["evidence"]   # "port 445 answered with RST (could be an intermediary)"
```

开放端口是强证据，RST 说明对面有东西在应答。完全沉默报"过滤或下线"，绝不
直接判死。

### `sec.fingerprint(banner)`

解析你手里已有的 banner，或者一整个 banner 的 `Result`。

### `sec.tcp(host, port, timeout=5.0)` / `sec.udp(host, port, timeout=2.0)`

给这里没有客户端的服务用裸 socket。

```python
with sec.tcp("10.0.0.5", 6379) as c:
    print(c.request(b"PING\r\n").data)     # b"+PONG\r\n"
```

这是"一切皆 Result"的例外之一：它们返回连接对象，带 `.connected`、`.failed`、
`.ok`、`.error`、`.hint` 和 `send/recv/request/close`。参数非法抛 `ValueError`。
另一个构造型 API 是 `sec.serve`，端口绑不上时抛 `OSError`。

---

## 5. 侦察

### `sec.dns`

自己拼报文的解析器：A、AAAA、NS、CNAME、MX、TXT、SOA、SRV、PTR，以及 AXFR。

```python
sec.dns.a("example.com")
sec.dns.mx("example.com")
sec.dns.axfr("example.com")          # 域传送尝试
sec.dns.a("example.com", server="8.8.8.8")
```

### `sec.subdomain(domain, words=None, wordlist=None, workers=30, timeout=2.0, server=None, check_wildcard=True)`

```python
r = sec.subdomain("example.com", wordlist="subdomains.txt")
r.data      # [{"name": "mail.example.com", "type": "A", "value": "1.2.3.4"}]
```

先做泛解析检测；会轮换地址的泛解析会如实报告，而不是静默制造噪声。

---

## 6. Web

### `sec.http`

```python
r = sec.http.get("https://example.com")
r = sec.http.post(url, data={"user": "a"}, headers={...}, timeout=10,
                  verify=False, allow_redirects=True, params={...})
```

`requests` 认识的任何关键字都能透传（`params`、`cookies`、`proxies`、
`files`）。拼错的关键字抛 `TypeError`，不会还你一个没人打印的 Result。

### `sec.web.session(base_url="", headers=None, timeout=10, verify=False, auth=None)`

跨请求保持 cookie 的会话。

```python
with sec.web.session("http://10.0.0.5") as s:
    s.post("/login", data={"user": "admin", "pass": "admin"})
    r = s.get("/admin")            # 已登录
    s.cookies                      # {"PHPSESSID": "..."}
    s.set_cookie("role", "admin")  # 不起请求直接塞一个
```

### `sec.web.diff(left, right, similarity_floor=0.90, size_tolerance=None)`

比较两个响应，两边都可以是 `Result`、`bytes` 或 `str`。

```python
d = sec.web.diff(base, test)
d.data["changed"], d.data["why"], d.data["similarity"]
# (True, "status,size", 0.42)
```

### `sec.web.fuzz(url, payloads=None, method="GET", keyword="FUZZ", data=None, headers=None, timeout=10, workers=10, baseline="1", baseline_samples=3, include_body=False)`

把一个标记位换成每个 payload，并把每个响应和控制请求比较。

```python
r = sec.web.fuzz("http://10.0.0.5/item?id=FUZZ", payloads="sqli.txt")
[row["payload"] for row in r.data if row["differs"]]
row["why"]     # "reflection" / "status" / "size" / "content"
```

控制请求是真实请求：对会记失败次数、会限流的端点，把 `baseline_samples`
调小，或者传 `baseline=None`。

### `sec.web.poc(raw_request, url=None, auto_submit=True)`（也叫 `sec.csrf.poc`）

把抓到的请求生成自动提交的 HTML 表单，用于 CSRF 检查。

```python
html = sec.csrf.poc(raw_http_text).data["html"]
```

JSON 和 multipart body 会明确报错：普通表单还原不了它们。

### `sec.serve(host="127.0.0.1", port=0, response=b"ok", status=200, timeout=10)`

临时 HTTP 服务，记录每个收到的请求，用来收回调和自测。

```python
with sec.serve() as srv:
    sec.http.get(srv.url + "/probe")
    srv.requests[0]["path"]     # "/probe"
```

端口绑不上时抛 `OSError`。

---

## 7. 弱口令

十五个协议，一套骨架：`ssh`、`ftp`、`smtp`、`pop3`、`imap`、`telnet`、`redis`、
`mysql`、`postgres`、`mongodb`、`smb`、`ldap`、`mssql`、`http_basic`、`http_form`。

```python
sec.ssh("10.0.0.5", user="root", password="toor")
sec.ssh("10.0.0.5", user=["root", "admin"], wordlist="pass.txt", workers=16)
sec.mysql("10.0.0.5", user="root", passwords=["", "root", "123456"])
sec.ssh(["10.0.0.5", "10.0.0.6"], user="root", wordlist="pass.txt")   # Batch
sec.brute.run("ftp", "10.0.0.5", user="admin", wordlist="pass.txt")
sec.brute.supported()   # run() 认的名字
```

每个协议都收 `user`、`password`、`passwords`、`wordlist`、`port`、`timeout`、
`delay`、`max_tries`、`workers`。

- `workers`（默认 16）是全局并发；`workers=1` 严格串行。
- `delay` 是两次尝试**开始**之间的最小间隔，全局生效。
- 命中即停，排队中的尝试会被放弃。
- 目标根本不需要认证时，如实报告"不需要认证"，而不是用第一个密码"撞开"。

---

## 8. 用凭据做事，而不只是验证

`sec.ssh` 回答"这密码对不对"，`sec.shell` 回答"对，然后跑点什么"。

```python
with sec.shell.ssh("10.0.0.5", user="root", password="toor") as s:
    print(s.run("id").data["stdout"])
    s.run_many(["whoami", "uname -a"])
    s.shell()        # 交互：一行一条命令，exit/quit/Ctrl-D 退出
```

```python
with sec.shell.mysql("10.0.0.6", user="root", password="root") as q:
    q.query("select user()").data          # {"columns", "rows", "rowcount", ...}
    q.tables()
    q.shell()        # 交互 SQL，一行一条语句
```

多主机拿到 `Shells` 容器，批量方法返回 `Batch`：

```python
shells = sec.shell.ssh(["10.0.0.5", "10.0.0.6"], user="root", wordlist="pass.txt")
```

`sec.shell.postgres()` 和 `mysql()` 形状相同。

数据形状，两种方言一致：

| 调用 | `r.data` |
| --- | --- |
| `s.run(command)` | `{"command", "stdout", "stderr", "exit_code", "host", "user"}` |
| `s.run_many([...])` | `{"host", "user", "rows": [{"command", "stdout", "exit_code", ...}]}` |
| `q.query(sql)` | `{"statement", "columns", "rows", "rowcount", "host", "user", "database", "dialect"}` |
| `q.query_many([...])` | `{"host", "user", "rows": [{"statement", "columns", "rows", ...}]}` |

命令跑起来但退出码非零是 `empty`（`r.ok` 为假，`r.data` 里仍有输出）；连不上时
会话对象上有 `.failed`/`.error`，之后每次调用都返回同一个原因的失败 Result。

## 9. 加密与令牌

```python
sec.crypto.audit_key(source, effort="normal")   # RSA 脆弱性审计
sec.jwt.decode(token)                            # header/payload、是否过期
sec.jwt.none(token, {"sub": "admin"})            # alg=none 伪造
sec.jwt.crack(token, wordlist="secrets.txt")     # 爆破 HMAC 密钥
sec.jwt.sign({"sub": "admin"}, "secret")         # HS256/384/512
```

---

## 10. 工具

```python
sec.codec.urle("a b")               # URL 编码（urld 解码）
sec.codec.b64e(b"hi")               # base64、hex、gzip、哈希
sec.text.urls(page.text)            # 提取 URL、邮箱、IP、路径
sec.wordlist.load("words.txt")      # 词表、笛卡尔积、合并
sec.log / sec.report / sec.records  # 调用台账与 Markdown 报告
```

词表的 `as_list()` 规则处处一致：传文件路径就读文件，传多行字符串就按行拆，
传列表原样用，裸字符串算一条（绝不按字符拆）。

---

## 11. 脚本同时是一个命令

```python
# tool.py
import secraft as sec

@sec.cli.command
def scan(target, ports: str = "", timeout: float = 1.0):
    """扫描主机的开放端口。"""
    return sec.portscan(target, ports=ports or None, timeout=timeout)

if __name__ == "__main__":
    raise SystemExit(sec.cli.run())
```

```
$ python tool.py scan 10.0.0.5 --ports 1-1024
$ python tool.py scan 10.0.0.5 --json | jq .data
$ echo $?          # 0 命中、1 空、2 失败
```

参数从签名生成：类型注解决定 argparse 类型，默认值让它可选，`bool` 变成
`--flag` / `--no-flag`，`list` 注解会把开关变成可重复的（`--header a --header b`）。
`json`、`command`、`table`、`help` 是保留参数名。

剩下两种情况用两个开关覆盖：

```python
@sec.cli.command(raw=True)        # 命令自己打印输出
def dump(url):
    """把响应正文原样打到 stdout。"""
    r = sec.http.get(url)
    print(r.text)
    return r                      # raw 命令必须返回 Result

sec.cli.run(default="dump")       # `tool.py https://x`，不用写子命令名
```

`raw=True` 给"输出是字节流而不是 Result"的工具用（curl 风格的客户端、文件下载器），
`run()` 这时只负责把返回的 Result 转成退出码。`default=` 让单命令工具更好用：
子命令名可以省略，但显式写出来的已注册名字仍然优先。

### 一个完整的单命令工具

一个 curl 风格的客户端，故意写短：它只负责参数和输出，其余都是库的活。

```python
# curl.py
import json
import sys

import secraft as sec


def _headers(pairs):
    out = {}
    for raw in pairs or []:
        key, sep, value = raw.partition(":")
        if not sep:
            raise ValueError(f"bad header {raw!r}, want 'Name: value'")
        out[key.strip()] = value.strip()
    return out


@sec.cli.command(raw=True)
def curl(url, method: str = "", header: list = None, data: str = "",
         json_body: str = "", user: str = "", insecure: bool = False,
         location: bool = False, include: bool = False, head: bool = False,
         output: str = "", timeout: float = 10.0, fail: bool = False):
    """发一个 HTTP 请求，把响应原样打出来。"""
    verb = method.upper() or ("HEAD" if head else
                              ("POST" if (data or json_body) else "GET"))
    result = sec.http.request(
        verb, url,
        headers=_headers(header) or None,
        json=json.loads(json_body) if json_body else None,
        data=data or None,
        verify=not insecure, allow_redirects=location, timeout=timeout)
    if result.failed:
        print(f"curl: {result.error}", file=sys.stderr)
        return result
    if include or head:
        print(f"< HTTP {result.status_code} {result.raw.reason}")
        for key, value in result.raw.headers.items():
            print(f"< {key}: {value}")
    if head:
        return result
    if output:
        with open(output, "wb") as handle:
            handle.write(result.content)
    else:
        sys.stdout.flush()          # 上面的头是 print()，正文是字节流
        sys.stdout.buffer.write(result.content)
        sys.stdout.buffer.flush()
    return result


if __name__ == "__main__":
    raise SystemExit(sec.cli.run(default="curl"))
```

```
$ python curl.py https://example.com
$ python curl.py https://t/login --method POST --data 'user=a&pass=b'
$ python curl.py https://t/ --header 'X-Forwarded-For: 127.0.0.1' --header 'A: 1'
$ python curl.py https://t/ --insecure --include
$ python curl.py https://t/big.bin --output big.bin
```

两个值得抄走的细节：`header: list = None` 会变成可重复开关；写字节前先
`sys.stdout.flush()`——`print()` 和 `sys.stdout.buffer` 是两个缓冲，不 flush 的话
正文会跑到响应头前面。

---

## 12. 配方

**扫一个网段**

```python
for item in sec.ping("10.0.0.0/24").items:
    if item.data["alive"]:
        print(item.data["host"])
```

**服务清单**

```python
b = sec.banner("10.0.0.0/24", ports=[22, 80, 443, 445])
for row in b.data:
    print(row["host"], row["port"], row["fingerprint"]["product"])
```

**联合注入，手写版**

```python
def q(value, param="id"):
    return sec.http.get("http://t/item.php", params={param: value})

def columns(param="id", limit=15):
    for n in range(1, limit + 1):
        r = q(f"1 ORDER BY {n}", param)
        if r.failed or "error" in r.text.lower():
            return n - 1

def extract(expr, param="id"):
    n = columns(param)
    payload = f"-1 UNION SELECT {','.join(['NULL'] * (n - 1))},{expr}"
    return q(payload, param).text
```

**登录后测试**

```python
with sec.web.session("http://t") as s:
    s.post("/login", data={"user": "admin", "pass": "admin"})
    base = s.get("/item?id=1")
    test = s.get("/item?id=1'")
    print(sec.web.diff(base, test).data["why"])
```

**批量撞库并出报告**

```python
b = sec.ssh(["10.0.0.5", "10.0.0.6"], user="root", wordlist="pass.txt",
            workers=8, delay=0.2)
for item in b.items:
    if item.found:
        print(item.data[0]["user"], item.data[0]["password"])
print(sec.report())
```

---

## 13. 用之前该知道的限制

- SYN 扫描需要 Linux + root，其它环境退回连接扫描。
- banner 是服务自报的，可以是假的；指纹只能识别规则表里有的形状。
- `fuzz` 报的是差异，不是漏洞：它没有 payload 语义、没有编码归一化、没有带外验证。
- `http_form` 靠和"故意错一次"的响应比较来判断登录是否成功，成功与失败渲染一样的站点会骗过它。
- `http_basic` 把不带凭据的 2xx 当作未授权访问。
- DNS 解析器是手写的：没有 DNSSEC，没有 DoH/DoT。
- `subdomain` 的泛解析只比一次随机探测，轮换地址的泛解析仍会有噪声。
- 扫描与主机发现不支持 IPv6。
- `sec.ping` 不发 ICMP：丢 TCP 但回 ICMP 的主机会显示为下线。
- 这里没有扫描器：没有漏洞库、没有模板引擎、没有利用链。

只在你拥有或获授权的系统上使用这些函数。

---

## 14. 功能在哪

```
sec.portscan / synscan / banner / ping / fingerprint / tcp / udp
sec.dns.* / subdomain
sec.http / sec.web.{session,diff,fuzz,poc} / sec.serve / sec.raw
sec.{ssh,ftp,smtp,pop3,imap,telnet,redis,mysql,postgres,mongodb,smb,ldap,mssql,http_basic,http_form}
sec.brute.{run,supported}
sec.shell.ssh / sec.shell.mysql / sec.shell.postgres
sec.crypto / sec.jwt / sec.codec / sec.text / sec.wordlist
sec.log / sec.report / sec.records / sec.clear_log
sec.Batch / sec.Result / sec.Status
sec.cli.command / sec.cli.run
```
