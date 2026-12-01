# secraft

[English](README.md) · [用户指南](docs/guide.zh-CN.md)

**secraft 简化网安工作流。**

端口扫描、服务指纹、Web 探测、DNS 信息收集、弱口令，每一样都是一个函数调用；
每次调用返回同一个 `Result` 对象，三态分明：成功、成功但无结果、失败。
写一个一次性脚本，不用在几套库之间来回翻，也不用为"这一步到底成没成"
维护五套判断方式。

它不是 yaklang 那样的新语言，也不打算替代 nmap / nuclei / hydra。
它是胶水层：把常见场景收成一个个能记住的名字。

```python
import secraft as sec

r = sec.portscan("192.168.1.1")
print(r)                    # 直接打印成一张表

if 22 in r.ports:
    sec.ssh("192.168.1.1", user="root", wordlist="pass.txt")
```

只在你拥有或获授权的主机上使用。

## 安装

```bash
pip install secraft
```

Python 3.10+，Windows / Linux / macOS 都能跑。没有 extras：HTTP、DNS、
端口扫描、SSH 检测、原始报文全在一个包里。

## 三十秒上手

```python
import secraft as sec

# 1. 扫端口
r = sec.portscan("192.168.1.1", ports="1-1024")
print(r)
print(r.ports)        # [22, 80, 443]

# 2. 抓 banner
sec.banner("192.168.1.1", ports=r.ports)

# 3. 发 HTTP
r = sec.http.get("https://example.com")
print(r.status_code, r.text[:100])

# 4. 收子域名
sec.subdomain("example.com")

# 5. 自己写 PoC（不用学 YAML）
r = sec.http.get("http://example.com/index.php?id=1'")
if "SQL syntax" in r.text:
    print("疑似注入")

# 6. 收工
print(sec.log())            # 这次到底干了什么
sec.report("report.md")     # 能直接交出去的 Markdown
```

## 为什么结果不是普通 dict

每次调用都返回 `Result`，它有三个状态：

- **成功** —— 跑完了，有结果。
- **成功但无结果** —— 跑完了，但确实什么都没有（比如目标在线、端口全关）。
- **失败** —— 库这边出问题了：没权限、连不上、依赖没装、参数不对。

这三种对应三种完全不同的下一步，所以必须分得清。`print(r)` 会直接告诉你
属于哪一种、依据是什么、下一步建议做什么。

```python
r.ok / r.found / r.empty / r.failed
r.data       # 结构化结果
r.raw        # 底层对象：requests.Response / bytes / ...
r.ports      # 开放端口
22 in r      # 直接判端口
```

## 模块

| 名字 | 能干什么 |
| --- | --- |
| `sec.portscan` | TCP 连接扫描，纯 Python，不依赖 nmap |
| `sec.ping` | 主机发现，走 TCP（开端口或 RST），不需要 root，不用 ICMP |
| `sec.fingerprint` | 把 banner 解析成产品、版本和系统 |
| `sec.synscan` | 原生 SYN 半开扫描（Linux + root；其它环境退回 connect） |
| `sec.banner` | 抓开放端口的 banner |
| `sec.http` | HTTP 请求（requests 封装，`r.raw` 就是 `Response`） |
| `sec.web.session` | 会话保持：登录一次，cookie 和 header 自动带下去 |
| `sec.web.diff` | 比较两个响应：状态码、大小、正文相似度，以及哪里变了 |
| `sec.Batch` | 多目标调用的返回值：`items`、`open_ports[host]`、`counts`、`partial` |
| `sec.raw` | 发原始 HTTP 报文，绕过 requests 的规范化 |
| `sec.fuzz` | 一个 `FUZZ` 标记位批量换 payload，每个响应都和一次控制请求对比 |
| `sec.dns` | 自己拼报文的 DNS 查询 + 域传送（AXFR）检测 |
| `sec.subdomain` | 子域名爆破，带泛解析识别 |
| `sec.ssh` / `sec.ftp` / `sec.smtp` / `sec.pop3` / `sec.imap` / `sec.telnet` / `sec.redis` / `sec.mysql` / `sec.postgres` / `sec.mongodb` / `sec.smb` / `sec.ldap` / `sec.mssql` / `sec.http_basic` / `sec.http_form` | 弱口令检测，也可以统一走 `sec.brute.run("ssh", ...)`；每个都接受主机列表，返回 Batch |
| `sec.shell` | 用凭据做事：SSH 会话 `run`/`shell`，MySQL/PostgreSQL 会话 `query`/`shell` |
| `sec.crypto` | RSA 公钥脆弱性审计（小模数、Wiener、共享素因子……），基于 cryptoexp |
| `sec.jwt` | 解析、伪造 `alg=none`、签名、爆破 HMAC 密钥 |
| `sec.csrf` | 把抓到的请求变成自动提交的 HTML 表单 |
| `sec.serve` | 临时 HTTP 服务，用来收回调、跑自测 |
| `sec.tcp` / `sec.udp` | 裸 socket 收发，应对这里没有客户端的服务 |
| `sec.codec` / `sec.text` / `sec.wordlist` | 编解码、文本提取、词表 |
| `sec.log` / `sec.report` | 调用流水与 Markdown 报告 |

## 会话、比较与多目标

```python
with sec.web.session("http://192.168.1.10") as s:
    s.post("/login", data={"user": "admin", "pass": "admin"})
    base = s.get("/item?id=1")
    test = s.get("/item?id=1'")
    print(sec.web.diff(base, test).data)   # 状态码、大小、相似度、哪里变了

b = sec.portscan(["192.168.1.1", "192.168.1.2"])
print(b.open_ports)        # {'192.168.1.1': [22, 80]}
print(b.partial, b.counts) # True {'ok': 1, 'empty': 1, 'error': 0}
```

单目标返回 `Result`，多目标返回 `Batch`。`Batch` 不装成 `Result`：
`b.open_ports[host]` 回答"哪台机器开了哪些端口"，`"10.0.0.1" in b` 问的是
这个**目标**在不在批量结果里。

## 弱口令：一个骨架，十五个协议

```python
sec.brute.supported()
# ['ftp', 'http-basic', 'http-form', 'imap', 'ldap', 'mariadb', 'mongo',
#  'mongodb', 'mssql', 'mysql', 'pop3', 'postgres', 'postgresql', 'redis',
#  'smb', 'smtp', 'ssh', 'telnet']

sec.ssh("10.0.0.5", user="root", wordlist="pass.txt")
sec.redis("10.0.0.5", wordlist="pass.txt")          # 顺带能识别"未设密码"
sec.mysql("10.0.0.5", user="root", wordlist="pass.txt")
sec.brute.run("postgres", "10.0.0.5", user="postgres", passwords=["123456"])
```

三态在所有协议上一致：撞出来了是成功；试完没撞出来是成功但无结果；
一次真正的认证都没发生（协议对不上、连不上）是失败。
Redis 那种"根本没设密码"会报未授权访问，不会被当成"没撞出来"。

协议覆盖：ssh、ftp、smtp（含 465/587）、pop3、imap、telnet、redis、
http-basic、http-form、mysql、postgres、mongodb、smb、ldap、mssql。

Web、数据库、SMB 这些走成熟驱动（requests / pymysql / psycopg2 /
pymongo / impacket），不自己手写协议：协议细节写错会给假阴性，
而一个会悄悄骗人的功能比没有这个功能更糟。

### 并发

尝试在线程池里跑。`workers` 默认 16，和 hydra 的 `-t` 一个量级，
每个协议都支持：

```python
sec.ssh("10.0.0.5", user="root", wordlist="pass.txt", workers=32)
sec.ftp("10.0.0.5", user="admin", wordlist="pass.txt", workers=1)  # 一条一条来
```

`workers=1` 就是严格串行。数值越大越快，但也越容易触发账户锁定策略或 IDS——
这个取舍留给你，所以它是参数而不是隐藏决定。另外两个旋钮是 `delay`
（两次尝试开始之间的最小间隔，全局生效）和 `max_tries`（试满 N 组就停）。

VNC（要 DES 挑战）和 RDP（NLA）还没做。

## 脚本同时也是一个命令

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

`python tool.py scan 10.0.0.5 --ports 1-1024` 直接能用，`--help` 由签名生成，
`--json` 输出完整 Result 方便接 `jq`，退出码跟随三态（0 命中、1 空、2 失败）。
没有插件系统也没有配置文件：装饰器、`run()`、输出，就这三件。

## 写 PoC 不用学 YAML

nuclei 的模板语法是给它的命令行服务的。在脚本里，判断一个漏洞成没成立，
本来就只有三行：

```python
def thinkphp_rce(url):
    # 故意用原始字符串：普通字符串里 \t 会被解释成制表符
    payload = (
        r"/index.php?s=/Index/\think\app/invokefunction"
        "&function=call_user_func_array&vars[0]=phpinfo&vars[1][]=1"
    )
    r = sec.http.get(url.rstrip("/") + payload)
    return r.ok and "PHP Version" in r.text

if thinkphp_rce("http://example.com"):
    print("可以打")
```

要发畸形包、原始报文，用 `sec.raw`：

```python
def redis_unauth(host, port=6379):
    r = sec.raw.send(host, port, b"PING\r\n")
    return r.ok and "+PONG" in r.text
```

比 YAML 自由，也比 YAML 好调试：写错了就是 Python 报错，有行号。
更多例子见 [examples/poc.py](examples/poc.py)。

## 依赖与许可

七个依赖，全都能在 Windows 上直接装（纯 Python 或有二进制轮子）：

| 包 | 用途 | 许可 |
| --- | --- | --- |
| requests | HTTP | Apache-2.0 |
| paramiko | SSH | LGPL-2.1 |
| pymysql | MySQL / MariaDB | MIT |
| psycopg2-binary | PostgreSQL | LGPL（带例外） |
| pymongo | MongoDB | Apache-2.0 |
| impacket | SMB / LDAP / MSSQL | Apache 1.1 改写版 |
| cryptoexp | 公钥脆弱性审计 | MIT |

- 没有 scapy，没有 nmap，没有 pyyaml，没有 GPL 代码。SYN 扫描自己拼
  IP/TCP，PoC 用 Python 写，不走 YAML。
- 各协议模块惰性 import 驱动，`import secraft` 不会为它们一次性买单。
- SYN 扫描需要原始套接字，所以只有 Linux + root 能用；其它环境自动退回
  connect 扫描，并在结果里写明"回退"，不会假装。
- 本库自身 MIT。

## 已知限制

- **SYN 扫描仅限 Linux + root。** Windows / macOS 上的纯 Python 拿不到原始
  套接字。其它平台或非 root 环境下会退回 connect 扫描，`r.engine` 显示
  `connect(fallback)`；传 `fallback=False` 则直接返回失败并说明原因。
- **一次 CIDR 最多 256 个地址。** 更大的网段会被拒绝，而不是扫一半。
- **banner 是启发式判断。** 会先被动读；没动静的端口再按 HTTP 探一次，
  TLS 端口按 TLS 探一次。需要先发协议特定请求才开口的服务会被判成沉默；
  banner 是服务自报的，可能不准，也可能是故意伪造的。
- **`http_form` 靠响应差异判断。** 用一次故意错误的登录做基线，比较状态码、
  正文长度（超过 50 字节）和最终 URL，再加一份失败提示词表。成功页和失败页
  长得一样的站点，两个方向都可能骗过它；命中结果请自己再确认一遍。
- **`fuzz` 报的是差异，不是结论。** 它先发几次控制请求（标记位换成一个正常值）
  弄清"正常"长什么样，然后把状态码、尺寸或正文落在包络外的 payload 标出来，
  具体哪条命中写在 `row["why"]` 里。控制请求自己就不稳定时（页面抖动、被限流），
  正文比较会被关掉并在 `r.reason` 里说明。它不对漏洞类型下结论；状态、尺寸、
  正文相似度都没变的真实差异会被漏掉。
- **`http_basic` 把不带凭据的 2xx 当成未授权访问。** 那是一次探测的结果，
  不是这个端点行为的证明。
- **DNS 解析是手写的。** 支持 A、AAAA、NS、CNAME、MX、TXT、SOA、SRV、PTR，
  以及 TCP 上的 AXFR。不做 DNSSEC 校验，不支持 DoH/DoT。
- **`subdomain` 是 DNS 词表爆破。** 泛解析过滤只对比一个随机探测，会轮换
  地址的泛解析仍会产生噪声；只有 CNAME 的名字和词表里没有的名字都找不到。
- **部分协议的具体缺口：** Redis 的 AUTH 只发密码（Redis 6 的 ACL 用户需要
  `AUTH user pass`）；MySQL 8 的 `caching_sha2_password` 会被报成失败，
  而不是密码错误；LDAP 只测 389 端口；SMB / MSSQL / LDAP 不做 Kerberos
  或集成认证。
- **没有内网穿透。** 没有 SOCKS 代理、没有隧道、没有横向移动、没有会话管理。
  一次调用就是一个目标。
- **调用流水只在内存里，最多保留 2000 条。** `sec.report()` 只覆盖当前进程；
  你自己用 requests 或 socket 发的请求不会出现在里面。
- **它不是 nmap / nuclei / hydra 的替代品。** 服务与版本识别、CVE 模板、
  超大字典、协议广度，那是它们的活儿。

## Roadmap

- VNC（DES 挑战）和 RDP（NLA）的弱口令检测：目前刻意没做的两个协议。
- Markdown 之外的结构化导出：`Result.to_dict()` 已经有了，JSON 报告还没有。
- `sec.dns` 的 DNSSEC 感知和更多记录类型。
- 内网穿透与隧道不在胶水层的范围内，需要另一套设计，不是再加一个函数。

## 状态

v0.1.0。

## 许可

MIT © guaidao2
