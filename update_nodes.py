#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
免费节点聚合 + TCP 测速 + 生成订阅（仅用 Python 标准库）。

流程：
  1. 读取 sources.txt 里的公开订阅源 URL，逐个抓取（记录每个源的状态）。
  2. 解析 vmess / vless / trojan / ss / hysteria2(hy2) / tuic 链接
     （支持明文 URI 列表，也支持整段 base64 订阅）。
  3. 按“协议+服务器+端口+凭据”去重。
  4. 并发做 TCP 连通性/延迟测速（只测 TCP 握手耗时）。
  5. 按延迟从低到高保留上限数量，生成：
       subscriptions/clash.yaml      Clash / Mihomo 配置
       subscriptions/v2ray.txt       base64 订阅（v2rayN / v2rayNG / Shadowrocket 等）
       subscriptions/sing-box.json   sing-box 配置
       subscriptions/nodes.txt       明文 URI 列表（方便排查）
       subscriptions/report.json     本次抓取/测速报告

重要限制（诚实标注）：
  - TCP 测速只证明“测速机器能连上该服务器端口”，不等于节点协议握手成功，
    更不保证能解锁 YouTube / TikTok，也不代表你本地网络的真实速度。
  - hysteria2 / tuic 是 UDP 协议，TCP 探测对它们无效：脚本不会用 TCP 结果
    淘汰它们，而是单独保留少量并在报告中标记为“UDP 未测”。
  - 免费节点是陌生人运营的服务器，流量可能被监听/记录，切勿登录重要账号
    或传输敏感数据。
"""

import argparse
import base64
import concurrent.futures
import datetime
import json
import re
import socket
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

SCHEMES = ("vmess", "vless", "trojan", "ss", "hysteria2", "hy2", "tuic")
URI_RE = re.compile(r"(?:vmess|vless|trojan|ss|hysteria2|hy2|tuic)://[^\s\"'<>]+", re.I)
UDP_PROTOCOLS = {"hysteria2", "tuic"}
MAX_SOURCE_BYTES = 15 * 1024 * 1024


# --------------------------------------------------------------------------- #
# 工具函数
# --------------------------------------------------------------------------- #
def b64_decode_loose(text: str) -> bytes:
    """宽容地解码 base64（补齐 padding、兼容 urlsafe 与缺失换行）。"""
    s = re.sub(r"\s+", "", text.strip())
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)


def maybe_b64_text(text: str) -> str:
    """如果整段文本是 base64 订阅，解码后返回；否则原样返回。"""
    stripped = text.strip()
    if "://" in stripped:
        return text
    try:
        decoded = b64_decode_loose(stripped).decode("utf-8", "ignore")
    except Exception:
        return text
    return decoded if "://" in decoded else text


def clean_name(name: str, fallback: str) -> str:
    name = urllib.parse.unquote(name or "").strip()
    name = re.sub(r"[\x00-\x1f\x7f]+", " ", name)
    name = re.sub(r"\s{2,}", " ", name)
    return (name or fallback)[:48]


# --------------------------------------------------------------------------- #
# 节点解析
# --------------------------------------------------------------------------- #
class Node:
    def __init__(self, protocol, server, port, credential, name, raw_uri, params=None, source=""):
        self.protocol = protocol            # vmess/vless/trojan/ss/hysteria2/tuic
        self.server = server
        self.port = int(port)
        self.credential = credential        # uuid / password（ss 为 "method:password"）
        self.name = name
        self.raw_uri = raw_uri
        self.params = params or {}          # 传输层/TLS 等参数，键名尽量贴近各协议习惯
        self.source = source
        self.latency_ms = None              # TCP 延迟；None = 未测/UDP
        self.display_name = name

    @property
    def dedupe_key(self):
        return (self.protocol, self.server.lower(), self.port, self.credential)

    def renamed_uri(self) -> str:
        """把节点改名为 display_name 后的 URI（用于 v2ray 订阅）。"""
        if self.protocol == "vmess":
            cfg = dict(self.params.get("_vmess_json", {}))
            cfg["ps"] = self.display_name
            payload = base64.b64encode(
                json.dumps(cfg, ensure_ascii=False).encode("utf-8")
            ).decode("ascii")
            return "vmess://" + payload
        base = self.raw_uri.split("#", 1)[0]
        return base + "#" + urllib.parse.quote(self.display_name, safe="")


def parse_vmess(uri: str, source: str):
    payload = uri[len("vmess://"):]
    cfg = json.loads(b64_decode_loose(payload).decode("utf-8", "ignore"))
    server = str(cfg.get("add", "")).strip()
    port = int(cfg.get("port", 0))
    uuid = str(cfg.get("id", "")).strip()
    if not server or not (1 <= port <= 65535) or not uuid:
        return None
    params = {
        "alter_id": int(cfg.get("aid", 0) or 0),
        "cipher": cfg.get("scy") or "auto",
        "network": (cfg.get("net") or "tcp").lower(),
        "tls": (cfg.get("tls") or "").lower() == "tls",
        "sni": cfg.get("sni") or cfg.get("host") or "",
        "host": cfg.get("host") or "",
        "path": cfg.get("path") or "/",
        "header_type": cfg.get("type") or "",
        "_vmess_json": cfg,
    }
    return Node("vmess", server, port, uuid,
                clean_name(str(cfg.get("ps", "")), "vmess"), uri, params, source)


def parse_url_style(uri: str, source: str):
    """vless / trojan / hysteria2 / hy2 / tuic 的通用解析。"""
    scheme = uri.split("://", 1)[0].lower()
    protocol = "hysteria2" if scheme in ("hysteria2", "hy2") else scheme
    u = urllib.parse.urlsplit(uri)
    server = u.hostname or ""
    port = u.port or 0
    credential = urllib.parse.unquote(u.username or "")
    if protocol == "tuic" and u.password:
        credential = credential + ":" + urllib.parse.unquote(u.password)
    elif u.password and protocol in ("vless", "trojan", "hysteria2"):
        # 少数链接把凭据写成 user:pass 形式，合并保留
        credential = credential + ":" + urllib.parse.unquote(u.password)
    if not server or not (1 <= port <= 65535) or not credential:
        return None
    q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    params = {
        "network": (q.get("type") or "tcp").lower(),
        "security": (q.get("security") or "").lower(),
        "sni": q.get("sni") or q.get("peer") or "",
        "host": q.get("host") or "",
        "path": q.get("path") or "/",
        "flow": q.get("flow") or "",
        "fp": q.get("fp") or "",
        "pbk": q.get("pbk") or "",
        "sid": q.get("sid") or "",
        "alpn": q.get("alpn") or "",
        "insecure": q.get("insecure") in ("1", "true") or q.get("allowInsecure") in ("1", "true"),
        "obfs": q.get("obfs") or "",
        "obfs_password": q.get("obfs-password") or "",
        "congestion": q.get("congestion_control") or q.get("congestion-controller") or "",
        "udp_relay_mode": q.get("udp_relay_mode") or q.get("udp-relay-mode") or "",
        "service_name": q.get("serviceName") or q.get("service_name") or "",
        "query": q,
    }
    name = clean_name(u.fragment, protocol)
    return Node(protocol, server, port, credential, name, uri, params, source)


def parse_ss(uri: str, source: str):
    """支持 ss://base64(method:pass)@host:port、ss://method:pass@host:port、
    ss://base64(method:pass@host:port) 三种常见写法。"""
    body = uri[len("ss://"):]
    name = "ss"
    if "#" in body:
        body, frag = body.split("#", 1)
        name = clean_name(frag, "ss")
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    method = password = server = ""
    port = 0
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        if ":" in userinfo and not re.fullmatch(r"[A-Za-z0-9+/=_-]+", userinfo.split(":")[0] + "x") is None:
            pass
        try:
            decoded = b64_decode_loose(urllib.parse.unquote(userinfo)).decode("utf-8", "ignore")
        except Exception:
            decoded = ""
        if ":" in decoded:
            method, password = decoded.split(":", 1)
        elif ":" in userinfo:
            method, password = urllib.parse.unquote(userinfo).split(":", 1)
        hostport = hostport.strip().rstrip("/")
        if hostport.startswith("["):  # IPv6
            server, _, p = hostport[1:].partition("]:")
            port = int(p or 0)
        else:
            server, _, p = hostport.rpartition(":")
            port = int(p or 0)
    else:
        decoded = b64_decode_loose(body).decode("utf-8", "ignore")
        m = re.match(r"(.+?):(.+)@(.+):(\d+)$", decoded)
        if not m:
            return None
        method, password, server, port = m.group(1), m.group(2), m.group(3), int(m.group(4))
    if not server or not (1 <= port <= 65535) or not method or not password:
        return None
    q = dict(urllib.parse.parse_qsl(query, keep_blank_values=True))
    params = {"method": method, "password": password, "plugin": q.get("plugin", "")}
    return Node("ss", server, port, f"{method}:{password}", name, uri, params, source)


def parse_uri(uri: str, source: str):
    uri = uri.strip().rstrip(".,;")
    scheme = uri.split("://", 1)[0].lower()
    try:
        if scheme == "vmess":
            return parse_vmess(uri, source)
        if scheme == "ss":
            return parse_ss(uri, source)
        if scheme in ("vless", "trojan", "hysteria2", "hy2", "tuic"):
            return parse_url_style(uri, source)
    except Exception:
        return None
    return None


# --------------------------------------------------------------------------- #
# 抓取
# --------------------------------------------------------------------------- #
def fetch_source(url: str, timeout: int = 25):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (compatible; free-nodes-aggregator/1.0)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = getattr(resp, "status", 200)
        data = resp.read(MAX_SOURCE_BYTES + 1)
    if len(data) > MAX_SOURCE_BYTES:
        data = data[:MAX_SOURCE_BYTES]
    return status, data.decode("utf-8", "ignore")


def extract_nodes(text: str, source: str):
    text = maybe_b64_text(text)
    nodes, seen_lines = [], set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        candidates = URI_RE.findall(line)
        if not candidates:
            # 这一行本身可能是一段 base64
            decoded = maybe_b64_text(line)
            if decoded != line:
                candidates = URI_RE.findall(decoded)
        for uri in candidates:
            if uri in seen_lines:
                continue
            seen_lines.add(uri)
            node = parse_uri(uri, source)
            if node:
                nodes.append(node)
    return nodes


# --------------------------------------------------------------------------- #
# TCP 测速
# --------------------------------------------------------------------------- #
def tcp_latency(node: Node, timeout: float):
    start = time.perf_counter()
    try:
        with socket.create_connection((node.server, node.port), timeout=timeout):
            return round((time.perf_counter() - start) * 1000)
    except Exception:
        return None


def tcp_environment_intercepted(timeout: float = 2.0) -> bool:
    """探测当前网络是否拦截/伪造 TCP 连接。

    203.0.113.0/24 是 RFC 5737 保留的 TEST-NET-3 文档网段，正常情况下
    不应有任何服务器应答。如果连它都能“连通”，说明运行环境有透明代理
    在拦截 TCP（如某些沙箱），此时测出的延迟/可达性不可信，需在报告中标注。
    GitHub Actions 等真实网络环境下应返回 False。
    """
    try:
        with socket.create_connection(("203.0.113.1", 443), timeout=timeout):
            return True
    except Exception:
        return False


def speed_test(nodes, timeout: float, workers: int):
    tcp_nodes = [n for n in nodes if n.protocol not in UDP_PROTOCOLS]
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(tcp_latency, n, timeout): n for n in tcp_nodes}
        for fut in concurrent.futures.as_completed(futures):
            futures[fut].latency_ms = fut.result()


# --------------------------------------------------------------------------- #
# Clash / Mihomo YAML 生成（手工拼装，字符串一律用 JSON 双引号转义）
# --------------------------------------------------------------------------- #
def yq(value) -> str:
    # YAML 不允许控制字符，先剔除再用 JSON 双引号转义（YAML 兼容该写法）
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", str(value))
    return json.dumps(cleaned, ensure_ascii=False)


def clash_proxy(node: Node):
    p = node.params
    lines = [
        f"  - name: {yq(node.display_name)}",
        f"    type: {node.protocol}",
        f"    server: {yq(node.server)}",
        f"    port: {node.port}",
    ]
    net = p.get("network", "tcp")
    if node.protocol == "vmess":
        lines += [
            f"    uuid: {yq(node.credential)}",
            f"    alterId: {p.get('alter_id', 0)}",
            f"    cipher: {yq(p.get('cipher', 'auto'))}",
            "    udp: true",
        ]
        if p.get("tls"):
            lines.append("    tls: true")
            if p.get("sni"):
                lines.append(f"    servername: {yq(p['sni'])}")
    elif node.protocol == "vless":
        lines += [f"    uuid: {yq(node.credential)}", "    udp: true"]
        if p.get("flow"):
            lines.append(f"    flow: {yq(p['flow'])}")
        if p.get("security") in ("tls", "reality"):
            lines.append("    tls: true")
            if p.get("sni"):
                lines.append(f"    servername: {yq(p['sni'])}")
            if p.get("fp"):
                lines.append(f"    client-fingerprint: {yq(p['fp'])}")
            if p.get("security") == "reality" and p.get("pbk"):
                lines.append("    reality-opts:")
                lines.append(f"      public-key: {yq(p['pbk'])}")
                if p.get("sid"):
                    lines.append(f"      short-id: {yq(p['sid'])}")
        if p.get("insecure"):
            lines.append("    skip-cert-verify: true")
    elif node.protocol == "trojan":
        lines += [f"    password: {yq(node.credential)}", "    udp: true"]
        if p.get("sni"):
            lines.append(f"    sni: {yq(p['sni'])}")
        if p.get("insecure"):
            lines.append("    skip-cert-verify: true")
    elif node.protocol == "ss":
        if p.get("plugin"):
            return None  # 带插件的 ss 转换易出错，Clash 版跳过（v2ray 版保留）
        lines += [
            f"    cipher: {yq(p['method'])}",
            f"    password: {yq(p['password'])}",
            "    udp: true",
        ]
        return lines
    elif node.protocol == "hysteria2":
        lines.append(f"    password: {yq(node.credential)}")
        if p.get("sni"):
            lines.append(f"    sni: {yq(p['sni'])}")
        if p.get("insecure"):
            lines.append("    skip-cert-verify: true")
        if p.get("obfs"):
            lines.append(f"    obfs: {yq(p['obfs'])}")
            if p.get("obfs_password"):
                lines.append(f"    obfs-password: {yq(p['obfs_password'])}")
        return lines
    elif node.protocol == "tuic":
        uuid, _, password = node.credential.partition(":")
        lines += [f"    uuid: {yq(uuid)}", f"    password: {yq(password)}"]
        if p.get("sni"):
            lines.append(f"    sni: {yq(p['sni'])}")
        if p.get("alpn"):
            alpns = [a for a in re.split(r"[,/]", p["alpn"]) if a]
            lines.append("    alpn: [" + ", ".join(yq(a) for a in alpns) + "]")
        if p.get("congestion"):
            lines.append(f"    congestion-controller: {yq(p['congestion'])}")
        if p.get("udp_relay_mode"):
            lines.append(f"    udp-relay-mode: {yq(p['udp_relay_mode'])}")
        if p.get("insecure"):
            lines.append("    skip-cert-verify: true")
        return lines

    # 传输层（vmess / vless / trojan 共用）
    if net in ("ws", "grpc", "h2", "http", "httpupgrade", "xhttp"):
        lines.append(f"    network: {net}")
        if net == "ws":
            lines.append("    ws-opts:")
            lines.append(f"      path: {yq(p.get('path') or '/')}")
            if p.get("host"):
                lines.append("      headers:")
                lines.append(f"        Host: {yq(p['host'])}")
        elif net == "grpc":
            lines.append("    grpc-opts:")
            lines.append(f"      grpc-service-name: {yq(p.get('service_name') or p.get('path') or '')}")
        elif net in ("h2", "http"):
            lines.append("    h2-opts:")
            lines.append(f"      path: {yq(p.get('path') or '/')}")
            if p.get("host"):
                lines.append(f"      host: [{yq(p['host'])}]")
        elif net == "xhttp":
            lines.append("    xhttp-opts:")
            lines.append(f"      path: {yq(p.get('path') or '/')}")
            if p.get("host"):
                lines.append(f"      host: {yq(p['host'])}")
    return lines


def build_clash_yaml(nodes) -> str:
    proxy_blocks, names = [], []
    for node in nodes:
        block = clash_proxy(node)
        if block:
            proxy_blocks.append("\n".join(block))
            names.append(node.display_name)
    name_list = "\n".join(f"      - {yq(n)}" for n in names)
    header = f"""# 免费节点订阅（Clash / Mihomo）— 由 GitHub Actions 自动生成
# 生成时间（UTC）：{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}
# 注意：节点来自公开免费源，TCP 测速不保证 YouTube/TikTok 解锁；勿登录重要账号。
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
proxies:
"""
    groups = f"""
proxy-groups:
  - name: "节点选择"
    type: select
    proxies:
      - "自动测速"
      - "YouTube"
      - "TikTok"
{name_list}
      - DIRECT
  - name: "自动测速"
    type: url-test
    url: "https://www.gstatic.com/generate_204"
    interval: 300
    tolerance: 50
    proxies:
{name_list}
  - name: "YouTube"
    type: url-test
    url: "https://www.youtube.com/generate_204"
    interval: 300
    tolerance: 50
    proxies:
{name_list}
  - name: "TikTok"
    type: url-test
    url: "https://www.tiktok.com/"
    interval: 300
    tolerance: 50
    proxies:
{name_list}
rules:
  - DOMAIN-SUFFIX,youtube.com,YouTube
  - DOMAIN-SUFFIX,googlevideo.com,YouTube
  - DOMAIN-SUFFIX,ytimg.com,YouTube
  - DOMAIN-SUFFIX,youtu.be,YouTube
  - DOMAIN-SUFFIX,tiktok.com,TikTok
  - DOMAIN-SUFFIX,tiktokcdn.com,TikTok
  - DOMAIN-SUFFIX,tiktokv.com,TikTok
  - DOMAIN-SUFFIX,muscdn.com,TikTok
  - DOMAIN-SUFFIX,byteoversea.com,TikTok
  - GEOIP,CN,DIRECT
  - MATCH,节点选择
"""
    return header + "\n".join(proxy_blocks) + "\n" + groups


# --------------------------------------------------------------------------- #
# sing-box JSON 生成
# --------------------------------------------------------------------------- #
def singbox_outbound(node: Node):
    p = node.params
    ob = {
        "type": node.protocol,
        "tag": node.display_name,
        "server": node.server,
        "server_port": node.port,
    }
    if node.protocol == "vmess":
        ob["uuid"] = node.credential
        ob["alter_id"] = p.get("alter_id", 0)
        ob["security"] = p.get("cipher", "auto")
    elif node.protocol == "vless":
        ob["uuid"] = node.credential
        if p.get("flow"):
            ob["flow"] = p["flow"]
    elif node.protocol == "trojan":
        ob["password"] = node.credential
    elif node.protocol == "ss":
        if p.get("plugin"):
            return None
        ob["method"] = p["method"]
        ob["password"] = p["password"]
        return ob
    elif node.protocol == "hysteria2":
        ob["password"] = node.credential
        if p.get("obfs"):
            ob["obfs"] = {"type": p["obfs"], "password": p.get("obfs_password", "")}
    elif node.protocol == "tuic":
        uuid, _, password = node.credential.partition(":")
        ob["uuid"] = uuid
        ob["password"] = password
        if p.get("congestion"):
            ob["congestion_control"] = p["congestion"]
        if p.get("udp_relay_mode"):
            ob["udp_relay_mode"] = p["udp_relay_mode"]

    # TLS
    tls_needed = (
        node.protocol in ("trojan", "hysteria2", "tuic")
        or p.get("tls")
        or p.get("security") in ("tls", "reality")
    )
    if tls_needed:
        tls = {"enabled": True}
        if p.get("sni"):
            tls["server_name"] = p["sni"]
        if p.get("insecure"):
            tls["insecure"] = True
        if p.get("alpn"):
            tls["alpn"] = [a for a in re.split(r"[,/]", p["alpn"]) if a]
        if p.get("fp"):
            tls["utls"] = {"enabled": True, "fingerprint": p["fp"]}
        if p.get("security") == "reality" and p.get("pbk"):
            tls["reality"] = {
                "enabled": True,
                "public_key": p["pbk"],
                "short_id": p.get("sid", ""),
            }
        ob["tls"] = tls

    # 传输层
    net = p.get("network", "tcp")
    if node.protocol in ("vmess", "vless", "trojan"):
        if net == "ws":
            transport = {"type": "ws", "path": p.get("path") or "/"}
            if p.get("host"):
                transport["headers"] = {"Host": p["host"]}
            ob["transport"] = transport
        elif net == "grpc":
            ob["transport"] = {
                "type": "grpc",
                "service_name": p.get("service_name") or (p.get("path") or "").lstrip("/"),
            }
        elif net == "httpupgrade":
            transport = {"type": "httpupgrade", "path": p.get("path") or "/"}
            if p.get("host"):
                transport["host"] = p["host"]
            ob["transport"] = transport
        elif net in ("h2", "http"):
            transport = {"type": "http", "path": p.get("path") or "/"}
            if p.get("host"):
                transport["host"] = [p["host"]]
            ob["transport"] = transport
    return ob


def build_singbox_json(nodes) -> str:
    outbounds, tags = [], []
    for node in nodes:
        ob = singbox_outbound(node)
        if ob:
            outbounds.append(ob)
            tags.append(node.display_name)
    config = {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {"type": "https", "tag": "remote", "server": "dns.google"},
                {"type": "local", "tag": "local"},
            ],
            "final": "remote",
        },
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}
        ],
        "outbounds": [
            {
                "type": "selector",
                "tag": "节点选择",
                "outbounds": ["自动测速"] + tags + ["direct"],
                "default": "自动测速",
            },
            {
                "type": "urltest",
                "tag": "自动测速",
                "outbounds": tags,
                "url": "https://www.gstatic.com/generate_204",
                "interval": "5m",
                "tolerance": 50,
            },
            *outbounds,
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "rules": [
                {
                    "domain_suffix": [
                        "youtube.com", "googlevideo.com", "ytimg.com", "youtu.be",
                        "tiktok.com", "tiktokcdn.com", "tiktokv.com", "muscdn.com",
                        "byteoversea.com",
                    ],
                    "outbound": "节点选择",
                },
                {"ip_is_private": True, "outbound": "direct"},
            ],
            "final": "节点选择",
            "auto_detect_interface": True,
        },
    }
    return json.dumps(config, ensure_ascii=False, indent=2) + "\n"


# --------------------------------------------------------------------------- #
# 主流程
# --------------------------------------------------------------------------- #
def load_sources(path: Path):
    urls = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            urls.append(line)
    return urls


def round_robin_cap(per_source_nodes, cap):
    """轮流从各源取节点，避免单一源占满测速名额。"""
    pools = [list(nodes) for nodes in per_source_nodes]
    picked, idx = [], 0
    while len(picked) < cap and any(pools):
        pool = pools[idx % len(pools)]
        if pool:
            picked.append(pool.pop(0))
        idx += 1
        if idx > cap * max(len(pools), 1) + 10000:
            break
    return picked


def main():
    ap = argparse.ArgumentParser(description="抓取公开免费节点、TCP 测速并生成订阅")
    ap.add_argument("--sources", default="sources.txt")
    ap.add_argument("--out", default="subscriptions")
    ap.add_argument("--max-test", type=int, default=800, help="最多测速多少个节点")
    ap.add_argument("--max-keep", type=int, default=200, help="最终保留多少个节点")
    ap.add_argument("--max-udp-keep", type=int, default=20, help="UDP 协议(hysteria2/tuic)未测保留上限")
    ap.add_argument("--timeout", type=float, default=3.0, help="单个节点 TCP 超时秒数")
    ap.add_argument("--workers", type=int, default=100, help="测速并发数")
    args = ap.parse_args()

    source_urls = load_sources(Path(args.sources))
    source_stats, per_source_nodes = [], []
    seen_keys = set()
    total_parsed = 0

    for url in source_urls:
        stat = {"url": url, "status": None, "parsed": 0, "unique_new": 0, "error": None}
        try:
            status, text = fetch_source(url)
            stat["status"] = status
            nodes = extract_nodes(text, url)
            stat["parsed"] = len(nodes)
            total_parsed += len(nodes)
            fresh = []
            for node in nodes:
                if node.dedupe_key not in seen_keys:
                    seen_keys.add(node.dedupe_key)
                    fresh.append(node)
            stat["unique_new"] = len(fresh)
            per_source_nodes.append(fresh)
        except Exception as exc:  # 单个源失效不拖垮整次运行
            stat["error"] = f"{type(exc).__name__}: {exc}"
            per_source_nodes.append([])
        source_stats.append(stat)
        print(f"[源] {url} -> status={stat['status']} parsed={stat['parsed']} "
              f"unique_new={stat['unique_new']} error={stat['error']}")

    unique_nodes = [n for pool in per_source_nodes for n in pool]
    print(f"共解析 {total_parsed} 个，去重后 {len(unique_nodes)} 个")

    intercepted = tcp_environment_intercepted()
    if intercepted:
        print("警告：当前网络拦截 TCP 连接（保留网段都能连通），本次测速结果不可信，"
              "仅作流程验证；GitHub Actions 上测速才有效。")

    to_test = round_robin_cap(per_source_nodes, args.max_test)
    print(f"本次测速 {len(to_test)} 个（上限 {args.max_test}，并发 {args.workers}，超时 {args.timeout}s）")
    speed_test(to_test, args.timeout, args.workers)

    reachable = sorted(
        (n for n in to_test if n.latency_ms is not None),
        key=lambda n: n.latency_ms,
    )
    udp_untested = [n for n in to_test if n.protocol in UDP_PROTOCOLS][: args.max_udp_keep]
    keep_tcp = reachable[: max(args.max_keep - len(udp_untested), 0)]
    kept = keep_tcp + udp_untested
    print(f"TCP 可达 {len(reachable)} 个；保留 TCP {len(keep_tcp)} 个 + UDP 未测 {len(udp_untested)} 个")

    if not kept:
        print("错误：没有可用节点，保留旧订阅文件不覆盖。", file=sys.stderr)
        return 2

    # 统一改名：[协议] 延迟 原名，并保证唯一
    used_names = set()
    for i, node in enumerate(kept, 1):
        latency_label = f"{node.latency_ms}ms" if node.latency_ms is not None else "UDP未测"
        base = f"[{node.protocol}] {latency_label} {node.name}"
        name, suffix = base, 2
        while name in used_names:
            name = f"{base} #{suffix}"
            suffix += 1
        used_names.add(name)
        node.display_name = name

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    clash_yaml = build_clash_yaml(kept)
    singbox_json = build_singbox_json(kept)
    plain_uris = "\n".join(n.renamed_uri() for n in kept) + "\n"
    v2ray_b64 = base64.b64encode(plain_uris.encode("utf-8")).decode("ascii") + "\n"

    (out_dir / "clash.yaml").write_text(clash_yaml, encoding="utf-8")
    (out_dir / "sing-box.json").write_text(singbox_json, encoding="utf-8")
    (out_dir / "nodes.txt").write_text(plain_uris, encoding="utf-8")
    (out_dir / "v2ray.txt").write_text(v2ray_b64, encoding="utf-8")

    report = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "sources": source_stats,
        "totals": {
            "parsed": total_parsed,
            "unique_after_dedupe": len(unique_nodes),
            "tested": len(to_test),
            "tcp_reachable": len(reachable),
            "kept": len(kept),
            "kept_tcp": len(keep_tcp),
            "kept_udp_untested": len(udp_untested),
        },
        "tcp_environment_intercepted": intercepted,
        "limits": {
            "max_test": args.max_test,
            "max_keep": args.max_keep,
            "tcp_timeout_seconds": args.timeout,
        },
        "notes": (["本次运行环境拦截 TCP 连接，测速数字不可信（GitHub Actions 上为真实测速）。"]
                  if intercepted else []) + [
            "TCP 测速只测端口连通与握手延迟，不验证协议握手，不保证 YouTube/TikTok 解锁。",
            "hysteria2/tuic 为 UDP 协议，未做 TCP 测速，latency_ms 为 null。",
            "免费节点由陌生人运营，勿登录重要账号或传输敏感数据。",
        ],
        "nodes": [
            {
                "name": n.display_name,
                "protocol": n.protocol,
                "server": n.server,
                "port": n.port,
                "latency_ms": n.latency_ms,
                "source": n.source,
            }
            for n in kept
        ],
    }
    (out_dir / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"已生成订阅文件到 {out_dir}/（clash.yaml / v2ray.txt / sing-box.json / nodes.txt / report.json）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
