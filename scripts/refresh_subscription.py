#!/usr/bin/env python3
"""Refresh config-reset.json from the configured subscription.

Supported URI schemes: vless, vmess, trojan, ss, hysteria2, hy2.
Unsupported entries are skipped; an empty/invalid feed never erases the current file.
"""
import base64
import json
import os
import re
import urllib.parse
import urllib.request
from pathlib import Path

SUB_URL = "https://subs.faraphoto.ir/lG129y4XYAK0wA/djMsMzU4MzQsMTc5NjcyMjA3NQ.Bc9klE30QIfFVyasTEbZh0qnkJuJzpP6BwECio6v_8w"
CONFIG_PATH = Path("config-reset.json")
GROUP_TAG = "Singbox_vip@✨"
TEST_URL = "https://www.gstatic.com/generate_204"

def decode_feed(raw: bytes) -> str:
    text = raw.decode("utf-8-sig", errors="replace").strip()
    if "://" in text:
        return text
    compact = re.sub(r"\s+", "", text)
    try:
        padded = compact + "=" * (-len(compact) % 4)
        decoded = base64.urlsafe_b64decode(padded).decode("utf-8-sig", errors="replace")
        if "://" in decoded:
            return decoded
    except Exception:
        pass
    return text

def qget(q, *keys, default=""):
    for key in keys:
        values = q.get(key)
        if values:
            return values[0]
    return default

def safe_name(name, fallback):
    name = urllib.parse.unquote(name or "").strip()
    name = re.sub(r"[\x00-\x1f]", "", name)
    return name[:90] or fallback

def parse_vmess(uri):
    payload = uri[8:].strip()
    payload += "=" * (-len(payload) % 4)
    data = json.loads(base64.urlsafe_b64decode(payload).decode("utf-8"))
    tls_on = str(data.get("tls", "")).lower() == "tls"
    server = data["add"]
    port = int(data["port"])
    tag = safe_name(data.get("ps"), f"vmess-{server}-{port}")
    ob = {
        "type": "vmess", "tag": tag, "server": server, "server_port": port,
        "uuid": data["id"], "security": data.get("scy") or "auto",
        "alter_id": int(data.get("aid") or 0)
    }
    net = (data.get("net") or "tcp").lower()
    if net == "ws":
        headers = {}
        if data.get("host"):
            headers["Host"] = data["host"]
        ob["transport"] = {"type": "ws", "path": data.get("path") or "/", "headers": headers}
    elif net == "grpc":
        ob["transport"] = {"type": "grpc", "service_name": data.get("path") or ""}
    if tls_on:
        ob["tls"] = {"enabled": True, "server_name": data.get("sni") or data.get("host") or server}
        if data.get("fp"):
            ob["tls"]["utls"] = {"enabled": True, "fingerprint": data["fp"]}
    return ob

def parse_uri(line, index):
    u = urllib.parse.urlsplit(line)
    scheme = u.scheme.lower()
    if scheme == "vmess":
        return parse_vmess(line)
    q = urllib.parse.parse_qs(u.query)
    tag = safe_name(u.fragment, f"{scheme}-{index}")
    server = u.hostname
    port = u.port
    if not server or not port:
        raise ValueError("missing server/port")
    if scheme == "vless":
        ob = {"type": "vless", "tag": tag, "server": server, "server_port": port,
              "uuid": urllib.parse.unquote(u.username or "")}
        flow = qget(q, "flow")
        if flow:
            ob["flow"] = flow
        security = qget(q, "security")
        net = qget(q, "type", "network", default="tcp").lower()
        if net == "ws":
            headers = {}
            host = qget(q, "host")
            if host:
                headers["Host"] = host
            ob["transport"] = {"type": "ws", "path": qget(q, "path", default="/"), "headers": headers}
        elif net == "grpc":
            ob["transport"] = {"type": "grpc", "service_name": qget(q, "serviceName", "service_name")}
        elif net in ("httpupgrade", "http-upgrade"):
            ob["transport"] = {"type": "httpupgrade", "host": qget(q, "host"), "path": qget(q, "path", default="/")}
        if security in ("tls", "reality"):
            tls = {"enabled": True, "server_name": qget(q, "sni", "serverName", default=server)}
            fp = qget(q, "fp")
            if fp:
                tls["utls"] = {"enabled": True, "fingerprint": fp}
            alpn = qget(q, "alpn")
            if alpn:
                tls["alpn"] = [x for x in alpn.split(",") if x]
            if security == "reality":
                tls["reality"] = {"enabled": True, "public_key": qget(q, "pbk"), "short_id": qget(q, "sid")}
            ob["tls"] = tls
        return ob
    if scheme in ("ss", "shadowsocks"):
        # SIP002 form: ss://base64(method:password)@host:port
        userinfo = urllib.parse.unquote(u.username or "")
        if not userinfo and u.netloc:
            raw = u.netloc.rsplit("@", 1)[0]
            try:
                userinfo = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode()
            except Exception:
                pass
        if ":" not in userinfo:
            raise ValueError("invalid shadowsocks credentials")
        method, password = userinfo.split(":", 1)
        return {"type": "shadowsocks", "tag": tag, "server": server, "server_port": port,
                "method": method, "password": password}
    if scheme == "trojan":
        ob = {"type": "trojan", "tag": tag, "server": server, "server_port": port,
              "password": urllib.parse.unquote(u.username or ""),
              "tls": {"enabled": True, "server_name": qget(q, "sni", "peer", default=server)}}
        fp = qget(q, "fp")
        if fp:
            ob["tls"]["utls"] = {"enabled": True, "fingerprint": fp}
        net = qget(q, "type", default="tcp").lower()
        if net == "ws":
            headers = {}
            if qget(q, "host"):
                headers["Host"] = qget(q, "host")
            ob["transport"] = {"type": "ws", "path": qget(q, "path", default="/"), "headers": headers}
        return ob
    if scheme in ("hysteria2", "hy2"):
        ob = {"type": "hysteria2", "tag": tag, "server": server, "server_port": port,
              "password": urllib.parse.unquote(u.username or ""),
              "tls": {"enabled": True, "server_name": qget(q, "sni", default=server)}}
        if qget(q, "obfs"):
            ob["obfs"] = {"type": qget(q, "obfs"), "password": qget(q, "obfs-password", "obfs_password")}
        return ob
    raise ValueError(f"unsupported scheme: {scheme}")

def main():
    req = urllib.request.Request(SUB_URL, headers={"User-Agent": "sing-box-subscription-refresh/1.0"})
    with urllib.request.urlopen(req, timeout=40) as response:
        feed = decode_feed(response.read())
    lines = [x.strip() for x in feed.splitlines() if x.strip() and "://" in x]
    parsed, seen = [], set()
    for i, line in enumerate(lines, 1):
        try:
            ob = parse_uri(line, i)
            key = (ob.get("type"), ob.get("server"), ob.get("server_port"), ob.get("tag"))
            if key not in seen:
                seen.add(key)
                parsed.append(ob)
        except Exception as exc:
            print(f"Skipping subscription entry {i}: {exc}")
    if not parsed:
        raise SystemExit("No supported proxy entries found; existing config was left untouched.")
    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    old_group = next((x for x in config.get("outbounds", []) if x.get("type") == "urltest" and x.get("tag") == GROUP_TAG), {})
    group = {
        "type": "urltest", "tag": GROUP_TAG,
        "outbounds": [x["tag"] for x in parsed],
        "url": old_group.get("url", TEST_URL),
        "interval": old_group.get("interval", "3m"),
        "tolerance": old_group.get("tolerance", 0),
        "idle_timeout": old_group.get("idle_timeout", "30m"),
        "interrupt_exist_connections": old_group.get("interrupt_exist_connections", True)
    }
    # Replace every old proxy and the previous test group; preserve non-proxy outbounds.
    preserved = [x for x in config.get("outbounds", [])
                 if x.get("type") == "direct" or x.get("type") == "block"]
    config["outbounds"] = [group] + parsed + preserved
    CONFIG_PATH.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Updated {CONFIG_PATH}: {len(parsed)} subscription proxies; previous proxy entries removed.")

if __name__ == "__main__":
    main()
