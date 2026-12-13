#!/usr/bin/env python3
"""Fetch a subscription, convert supported proxy URIs to sing-box outbounds,
and safely update Singbox_vip.json. The subscription URL is never printed.
"""
import base64
import json
import os
import re
import sys
import urllib.parse
import urllib.request

CONFIG_PATH = "Singbox_vip.json"
GROUP_TAG = "@Singbox_vip"
SELECTOR_TAG = "🎛️ حالت‌ها | 📢 کانال تلگرام @Singbox_vip"
TEST_URL = "https://www.gstatic.com/generate_204"

def decode_subscription(raw):
    text = raw.decode("utf-8-sig", errors="replace").strip()
    if "://" in text:
        return text
    compact = re.sub(r"\s+", "", text)
    try:
        decoded = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=False)
        candidate = decoded.decode("utf-8-sig", errors="strict").strip()
        if "://" in candidate:
            return candidate
    except Exception:
        pass
    return text

def qget(q, key, default=None):
    vals = q.get(key)
    return vals[0] if vals else default

def boolval(value):
    return str(value).lower() in ("1", "true", "yes")

def safe_tag(name, index, proto):
    name = urllib.parse.unquote(name or "").strip()
    if not name:
        name = f"{proto.upper()} {index:02d}"
    name = re.sub(r"[\r\n\t]+", " ", name)
    return f"{GROUP_TAG} | {name}"[:120]

def parse_vless(uri, index):
    u = urllib.parse.urlsplit(uri)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("VLESS URI missing host, port, or UUID")
    q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    security = qget(q, "security", "none").lower()
    network = qget(q, "type", "tcp").lower()
    if network in ("xhttp", "splithttp", "httpupgrade"):
        raise ValueError(f"unsupported VLESS transport: {network}")
    if network not in ("tcp", "ws", "grpc", "http"):
        raise ValueError(f"unsupported VLESS transport: {network}")
    out = {
        "type": "vless", "tag": safe_tag(u.fragment, index, "vless"),
        "server": u.hostname, "server_port": u.port, "uuid": urllib.parse.unquote(u.username)
    }
    flow = qget(q, "flow")
    if flow:
        out["flow"] = flow
    tls_enabled = security in ("tls", "reality")
    if tls_enabled:
        tls = {"enabled": True}
        sni = qget(q, "sni") or qget(q, "serverName")
        if sni:
            tls["server_name"] = sni
        fp = qget(q, "fp")
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        alpn = qget(q, "alpn")
        if alpn:
            tls["alpn"] = [x for x in alpn.split(",") if x]
        if security == "reality":
            pbk = qget(q, "pbk") or qget(q, "publicKey")
            sid = qget(q, "sid") or qget(q, "shortId")
            if not pbk:
                raise ValueError("Reality URI missing public key (pbk)")
            reality = {"enabled": True, "public_key": pbk}
            if sid:
                reality["short_id"] = sid
            tls["reality"] = reality
        out["tls"] = tls
    elif security not in ("none", ""):
        raise ValueError(f"unsupported VLESS security: {security}")
    if network == "ws":
        ws = {"type": "ws"}
        path = qget(q, "path")
        if path:
            ws["path"] = path
        host = qget(q, "host")
        if host:
            ws["headers"] = {"Host": host}
        out["transport"] = ws
    elif network == "grpc":
        grpc = {"type": "grpc"}
        service = qget(q, "serviceName")
        if service:
            grpc["service_name"] = service
        out["transport"] = grpc
    elif network == "http":
        out["transport"] = {"type": "http"}
    return out

def parse_vmess(uri, index):
    payload = uri[len("vmess://"):]
    decoded = base64.b64decode(payload + "=" * (-len(payload) % 4)).decode("utf-8")
    obj = json.loads(decoded)
    host = obj.get("add")
    port = int(obj.get("port"))
    uid = obj.get("id")
    if not host or not port or not uid:
        raise ValueError("VMess URI missing address, port, or UUID")
    net = (obj.get("net") or "tcp").lower()
    if net in ("xhttp", "splithttp", "httpupgrade") or net not in ("tcp", "ws", "grpc", "http"):
        raise ValueError(f"unsupported VMess transport: {net}")
    out = {"type": "vmess", "tag": safe_tag(obj.get("ps") or urllib.parse.urlsplit(uri).fragment, index, "vmess"),
           "server": host, "server_port": port, "uuid": uid,
           "security": obj.get("scy") or "auto"}
    tls_on = str(obj.get("tls", "")).lower() in ("tls", "true", "1")
    if tls_on:
        tls = {"enabled": True}
        sni = obj.get("sni") or obj.get("host")
        if sni:
            tls["server_name"] = sni
        out["tls"] = tls
    if net == "ws":
        ws = {"type": "ws"}
        path = obj.get("path")
        if path:
            ws["path"] = path
        if obj.get("host"):
            ws["headers"] = {"Host": obj["host"]}
        out["transport"] = ws
    elif net == "grpc":
        grpc = {"type": "grpc"}
        if obj.get("path"):
            grpc["service_name"] = obj["path"]
        out["transport"] = grpc
    elif net == "http":
        out["transport"] = {"type": "http"}
    return out

def parse_trojan(uri, index):
    u = urllib.parse.urlsplit(uri)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Trojan URI missing host, port, or password")
    q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    out = {"type": "trojan", "tag": safe_tag(u.fragment, index, "trojan"),
           "server": u.hostname, "server_port": u.port,
           "password": urllib.parse.unquote(u.username)}
    tls = {"enabled": True}
    sni = qget(q, "sni") or qget(q, "peer")
    if sni:
        tls["server_name"] = sni
    fp = qget(q, "fp")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    out["tls"] = tls
    net = qget(q, "type", "tcp").lower()
    if net == "ws":
        ws = {"type": "ws"}
        if qget(q, "path"):
            ws["path"] = qget(q, "path")
        if qget(q, "host"):
            ws["headers"] = {"Host": qget(q, "host")}
        out["transport"] = ws
    elif net not in ("tcp", ""):
        raise ValueError(f"unsupported Trojan transport: {net}")
    return out

def parse_ss(uri, index):
    u = urllib.parse.urlsplit(uri)
    payload = uri[len("ss://"):].split("#", 1)[0]
    name = urllib.parse.unquote(uri.split("#", 1)[1]) if "#" in uri else ""
    if "@" not in payload:
        try:
            payload = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode()
        except Exception as e:
            raise ValueError("invalid Shadowsocks URI") from e
    method_pass, endpoint = payload.rsplit("@", 1)
    if ":" not in method_pass:
        try:
            method_pass = base64.urlsafe_b64decode(method_pass + "=" * (-len(method_pass) % 4)).decode()
        except Exception as e:
            raise ValueError("invalid Shadowsocks credentials") from e
    method, password = method_pass.split(":", 1)
    endpoint = urllib.parse.urlsplit("//" + endpoint)
    if not endpoint.hostname or not endpoint.port:
        raise ValueError("Shadowsocks URI missing host or port")
    return {"type": "shadowsocks", "tag": safe_tag(name, index, "ss"),
            "server": endpoint.hostname, "server_port": endpoint.port,
            "method": method, "password": password}

def convert(lines):
    outbounds, skipped = [], []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        idx = len(outbounds) + len(skipped) + 1
        try:
            scheme = urllib.parse.urlsplit(line).scheme.lower()
            if scheme == "vless":
                item = parse_vless(line, idx)
            elif scheme == "vmess":
                item = parse_vmess(line, idx)
            elif scheme == "trojan":
                item = parse_trojan(line, idx)
            elif scheme == "ss":
                item = parse_ss(line, idx)
            else:
                skipped.append(f"unsupported scheme: {scheme or 'unknown'}")
                continue
            outbounds.append(item)
        except Exception as exc:
            skipped.append(f"entry {idx}: {str(exc)[:180]}")
    # Deduplicate tags deterministically.
    used = set()
    for i, item in enumerate(outbounds, 1):
        base = item["tag"]
        tag, n = base, 2
        while tag in used:
            tag = f"{base} ({n})"
            n += 1
        item["tag"] = tag
        used.add(tag)
    return outbounds, skipped

def main():
    # Public subscription URL (user explicitly requested public storage).
    # Environment secret, when configured, takes precedence over this fallback.
    sub_url = os.environ.get("SUBSCRIPTION_URL", "").strip() or "https://subs.faraphoto.ir/lG129y4XYAK0wA/djMsMzczNTUsMTc5NzE3MDYwMA.DmHwRk26pFVczOSjirEi5d-hI2p1MHmUMvxbul2l8xM"
    req = urllib.request.Request(sub_url, headers={"User-Agent": "sing-box-subscription-updater/1.0"})
    with urllib.request.urlopen(req, timeout=45) as response:
        raw = response.read(5 * 1024 * 1024 + 1)
    if len(raw) > 5 * 1024 * 1024:
        raise RuntimeError("subscription exceeds 5 MiB limit")
    content = decode_subscription(raw)
    lines = content.splitlines()
    proxies, skipped = convert(lines)
    if not proxies:
        raise RuntimeError("No supported proxy entries were converted; existing config was left unchanged")
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        config = json.load(f)
    old = config.get("outbounds", [])
    preserved = [x for x in old if x.get("type") not in ("vless", "vmess", "trojan", "shadowsocks", "urltest")
                 and x.get("tag") != GROUP_TAG]
    tags = [x["tag"] for x in proxies]
    urltest = {"type": "urltest", "tag": GROUP_TAG, "outbounds": tags,
               "url": TEST_URL, "interval": "3m", "tolerance": 0,
               "idle_timeout": "30m", "interrupt_exist_connections": True}
    selector = next((x for x in preserved if x.get("type") == "selector" and x.get("tag") == SELECTOR_TAG), None)
    if selector is None:
        selector = {"type": "selector", "tag": SELECTOR_TAG,
                    "outbounds": [GROUP_TAG, "direct"], "default": GROUP_TAG,
                    "interrupt_exist_connections": True}
        preserved.append(selector)
    else:
        selector["outbounds"] = [GROUP_TAG] + (["direct"] if any(x.get("tag") == "direct" for x in preserved) else [])
        selector["default"] = GROUP_TAG
    config["outbounds"] = [urltest] + preserved + proxies
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"Converted {len(proxies)} proxy entries.")
    print(f"Skipped {len(skipped)} unsupported/invalid entries.")
    for reason in skipped[:30]:
        print(f"SKIP: {reason}")
    if len(skipped) > 30:
        print(f"... and {len(skipped) - 30} more skipped entries.")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
