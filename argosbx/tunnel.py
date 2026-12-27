"""HE 6in4 for one service. No credentials, host default route or DNS edits."""
import datetime as dt
import ipaddress
import json
import re
import secrets
import subprocess
import sys
import time

DEV = "aaa-he"
TABLE = "17641"
MAX_PASTE = 65536
LABELS = {"server4": r"Server IPv4(?: Address)?", "client4": r"Client IPv4(?: Address)?",
          "server6": r"Server IPv6(?: Address)?", "client6": r"Client IPv6(?: Address)?",
          "prefix": r"Routed\s*/64(?:\s+Prefix)?"}


def validate(config):
    try:
        if (not isinstance(config, dict) or set(config) not in (set(LABELS), set(LABELS) - {"prefix"}, set(LABELS) | {"prefix48"})
                or not all(isinstance(v, str) for v in config.values())):
            raise ValueError
        remote, local = (ipaddress.IPv4Address(config[k]) for k in ("server4", "client4"))
        peer, client = (ipaddress.IPv6Address(config[k]) for k in ("server6", "client6"))
        if (not all(ip in ipaddress.IPv6Network("2000::/3") for ip in (peer, client))
                or remote == local or any(not ip.is_global or ip.is_multicast for ip in (remote, local, peer, client))
                or peer == client or int(peer) >> 64 != int(client) >> 64
                or any("%" in value for value in config.values())):
            raise ValueError
        if "prefix" in config:
            net = ipaddress.IPv6Network(config["prefix"])
            if (net.prefixlen != 64 or not net.is_global or client in net
                    or net.network_address not in ipaddress.IPv6Network("2000::/3")):
                raise ValueError
        if "prefix48" in config:
            wide = ipaddress.IPv6Network(config["prefix48"])
            if (wide.prefixlen != 48 or not wide.is_global or client in wide or wide.overlaps(net)
                    or wide.network_address not in ipaddress.IPv6Network("2000::/3")):
                raise ValueError
    except (ValueError, TypeError, KeyError):
        raise ValueError("HE 地址不匹配，请重新复制同一条隧道的完整配置。") from None
    return config


def parse_debian(text):
    # Parse data only. Never source interfaces files or execute network hooks.
    lines = [line.split() for line in text.splitlines() if line.strip()]
    error = "请只复制 HE 的 Debian/Ubuntu 示例框，从 auto 到 gateway 的完整内容。"
    if (len(lines) < 2 or lines[0] != ["auto", "he-ipv6"]
            or lines[1] != ["iface", "he-ipv6", "inet6", "v4tunnel"]):
        raise ValueError(error)
    fields = {}
    for parts in lines[2:]:
        if len(parts) != 2 or parts[0] in fields:
            raise ValueError(error)
        fields[parts[0]] = parts[1]
    if (set(fields) != {"address", "netmask", "endpoint", "local", "ttl", "gateway"}
            or fields["netmask"] != "64" or not re.fullmatch(r"[0-9]{1,3}", fields["ttl"])
            or not 1 <= int(fields["ttl"]) <= 255):
        raise ValueError(error)
    # The point-to-point /64 is not a delegated prefix.
    return validate({"client6": fields["address"].removesuffix("/64"), "server6": fields["gateway"],
                     "server4": fields["endpoint"], "client4": fields["local"]})


def parse(text):
    if len(text) > MAX_PASTE:
        raise ValueError("粘贴内容过长，请只复制一个 IPv6 Tunnel 页面。")
    text = text.translate(dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff\u2060")))
    if re.search(r"(?i)Example Update URL|https?://[^\s/]+@|/nic/update\b", text):
        raise ValueError("不要粘贴更新链接或密钥，请只复制左上角 IPv6 Tunnel 页。")
    if re.match(r"\s*(?:auto|iface)\s", text):
        return parse_debian(text)
    if re.search(r"(?im)^\s*(?:auto|iface)\s+he-ipv6\b|/etc/network/interfaces", text) and not re.search(
            r"(?i)\bRouted\s*/64\b", text):
        raise ValueError("这是 Example Configurations 示例页。请点左上角 IPv6 Tunnel，找到 Routed /64 后全选复制。")
    # Browsers serialize the table as tabs, separate lines, or one long line.
    # Extract by label only. Never infer a delegated subnet from an endpoint.
    text = " ".join(text.replace("：", ":").split())
    if len(re.findall(r"(?i)\bTunnel ID\s*:", text)) > 1:
        raise ValueError("一次只粘贴一个隧道的 IPv6 Tunnel 页面。")
    values = {}
    for key, label in LABELS.items():
        matches = list(re.finditer(r"(?i)\b" + label + r"(?=[: ]|$)", text))
        if len(matches) != 1:
            raise ValueError("没有找到唯一的 " + label.split("(")[0].replace(r"\s*", " ")
                             + "，请复制同一条隧道的 IPv6 Tunnel 全页。")
        value_match = re.match(r"(?: *: *| +)([0-9a-fA-F.:/]+)(?= |$)", text[matches[0].end():])
        if not value_match:
            raise ValueError("HE 地址不完整，请重新复制 IPv6 Tunnel 全页。")
        value = value_match[1]
        if key in ("server6", "client6"):
            value = value.removesuffix("/64")
        values[key] = value
    wide = list(re.finditer(r"(?i)\bRouted\s*/48(?:\s+Prefix)?(?=[: ]|$)", text))
    if len(wide) > 1:
        raise ValueError("发现多个 Routed /48，请只复制一个隧道。")
    if wide:
        tail = text[wide[0].end():].lstrip(" :")
        if not re.match(r"(?i)Assign\s*/48\b", tail):
            match = re.match(r"([0-9a-fA-F:]+/48)(?= |$|\[)", tail)
            if not match:
                raise ValueError("Routed /48 不完整，请重新复制 IPv6 Tunnel 全页。")
            values["prefix48"] = match[1]
    validate(values)
    if "prefix48" in values:
        values["prefix48"] = str(ipaddress.IPv6Network(values["prefix48"]))
    for key in ("server6", "client6"):
        values[key] = str(ipaddress.IPv6Address(values[key]))
    values["prefix"] = str(ipaddress.IPv6Network(values["prefix"]))
    return values


def _read_terminal():
    # Read even the page footer. Stopping at Routed /64 would leave the rest
    # of a non-bracketed paste queued for the next menu or the caller's shell.
    import os
    import select
    import termios
    import tty
    fd = sys.stdin.fileno()
    previous = termios.tcgetattr(fd)
    data = bytearray()
    overflow = False
    tail = b""
    try:
        tty.setcbreak(fd, termios.TCSANOW)
        print("\033[?2004h", end="", flush=True)
        while True:
            chunk = os.read(fd, 4096)
            if not chunk or chunk == b"\x04":
                break
            if len(data) + len(chunk) > MAX_PASTE:
                overflow = True
            elif not overflow:
                data.extend(chunk)
            tail = (tail + chunk)[-16:]
            if b"\033[201~" in tail:
                break
            if data.startswith(b"\033[200~"):
                continue
            # Older SSH terminals do not send bracketed paste delimiters.
            if tail.endswith((b"\r", b"\n")) and not select.select([fd], [], [], 0.6)[0]:
                break
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, previous)
        print("\033[?2004l", flush=True)
    if overflow:
        raise ValueError("粘贴内容过长，请只复制一个 IPv6 Tunnel 页面。")
    return data.decode("utf-8", errors="replace")


def read_block():
    text = _read_terminal() if sys.stdin.isatty() else sys.stdin.read(MAX_PASTE + 1)
    return text.strip().removeprefix("\033[200~").removesuffix("\033[201~").strip()


def prompt(allow_prefix=False):
    print("\n免费 IPv6 · 直接回车跳过")
    print("点 HE 左上角 IPv6 Tunnel，看到 Routed /64 后全选复制，粘贴整页即可。")
    print("粘贴内容不回显。若仍在等待，请按回车。")
    fixed = None
    while True:
        text = read_block()
        if not text:
            return fixed
        if allow_prefix and re.fullmatch(r"[0-9a-fA-F:]+/64", text):
            return {"prefix": text}
        try:
            result = parse(text)
        except ValueError as exc:
            if not sys.stdin.isatty():
                raise
            print(f"{exc}\n请重新粘贴，或按回车跳过。")
            continue
        if "prefix" not in result and sys.stdin.isatty():
            fixed = result
            print("这是固定入口示例。请改粘贴 IPv6 Tunnel 整页启用每日轮换，或直接回车只用固定地址。")
            continue
        if "prefix" in result:
            pools = "/48 和 /64，优先使用 /48" if "prefix48" in result else "/64"
            print(f"已识别 Routed {pools}，正在验证…")
        return result


def period(timestamp):
    # Rotation boundary 04:00 China Standard Time, independent of the VPS timezone.
    local = dt.datetime.fromtimestamp(timestamp, dt.timezone(dt.timedelta(hours=8)))
    return (local - dt.timedelta(hours=4)).date().isoformat()


def candidate(config, previous=None):
    """Pick a new /64 within the allocation, without enumerating subnets."""
    net = ipaddress.IPv6Network(config.get("prefix48", config["prefix"]))
    old = ipaddress.IPv6Address(previous) if previous else None
    if net.prefixlen == 48:
        subnet = secrets.randbelow(65536)
        if old is not None and old in net:
            subnet = ((int(old) >> 64) + 1 + secrets.randbelow(65535)) % 65536
        base = net.network_address + (subnet << 64)
    else:
        base = net.network_address
    host = secrets.randbelow(2**64 - 2) + 2
    if old == base + host:
        host = 2 if host == 2**64 - 1 else host + 1
    return str(base + host)


def routing_config(state):
    # Later allocations only change the routing state, never the node identity.
    cfg = dict(state["config"])
    if "routed" in state:
        cfg["prefix"] = state["routed"]
    if "routed48" in state:
        cfg["prefix48"] = state["routed48"]
    return validate(cfg)


def add_prefix(run, state, value, wide=None):
    current = routing_config(state)
    cfg = {**current, "prefix": value}
    if wide:
        cfg["prefix48"] = wide
    validate(cfg)
    additions = {}
    priorities = set()
    networks = []
    for key, field, priority in (("prefix", "routed", 17640), ("prefix48", "routed48", 17638)):
        if key not in cfg:
            continue
        net = ipaddress.IPv6Network(cfg[key])
        if key in current:
            if ipaddress.IPv6Network(current[key]) != net:
                raise ValueError("地址段与已有配置不一致，未改动。")
            continue
        additions[field] = str(net)
        priorities.add(priority)
        networks.append(net)
    if not additions:
        return False
    assigned = json.loads(run(["ip", "-j", "-6", "address", "show"]).stdout)
    if any(ipaddress.IPv6Address(a["local"]) in net for dev in assigned for a in dev["addr_info"] for net in networks):
        raise ValueError("此地址段已经在使用，保留原配置。")
    if any(row.get("priority") in priorities for row in json.loads(run(["ip", "-6", "-j", "rule", "show"]).stdout)):
        raise ValueError("IPv6 策略路由编号冲突，已保留原配置")
    state.update(additions)
    state.pop("pending", None)
    state.pop("period", None)
    return True


def exit_mode(state):
    cfg = routing_config(state)
    if "prefix" not in cfg:
        return "固定出口 · 粘贴 IPv6 Tunnel 整页可开启轮换"
    if state.get("pending"):
        return "轮换待重试"
    if "prefix48" in cfg:
        if state.get("address") and ipaddress.IPv6Address(state["address"]) in ipaddress.IPv6Network(cfg["prefix48"]):
            return "每日轮换 · /48"
        return "每日轮换 · /64 备用"
    return "每日轮换 · /64"


def guard(config):
    # 6in4 decapsulation exposes a new interface. Never open SSH or other local
    # services on the rotating addresses or forward packets to another interface.
    validate(config)
    return [
        "chain he_input { type filter hook input priority -5; policy accept;",
        f'ip protocol 41 ip daddr {config["client4"]} ip saddr != {config["server4"]} drop',
        f'iifname "{DEV}" ct state established,related accept',
        f'iifname "{DEV}" meta l4proto ipv6-icmp accept',
        f'iifname "{DEV}" ip6 daddr {config["client6"]} meta l4proto {{ tcp, udp }} th dport 443 accept',
        f'iifname "{DEV}" drop',
        "meta nfproto ipv6 meta l4proto { tcp, udp } th dport 443 ct state new drop", "}",
        "chain he_forward { type filter hook forward priority -5; policy accept;",
        f'iifname "{DEV}" drop', f'oifname "{DEV}" drop', "}"]


def policy(config, uid):
    rules = [(17639, "from", config["client6"])]
    if "prefix" in config:
        rules.append((17640, "from", config["prefix"]))
    if "prefix48" in config:
        rules.append((17638, "from", config["prefix48"]))
    return rules + [(17641, "uidrange", f"{uid}-{uid}")]


def rules(run, state, remove=False):
    current = json.loads(run(["ip", "-6", "-j", "rule", "show"]).stdout)
    wanted = policy(routing_config(state), state["uid"])
    for priority, kind, value in wanted:
        rows = [row for row in current if row.get("priority") == priority]
        if rows:
            row = rows[0]
            same = (ipaddress.ip_network(f'{row["src"]}/{row.get("srclen", 128)}') == ipaddress.ip_network(value)
                    if kind == "from" and row.get("src") not in ("all", None) else
                    kind == "uidrange" and row.get("uid_start") == row.get("uid_end") == state["uid"])
            if len(rows) != 1 or str(row.get("table")) != TABLE or not same:
                if remove:
                    continue
                raise ValueError("IPv6 策略路由优先级已被其他程序占用")
        if bool(rows) == remove:
            run(["ip", "-6", "rule", "del" if remove else "add", "priority", priority,
                 kind, value, "table", TABLE])


def link(run):
    result = run(["ip", "-j", "-d", "link", "show", "dev", DEV], check=False)
    return None if result.returncode else json.loads(result.stdout)[0]


def owned(info, state):
    data = info.get("linkinfo", {})
    cfg = state["config"]
    return (info.get("ifalias") == state["owner"] and data.get("info_kind") == "sit"
            and data["info_data"].get("remote") == cfg["server4"]
            and data["info_data"].get("local") == cfg["client4"])


def preflight(run, config):
    validate(config)
    if link(run):
        raise ValueError("已有同名网络接口，未覆盖")
    existing = json.loads(run(["ip", "-6", "-j", "rule", "show"]).stdout)
    reserved = {r[0] for r in policy(config, 0)} | {17640}
    if any(row.get("priority") in reserved or str(row.get("table")) == TABLE for row in existing):
        raise ValueError("IPv6 策略路由编号冲突，已保留原配置")
    if run(["ip", "-6", "route", "show", "table", TABLE], check=False).stdout.strip():
        raise ValueError("IPv6 路由表已被占用")
    assigned = json.loads(run(["ip", "-j", "-6", "address", "show"]).stdout)
    pools = [ipaddress.IPv6Network(config[k]) for k in ("prefix", "prefix48") if k in config]
    if any(ipaddress.IPv6Address(a["local"]) == ipaddress.IPv6Address(config["client6"])
           or any(ipaddress.IPv6Address(a["local"]) in net for net in pools)
           for dev in assigned for a in dev["addr_info"]):
        raise ValueError("此 HE 地址已经在使用，未改动现有隧道")


def ensure(run, state):
    cfg = validate(state["config"])
    info = link(run)
    if info is None:
        added = run(["ip", "tunnel", "add", DEV, "mode", "sit", "local", cfg["client4"],
                     "remote", cfg["server4"], "ttl", "64"], check=False)
        if added.returncode:
            raise ValueError("无法创建 6in4 隧道，请核对 VPS 是否支持 SIT 以及是否已有相同端点的隧道")
        try:
            run(["ip", "link", "set", DEV, "alias", state["owner"]])
        except BaseException:
            run(["ip", "link", "del", "dev", DEV], check=False)
            raise
    elif not owned(info, state):
        raise ValueError("HE 接口归属已变化，停止自动管理")
    run(["ip", "link", "set", DEV, "mtu", "1480", "up"])
    run(["ip", "-6", "addr", "replace", cfg["client6"] + "/128", "dev", DEV, "nodad"])
    routes = run(["ip", "-6", "-j", "route", "show", "table", TABLE], check=False)
    if routes.returncode == 0 and any(r.get("dev") != DEV or r["dst"] != "default"
                                     for r in json.loads(routes.stdout)):
        raise ValueError("HE 路由表存在其他程序的路由，未覆盖")
    rules(run, state)


def stop(run, state):
    info = link(run)
    if info and not owned(info, state):
        raise ValueError("HE 接口归属已变化，未移除")
    rules(run, state, remove=True)
    if info:
        run(["ip", "link", "del", "dev", DEV])


def probe(run, source):
    # TLS verification and IP literals avoid mistaking a resolver failure for a dead tunnel.
    for host, ip in (("cloudflare-dns.com", "2606:4700:4700::1111"), ("dns.google", "2001:4860:4860::8888")):
        try:
            check = run(["curl", "-q", "--ipv6", "--noproxy", "*", "--interface", source,
                         "--silent", "--max-time", "5", "--output", "/dev/null",
                         "--resolve", f"{host}:443:[{ip}]", "--write-out", "%{local_ip}",
                         f"https://{host}/dns-query"], check=False, timeout=7)
            if check.returncode == 0 and check.stdout.strip() == source:
                return True
        except subprocess.TimeoutExpired:
            continue
    return False


def route(run, address):
    run(["ip", "-6", "route", "replace", "default", "dev", DEV, "src", address, "table", TABLE])


def update(run, state, save, rotate=False, timestamp=None):
    """Journal the candidate before adding it. Most checks only test the live source."""
    now = time.time() if timestamp is None else timestamp
    cfg = routing_config(state)
    if rotate and "prefix" not in cfg:
        raise ValueError("启用轮换需要 HE 分配的 Routed /64。")
    ensure(run, state)
    old = state.get("address")
    due = "prefix" in cfg and (rotate or not old or "pending" in state or state.get("period") != period(now))
    if "prefix" not in cfg:
        old = state["address"] = cfg["client6"]
        route(run, old)
    elif old:
        run(["ip", "-6", "addr", "replace", old + "/128", "dev", DEV, "nodad"])
        route(run, old)
    else:
        route(run, cfg["client6"])
    if due:
        # Keep the live preferred source until a candidate passes TLS. If the
        # extra /48 is not routed yet, try the independently assigned /64 once.
        pools = [cfg]
        if "prefix48" in cfg:
            pools.append({"prefix": cfg["prefix"]})
        for pool in pools:
            net = ipaddress.IPv6Network(pool.get("prefix48", pool["prefix"]))
            address = state.get("pending")
            if not address or address == old or ipaddress.IPv6Address(address) not in net:
                address = candidate(pool, old)
            state["pending"] = address
            save(state)
            run(["ip", "-6", "addr", "replace", address + "/128", "dev", DEV, "nodad",
                 "preferred_lft", "0", "valid_lft", "900"])
            if not probe(run, address):
                continue
            run(["ip", "-6", "addr", "replace", address + "/128", "dev", DEV, "nodad",
                 "valid_lft", "forever", "preferred_lft", "forever"])
            route(run, address)
            state.update(address=address, period=period(now), online=True, checked=now)
            state.pop("pending")
            if old and old != cfg["client6"]:
                state["retiring"] = old
            save(state)
            break
        else:
            state.update(online=bool(old and probe(run, old)), checked=now)
    else:
        state.update(online=probe(run, old), checked=now)
    if state.get("retiring"):
        old = state["retiring"]
        result = run(["ip", "-6", "addr", "change", old + "/128", "dev", DEV,
                      "preferred_lft", "0", "valid_lft", "86400"], check=False)
        if result.returncode:
            assigned = json.loads(run(["ip", "-6", "-j", "addr", "show", "dev", DEV]).stdout)
            if any(addr["local"] == old for d in assigned for addr in d["addr_info"]):
                raise ValueError("旧出口尚未停用，已保留记录，稍后重试")
        state.pop("retiring")
    if not state["online"]:
        # Remove the dead default only in our private table. Source-bound probes
        # and the next scheduled check will restore it before retrying.
        run(["ip", "-6", "route", "del", "default", "dev", DEV, "table", TABLE], check=False)
    save(state)
    return state["online"] and "pending" not in state
