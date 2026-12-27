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
LABELS = {"server4": r"Server IPv4(?: Address)?", "client4": r"Client IPv4(?: Address)?",
          "server6": r"Server IPv6(?: Address)?", "client6": r"Client IPv6(?: Address)?",
          "prefix": r"Routed\s*/64(?:\s+Prefix)?"}


def validate(config):
    try:
        if (not isinstance(config, dict) or set(config) not in (set(LABELS), set(LABELS) - {"prefix"})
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
    if re.search(r"(?m)^[ \t]*(?:auto|iface)\s", text):
        return parse_debian(text)
    values = {}
    for key, label in LABELS.items():
        matches = re.findall(r"(?im)^[ \t]*" + label + r"(?:\s*:\s*|\s+)([0-9a-f.:/]+)(?=\s|$)", text)
        if len(matches) != 1:
            raise ValueError("请只粘贴一条隧道，检查 " + label.split("(")[0].replace(r"\s*", " ") + " 字段")
        value = matches[0]
        if key in ("server6", "client6"):
            value = value.removesuffix("/64")
        values[key] = value
    return validate(values)


def read_block():
    # Bracketed paste keeps the whole clipboard together, even with blank lines.
    tty = sys.stdin.isatty() and sys.stdout.isatty()
    if tty:
        print("\033[?2004h", end="", flush=True)
    lines = []
    bracketed = False
    try:
        while True:
            try:
                line = input().strip()
            except EOFError:
                break
            if not lines and line.startswith("\033[200~"):
                bracketed = True
                line = line.removeprefix("\033[200~")
            end = bracketed and line.endswith("\033[201~")
            if end:
                line = line.removesuffix("\033[201~")
            if not bracketed and (not line or line == "0"):
                break
            if len(lines) >= 100 or len(line) > 1024:
                raise ValueError("内容太长，请只粘贴一个 HE 示例框。")
            lines.append(line)
            if end or (not bracketed and re.match(r"(?i)^(gateway\s+|Routed\s*/64\b.*[0-9a-f:]+/64\b)", line)):
                break
    finally:
        if tty:
            print("\033[?2004l", end="", flush=True)
    return "\n".join(lines).strip()


def prompt():
    print("\n免费 IPv6 · 直接回车跳过")
    print("HE → Example Configurations → Debian/Ubuntu，复制框内整段，粘贴后回车即可。")
    text = read_block()
    if not text:
        return None
    result = parse(text)
    print("已识别 HE 隧道，正在测试 IPv6…")
    return result


def period(timestamp):
    # Rotation boundary 04:00 China Standard Time, independent of the VPS timezone.
    local = dt.datetime.fromtimestamp(timestamp, dt.timezone(dt.timedelta(hours=8)))
    return (local - dt.timedelta(hours=4)).date().isoformat()


def candidate(config):
    return str(ipaddress.IPv6Network(config["prefix"]).network_address + secrets.randbelow(2**64 - 2) + 2)


def routing_config(state):
    # A prefix supplied after setup only affects source routing. Keep the
    # registered endpoints, subscriptions and firewall identity unchanged.
    cfg = state["config"]
    if "routed" in state:
        return validate({**cfg, "prefix": state["routed"]})
    return cfg


def add_prefix(run, state, value):
    cfg = validate({**state["config"], "prefix": value})
    net = ipaddress.IPv6Network(cfg["prefix"])
    assigned = json.loads(run(["ip", "-j", "-6", "address", "show"]).stdout)
    if any(ipaddress.IPv6Address(a["local"]) in net for dev in assigned for a in dev["addr_info"]):
        raise ValueError("此地址段已经在使用，保留原配置。")
    if any(row.get("priority") == 17640 for row in json.loads(run(["ip", "-6", "-j", "rule", "show"]).stdout)):
        raise ValueError("IPv6 策略路由编号冲突，已保留原配置")
    state["routed"] = str(net)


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
    if any(17639 <= row.get("priority", -1) <= 17641 or str(row.get("table")) == TABLE for row in existing):
        raise ValueError("IPv6 策略路由编号冲突，已保留原配置")
    if run(["ip", "-6", "route", "show", "table", TABLE], check=False).stdout.strip():
        raise ValueError("IPv6 路由表已被占用")
    assigned = json.loads(run(["ip", "-j", "-6", "address", "show"]).stdout)
    prefix = ipaddress.IPv6Network(config["prefix"]) if "prefix" in config else ()
    if any(ipaddress.IPv6Address(a["local"]) == ipaddress.IPv6Address(config["client6"])
           or ipaddress.IPv6Address(a["local"]) in prefix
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
    due = "prefix" in cfg and (rotate or not old or state.get("period") != period(now))
    if "prefix" not in cfg:
        old = state["address"] = cfg["client6"]
        route(run, old)
    elif old:
        run(["ip", "-6", "addr", "replace", old + "/128", "dev", DEV, "nodad"])
        route(run, old)
    else:
        route(run, cfg["client6"])
    if due:
        address = state.setdefault("pending", candidate(cfg))
        save(state)
        run(["ip", "-6", "addr", "replace", address + "/128", "dev", DEV, "nodad",
             "preferred_lft", "0", "valid_lft", "900"])
        if probe(run, address):
            run(["ip", "-6", "addr", "replace", address + "/128", "dev", DEV, "nodad",
                 "valid_lft", "forever", "preferred_lft", "forever"])
            route(run, address)
            state.update(address=address, period=period(now), online=True, checked=now)
            state.pop("pending")
            if old and old != cfg["client6"]:
                state["retiring"] = old
            save(state)
        else:
            state.update(online=bool(old and probe(run, old)), checked=now)
    else:
        state.update(online=probe(run, old), checked=now)
    if state.get("retiring"):
        old = state["retiring"]
        run(["ip", "-6", "addr", "change", old + "/128", "dev", DEV,
             "preferred_lft", "0", "valid_lft", "86400"], check=False)
        state.pop("retiring")
    if not state["online"]:
        # Remove the dead default only in our private table. Source-bound probes
        # and the next scheduled check will restore it before retrying.
        run(["ip", "-6", "route", "del", "default", "dev", DEV, "table", TABLE], check=False)
    save(state)
    return state["online"] and "pending" not in state
