"""Interactive UI. Every operation reacquires its own locks through the launcher."""
import json
import os
from pathlib import Path
import subprocess
import sys

LAUNCHER = "/usr/local/bin/argosbx"
DATA = Path("/var/lib/argosbx-hy2")
MAIN = ("查看订阅和二维码", "检查并修复", "检查更新", "更多管理")
MORE = ("IPv6 管理", "重置订阅和连接密码", "查看详细运行信息", "恢复上一个版本", "卸载（保留备份）")


def call(*args):
    return subprocess.run([LAUNCHER, *args]).returncode == 0


def ask(prompt, required):
    return input(prompt + "  输入「" + required + "」继续，回车取消\n> ").strip() == required


def draw(title, items, back, summary=False):
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb"
    blue, end = ("\033[96m", "\033[0m") if color else ("", "")
    if color:
        print("\033[2J\033[H", end="")
    print(f"\n  {blue}{title}{end}\n  " + "─" * 32)
    if summary:
        call("summary")
        print("  " + "─" * 32)
    for n, label in enumerate(items, 1):
        print(f"  {blue}{n}.{end}  {label}")
    print(f"  {blue}0.{end}  {back}\n")
    return input("请选择 [回车查看订阅] > " if summary else "请选择 [回车返回] > ").strip() or ("1" if summary else "0")


def ipv6():
    path = Path("/etc/argosbx-hy2/he.json")
    state = json.loads(path.read_text()) if path.exists() else {}
    fixed = bool(state) and "prefix" not in state["config"] and "routed" not in state
    choice = draw("IPv6 管理", ("粘贴 HE 整页配置", "启用每日轮换" if fixed else "立即更换出口", "关闭 HE 隧道"), "返回")
    if choice == "1":
        call("he", "setup")
    elif choice == "2" and (fixed or ask("网站可能要求重新登录。", "更换")):
        call("he", "rotate")
    elif choice == "3" and ask("将移除本项目的隧道，保留 IPv4 代理。", "关闭"):
        call("he", "off")


def update():
    if call("check-update"):
        info = json.loads((DATA / "update.json").read_text())
        if info["installed"] == info["available"]:
            print("已是最新稳定版。")
        elif ask("更新代理内核会短暂断开连接。", "更新"):
            call("update", "--expected", info["available"])


def menu():
    more = False
    version = (Path(__file__).resolve().parent.parent / "VERSION").read_text().strip()
    try:
        while True:
            items = MORE if more else MAIN
            choice = draw("更多管理" if more else f"AAA 个人节点   v{version}", items,
                          "返回" if more else "退出", not more)
            if choice == "0":
                if not more:
                    return
                more = False
                continue
            if not more and choice == "4":
                more = True
                continue
            if choice not in map(str, range(1, len(items) + 1)):
                print("请输入菜单中的数字。")
            elif not more:
                (lambda: call("subscription"), lambda: call("doctor"), update)[int(choice) - 1]()
            elif choice == "1":
                ipv6()
            elif choice == "2" and ask("所有设备的旧链接和密码都会失效，需要重新导入。", "重置"):
                call("rotate", "both")
            elif choice == "3":
                call("status")
            elif choice == "4" and ask("恢复上一版本会短暂中断服务。", "恢复"):
                call("rollback")
            elif choice == "5" and ask("将停止代理并撤销项目网络设置，保留备份。", "卸载"):
                if call("uninstall"):
                    return
            input("\n按回车返回…")
    except (EOFError, KeyboardInterrupt):
        print()
