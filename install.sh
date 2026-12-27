#!/usr/bin/env bash
# GPL-3.0-or-later. Run from a verified release archive or a reviewed checkout.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C.UTF-8
if [[ ${EUID} -ne 0 ]]; then
  printf '%s\n' '请使用 sudo bash install.sh（不要把 Cloudflare Token 写入命令）。' >&2
  exit 1
fi
# shellcheck source=/dev/null
source /etc/os-release
if [[ ${ID:-} != debian || ${VERSION_ID:-} != 13 ]]; then
  printf '%s\n' '当前仅支持 Debian 13（trixie）。' >&2
  exit 1
fi
case "$(uname -m)" in x86_64|aarch64) ;; *) printf '%s\n' '仅支持 amd64 / arm64。' >&2; exit 1;; esac
[[ -d /run/systemd/system ]] || { printf '%s\n' '需要 systemd VPS。' >&2; exit 1; }
src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ -f "$src/argosbx/manager.py" && -f "$src/dependencies.lock.json" ]] || exit 1
# Serialize installer copies independently from manager's lifecycle lock.
runtime=/run/argosbx-hy2
[[ ! -L "$runtime" && ( ! -e "$runtime" || ( -d "$runtime" && -O "$runtime" ) ) ]] || {
  printf '%s\n' '安装器运行目录类型或归属异常。' >&2; exit 1;
}
install -d -m 700 "$runtime"
[[ ! -L "$runtime/installer.lock" ]] || { printf '%s\n' '安装器锁不能是符号链接。' >&2; exit 1; }
command -v flock >/dev/null || { printf '%s\n' '系统缺少 Debian 基础包 util-linux，请先修复系统。' >&2; exit 1; }
exec 8>"$runtime/installer.lock"
flock -n 8 || { printf '%s\n' '另一个安装器正在执行。' >&2; exit 1; }
base=/opt/argosbx-hy2
for location in "$base" /etc/argosbx-hy2 /var/lib/argosbx-hy2; do
  if [[ -e "$location" && ! -f "$location/.argosbx-owned" ]]; then
    printf '发现未知目录 %s，拒绝覆盖。\n' "$location" >&2
    exit 1
  fi
  [[ ! -L "$location" ]] || { printf '%s\n' '项目目录不能是符号链接。' >&2; exit 1; }
done
for unit in /etc/systemd/system/argosbx-*.service /etc/systemd/system/argosbx-*.timer; do
  if [[ -e "$unit" && ! -f /etc/argosbx-hy2/.argosbx-owned ]]; then
    printf '发现未知服务 %s，拒绝覆盖。\n' "$unit" >&2
    exit 1
  fi
done
if [[ -e /usr/local/bin/argosbx && ! -f "$base/.argosbx-owned" ]]; then
  printf '%s\n' '已有未知 argosbx 管理命令，拒绝覆盖。' >&2
  exit 1
fi
if [[ -e /usr/local/bin/aaa && ! -f "$base/.argosbx-owned" ]]; then
  printf '%s\n' '已有未知 aaa 命令，拒绝覆盖。' >&2
  exit 1
fi
# Debian package hooks should not inherit the private credential umask.
apt_install() (
  umask 022
  export DEBIAN_FRONTEND=noninteractive
  local opts=(-o Acquire::Retries=3 -o DPkg::Lock::Timeout=120)
  # apt-daily can hold the lists lock directly after first boot.
  for delay in 2 5 10 15 20 30 0; do
    if apt-get "${opts[@]}" update -qq; then
      apt-get "${opts[@]}" install -y --no-install-recommends "$@"
      return
    fi
    if ((delay == 0)); then
      printf '%s\n' '无法刷新 Debian 软件源，请检查网络和软件源后重试。' >&2
      return 1
    fi
    sleep "$delay"
  done
)
ensure_packages() {
  local tool missing=false
  for tool in python3 curl openssl nft ss sysctl flock tc ip modprobe qrencode useradd groupadd usermod; do
    command -v "$tool" >/dev/null || missing=true
  done
  [[ -s /etc/ssl/certs/ca-certificates.crt ]] || missing=true
  if [[ "$missing" == true ]] || ! python3 -I -B -c 'import ssl, http.client, ipaddress, tarfile, ctypes' 2>/dev/null; then
    printf '%s\n' '正在从 Debian 软件源补齐安装工具…'
    apt_install python3 ca-certificates curl openssl nftables iproute2 procps util-linux kmod qrencode passwd
  fi
}
ensure_packages
ensure_time_sync() {
  if [[ $(timedatectl show -p NTPSynchronized --value) == yes ]]; then
    return
  fi
  if [[ $(timedatectl show -p CanNTP --value) != yes ]]; then
    # Do not replace an existing time provider with a conflicting package.
    provider_found=false
    for provider in chrony ntpsec openntpd systemd-timesyncd; do
      if dpkg-query -W -f='${db:Status-Status}' "$provider" 2>/dev/null | grep -qx installed; then
        provider_found=true
      fi
    done
    if [[ "$provider_found" == false ]]; then
      apt_install systemd-timesyncd
    fi
  fi
  # timedated may have cached an empty NTP unit list before apt installed a
  # provider. Reload units and refresh that broker, without restarting the
  # time provider itself or replacing a working chrony/ntpsec installation.
  systemctl daemon-reload
  systemctl try-restart systemd-timedated.service
  # The package post-install may already have started and synchronized it.
  if [[ $(timedatectl show -p NTPSynchronized --value) != yes ]]; then
    timedatectl set-ntp true || {
      printf '%s\n' '无法启用时间同步；已刷新服务列表，请检查现有 NTP 服务是否被屏蔽或缺失。' >&2
      return 1
    }
  fi
  for ((attempt=0; attempt<60; attempt++)); do
    [[ $(timedatectl show -p NTPSynchronized --value) == yes ]] && break
    sleep 1
  done
  [[ $(timedatectl show -p NTPSynchronized --value) == yes ]] || {
    printf '%s\n' 'NTP 尚未同步，请检查现有时间服务和 UDP 123 可达性，再重新执行安装。' >&2
    return 1
  }
}
ensure_time_sync
if [[ ! -d /usr/local/bin ]]; then install -d -m 755 /usr/local/bin; fi
install -d -m 755 "$base" /etc/argosbx-hy2
install -d -m 711 /var/lib/argosbx-hy2
touch "$base/.argosbx-owned" /etc/argosbx-hy2/.argosbx-owned /var/lib/argosbx-hy2/.argosbx-owned
# A content-derived destination makes interrupted/repeated copies recoverable.
bundle=$(python3 -I -c 'import hashlib,pathlib,sys; p=pathlib.Path(sys.argv[1]); h=hashlib.sha256(); files=sorted(p.glob("argosbx/*.py"))+[p/x for x in ("entry.py","bootstrap.py","dependencies.lock.json","VERSION")]; [(h.update(x.relative_to(p).as_posix().encode()),h.update(x.read_bytes())) for x in files]; print(h.hexdigest()[:16])' "$src")
version=$(cat "$src/VERSION")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
app="$base/app-$version-$bundle"
finish_install() {
  if [[ -t 0 && $# == 0 ]]; then
    /usr/local/bin/argosbx he offer || printf '%s\n' 'IPv6 设置未完成，稍后可以输入 aaa 继续。'
  fi
  printf '%s\n' '安装完成，请导入以下私人订阅。'
  /usr/local/bin/argosbx subscription
}
if [[ ! -e "$base/app-transaction.json" && -L "$base/current" &&
      -x /usr/local/bin/aaa && ! -L /usr/local/bin/aaa &&
      -L /etc/argosbx-hy2/current &&
      $(readlink -f -- "$base/current") == "$app" && -x /usr/local/bin/argosbx ]]; then
  AAA_SETUP=1 /usr/local/bin/argosbx install "$@"
  finish_install "$@"
  exit 0
fi
stage=$(mktemp -d "$base/.app-XXXXXXXX")
trap '[[ -z ${stage:-} ]] || rm -rf -- "$stage"' EXIT
install -d -m 755 "$stage/argosbx"
install -m 644 "$src"/argosbx/*.py "$stage/argosbx/"
install -m 644 "$src/entry.py" "$src/bootstrap.py" "$src/dependencies.lock.json" "$src/VERSION" "$src/LICENSE" "$src/NOTICE.md" "$stage/"
chmod 755 "$stage"
if [[ ! -d "$app" ]]; then mv -- "$stage" "$app"; else rm -rf -- "$stage"; fi
stage=''
bootstrap="$base/bootstrap-$bundle.py"
if [[ -e "$bootstrap" ]]; then
  cmp -s -- "$app/bootstrap.py" "$bootstrap" || { printf '%s\n' '已有同名引导器内容异常，停止安装。' >&2; exit 1; }
else
  install -m 644 "$app/bootstrap.py" "$base/.bootstrap-next"
  mv -T -- "$base/.bootstrap-next" "$bootstrap"
fi
AAA_SETUP=1 python3 -I -B "$bootstrap" deploy "$app" "$@"
finish_install "$@"
