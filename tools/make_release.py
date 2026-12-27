"""Build a deterministic, source-inclusive release and a hash-pinned install command."""
import argparse
import base64
import gzip
import hashlib
import io
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parent.parent


def sources():
    selected = [ROOT / name for name in ("install.sh", "entry.py", "bootstrap.py", "VERSION", "dependencies.lock.json",
                                         "LICENSE", "NOTICE.md")]
    selected += sorted((ROOT / "argosbx").glob("*.py"))
    return sorted(set(selected), key=lambda p: p.relative_to(ROOT).as_posix())


def single_file(archive, digest, version):
    """One portable file for SSH uploads, with a read-only integrity check."""
    installer = archive.with_name(f"aaa-{version}.sh")
    header = """#!/usr/bin/env bash
# AAA __VERSION__ · GPL-3.0-or-later
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
tmp=$(mktemp -d /tmp/aaa-install.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
printf '%s\\n' '正在校验 AAA __VERSION__ 安装包…'
base64 --decode > "$tmp/aaa.tar.gz" <<'AAA_ARCHIVE'
"""
    footer = """AAA_ARCHIVE
(
  cd "$tmp"
  echo '__DIGEST__  aaa.tar.gz' | sha256sum --quiet -c -
  tar -xzf aaa.tar.gz
  cd argosbx-hy2
  sha256sum --quiet -c MANIFEST.sha256
)
if [[ ${1:-} == --verify ]]; then
  printf '%s\\n' '校验通过。未运行安装程序。'
  exit 0
fi
if [[ $EUID -ne 0 ]]; then
  printf '%s\\n' '请使用 sudo bash aaa-__VERSION__.sh 安装。' >&2
  exit 1
fi
if [[ ${1:-} == --download-only ]]; then
  dir=$(mktemp -d /root/aaa.XXXXXXXX)
  install -m 700 -- "$0" "$dir/aaa-__VERSION__.sh"
  printf '安装包已保存，未安装节点。稍后可运行 bash %s/aaa-__VERSION__.sh\\n' "$dir"
  exit 0
fi
bash "$tmp/argosbx-hy2/install.sh" "$@"
"""
    installer.write_bytes(header.replace("__VERSION__", version).encode() +
                          base64.encodebytes(archive.read_bytes()) +
                          footer.replace("__DIGEST__", digest).replace("__VERSION__", version).encode())
    checksum = hashlib.sha256(installer.read_bytes()).hexdigest()
    installer.with_suffix(".sh.sha256").write_bytes(f"{checksum}  {installer.name}\n".encode())
    return installer.name, checksum


def build(output, repo=None):
    version = (ROOT / "VERSION").read_text().strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("VERSION must be a stable semantic version")
    if repo and not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("Use owner/repository")
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    filename = f"argosbx-hy2-v{version}.tar.gz"
    buffer = io.BytesIO()
    manifest = []
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path in sources():
            relative = path.relative_to(ROOT).as_posix()
            content = path.read_bytes().replace(b"\r\n", b"\n")
            manifest.append(f"{hashlib.sha256(content).hexdigest()}  {relative}\n")
            item = tarfile.TarInfo("argosbx-hy2/" + relative)
            item.size = len(content)
            item.mode = 0o755 if path.suffix == ".sh" else 0o644
            tar.addfile(item, io.BytesIO(content))
        content = "".join(manifest).encode()
        item = tarfile.TarInfo("argosbx-hy2/MANIFEST.sha256")
        item.size = len(content)
        item.mode = 0o644
        tar.addfile(item, io.BytesIO(content))
    archive = output / filename
    # Stored DEFLATE avoids zlib/zlib-ng compressor differences across build
    # hosts. The small source bundle remains gzip-compatible and byte-reproducible.
    with archive.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=0) as out:
        out.write(buffer.getvalue())
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    script, checksum = single_file(archive, digest, version)
    (output / "SHA256SUMS").write_bytes(f"{digest}  {filename}\n".encode())
    if repo:
        url = f"https://github.com/{repo}/releases/download/v{version}/{filename}"
        quick = (ROOT / "quick.sh").read_text(encoding="utf-8")
        for name, value in (("archive_url", url), ("archive_sha256", digest)):
            quick, replaced = re.subn(rf"^{name}='[^'\n]+'$", f"{name}='{value}'", quick, flags=re.M)
            if replaced != 1:
                raise ValueError(f"quick.sh must contain one {name} pin")
        (output / "quick.sh").write_bytes(quick.encode("utf-8"))
        # A single pinned payload. Run the whole bootstrap under one identity,
        # preserving the interactive terminal and all optional installer arguments.
        command = ("bash -c 'set -eu; "
                   'if ((EUID)); then exec sudo bash -c "$BASH_EXECUTION_STRING" -- "$@"; fi; '
                   'export PATH=/usr/sbin:/usr/bin:/sbin:/bin; . /etc/os-release; '
                   '[[ $ID:$VERSION_ID == debian:13 ]] || { echo "需要 Debian 13"; exit 1; }; '
                   'if ! command -v curl >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then '
                   'export DEBIAN_FRONTEND=noninteractive; '
                   'for n in 1 2 3 4; do apt-get -o Acquire::Retries=3 update -qq && break; ((n<4)) || exit 1; sleep 5; done; '
                   'apt-get -o DPkg::Lock::Timeout=120 -o Acquire::Retries=3 install -y --no-install-recommends curl ca-certificates; fi; '
                   'f=$(mktemp); cleanup(){ rm -f -- "$f"; }; trap cleanup EXIT; '
                   f'get(){{ curl -q -fsSL --proto =https --retry 2 --retry-all-errors --connect-timeout 12 --max-time 120 "$@" {url.rsplit("/", 1)[0]}/{script} -o "$f"; }}; get || get -4; '
                   f'echo "{checksum}  $f" | sha256sum -c -; bash "$f" "$@"' + "' --")
        (output / "README.md").write_bytes(f"```bash\n{command}\n```\n".encode())
        (output / "INSTALL.md").write_text(
            f"# AAA v{version}\n\nDebian 13，amd64 / arm64。先设置专用灰云 A 记录并放行 TCP 80/443/8443、UDP 443。\n\n"
            f"```bash\n{command}\n```\n\n"
            f"仅下载并保存安装包可以复制下面这一条。重装系统会清空本机文件，如需保留请事先备份到其他设备。\n\n```bash\n{command} --download-only\n```\n\n"
            "此命令中的 SHA-256 必须来自你信任的发布页面。不要把同时下载的未认证校验文件当作独立信任来源。\n"
            "命令自动补齐 curl 和系统 CA。首次安装询问域名和可跳过的 HE 隧道信息。选择 HE 的 IPv6 Tunnel 标签页，整页复制粘贴即可启用每日轮换。有 Routed /48 时优先用它，验证不通过时尝试 Routed /64。无需 Update Key。也可在命令末尾追加 `--domain 你的域名` 无人值守安装。默认 HTTP-01 无需 API Token。新装使用本机 TLS 握手，升级保留旧节点。内核支持时启用 BBR，不更换内核。成功后输出双协议订阅及本地二维码。\n"
            "此文档为构建产物；仅在该版本附件已发布且 SHA-256 与此处一致后使用远程命令。未发布时请从已审查源码执行 sudo bash install.sh。\n",
            encoding="utf-8")
    return archive, digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", help="GitHub owner/repository; generates exact INSTALL.md")
    parser.add_argument("--output", default=str(ROOT / "dist"))
    args = parser.parse_args()
    path, digest = build(args.output, args.repo)
    print(f"Built: {path}\nSHA256: {digest}")
    if args.repo:
        print(f"Candidate install entry: {Path(args.output).resolve() / 'quick.sh'}")
        print(f"Install command: {Path(args.output).resolve() / 'INSTALL.md'}")
