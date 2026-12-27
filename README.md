# AAA 个人节点 v0.4.0

一台 Debian 13 VPS，一个私人 HTTPS 订阅。电脑用 Clash Verge Rev，iPhone 用 Shadowrocket。日常管理只需输入 `sudo aaa`，按回车即可重新查看订阅和二维码。

## 一键安装或升级

在 Debian 13 VPS 的 SSH 终端复制执行这一行。需要已安装 curl 和系统 CA 证书，并使用 root 或有 sudo 权限的账号。

```bash
(f=$(mktemp) && trap 'rm -f "$f"' EXIT && curl -fsSL --retry 3 https://github.com/bababoyi6/a/releases/download/v0.4.0/quick.sh -o "$f" && echo "93548c377676e7b2d8825fbf47e4ef25b4a8d21760b91d6adba21615ac119301  $f" | sha256sum -c - && bash "$f")
```

命令先校验安装脚本，再下载并核验 [v0.4.0 发布包](https://github.com/bababoyi6/a/releases/tag/v0.4.0)。新安装按提示输入域名，HE 隧道可跳过。已有双协议节点升级后刷新原订阅即可。

## 首次安装前的准备

1. **确认服务器**。使用 Debian 13、amd64 或 arm64、systemd，至少留 1 GiB 磁盘空间。准备一条指向本机公网 IPv4 的专用 A 记录，例如 `node.example.com`。该域名不要同时配置 AAAA、CNAME 或 CDN 代理。原有域名满足条件就沿用，无需 Cloudflare Token 或添加优选域名。
2. **检查云防火墙**。放行 TCP 80、443、8443 和 UDP 443。80 用于证书签发和续期，8443 用于订阅。首次安装前这些端口应空闲。已有自定义防火墙时，先自行确认放行，再使用下方单文件安装方式并追加 `--firewall-external`。

### 可选的单文件安装

也可以下载 [aaa-0.4.0.sh](https://github.com/bababoyi6/a/releases/download/v0.4.0/aaa-0.4.0.sh)，用 SFTP 上传到 VPS，在文件所在目录执行下面的命令。已是 root 时可省略 sudo。

```bash
sudo bash aaa-0.4.0.sh
```

安装包内含管理程序源码，先核验内置压缩包和文件清单，再联网安装 Debian 依赖、下载并核验官方组件。可先运行 `bash aaa-0.4.0.sh --verify`，它只做完整性检查。来自外部的安装文件还应与可信来源提供的 SHA-256 比对。

新安装按提示输入域名。升级现有双协议节点会沿用原凭据、订阅链接及已选参数。切换内核时可能短暂断线。旧的单协议部署不会自动覆盖。使用审查过的源码也可直接运行 `sudo bash install.sh`。无人值守安装可追加 `--domain node.example.com`，之后从菜单配置 IPv6。

## 启用 HE 免费 IPv6

已有 [Tunnel Broker](https://tunnelbroker.net/) 隧道时，在安装最后一步配置。也可以先按回车跳过，以后进入 **更多管理 → IPv6 管理 → 配置 HE 隧道**。

- 需要 VPS 的网卡直接持有 HE 登记的公网 IPv4，内核支持 SIT。云厂商和本机防火墙需要允许本机与 HE 服务端之间的 **IP 协议号 41**。开放 TCP 或 UDP 的 41 端口没有作用。
- 从同一条隧道的 Tunnel Details 复制含以下五项的文字。可直接粘贴英文标签和值，不用逐个填写。不要复制密码或 Update Key。

```text
Server IPv4 Address
Server IPv6 Address
Client IPv4 Address
Client IPv6 Address
Routed /64
```

- 粘贴完毕另起一行输入 `0` 并回车。识别成功后输入 `1` 确认。脚本检查接口冲突、策略路由和新出口能否建立 HTTPS 连接。未连通时保留原代理。启用或关闭后刷新原订阅，无需换链接。
- Client IPv6 是固定入口。代理到支持 IPv6 的目标时优先使用 IPv6。每天北京时间 04:00 后的健康检查从 Routed /64 中选取新出口，先测试再切换。切换成功后，旧地址最多再保留 24 小时供原连接使用。日常轮换无需刷新订阅，也不会重启内核。仅支持 IPv4 的目标仍经 VPS 访问。
- HE 使用独立接口 `aaa-he` 和策略路由表 17641，不替换整台 VPS 的默认路由。保留优先级 17639–17641。隧道故障时会重试，IPv4 代理继续保留。安装时的出口检查不能确认从你的手机到 VPS 的 IPv6 入口一定可达。
- 地址变化只影响新的 IPv6 连接。运营商前缀保持不变，网站仍可通过登录、Cookie 或设备特征识别用户。更换出口可能触发重新登录。单机两种协议共用同一 VPS，无法保证整机或所有入口失联后仍然可用。

## 电脑和手机怎么用

安装完成后，把同一条私人地址分别粘贴到两个客户端的订阅导入框，保留默认 User-Agent。不要把二维码或链接发给别人。

**Clash Verge Rev** 选中此配置，开启服务模式和虚拟网卡（TUN），确认使用规则模式，在 PROXY 中选 **自动选择**。旧配置如曾手选 Fast Open，刷新后重新选一次。需要手选时只有 **VLESS** 和 **Hysteria2** 两种协议。

- 自动选择比较两种协议的可用性及 HTTPS 响应时间，每 30 秒探测，容差 150 毫秒以减少频繁切换。启用 HE 后优先使用可达的 IPv6 入口，再尝试 IPv4 代理。已有连接断开时可能需要应用重连。延迟探测不能代表实际下载带宽。
- VLESS 使用 REALITY Vision 和 TCP 443。Clash 的普通 VLESS 已合并 TCP Fast Open，实际效果取决于操作系统和网络路径。Hysteria2 使用 UDP 443，保留默认拥塞控制和接收窗口。没有额外的 Fast Open 节点。
- Clash 配置启用严格路由、双栈虚拟地址、TCP/UDP 53 接管和通过代理的加密 DNS。业务规则没有 DIRECT。两种代理都不可用时应当连接失败。检查客户端本地覆盖设置，避免本机规则重新添加直连或改写 DNS。

**Shadowrocket** 将全局路由设为 **代理**，检查 DNS 设置并启用通过代理解析，关闭本地 DNS 回退。HE 可用时先选择带 IPv6 后缀的协议，连不上时改选同名无后缀的 IPv4 代理。普通节点订阅无法强制更改 iOS 的 DNS、全局路由或自动切换设置。

**验证隐私**。分别在 Wi-Fi 和蜂窝网络检查访问网站时的公网地址与 DNS 解析结果。普通访问不应出现本地运营商的出口或解析器。保持 TUN 或 VPN 运行再测试代理失联。客户端关闭、系统排除路由、订阅首次下载、代理入口域名解析、系统更新与证书申请均有各自的联网路径。需要断开 VPN 也禁止联网时，还须使用设备级网络策略。服务端限制代理进程访问私网、云元数据和传统 DNS 端口，业务域名通过两组加密解析器处理。

## 日常操作

| 输入 sudo aaa 后选择 | 用途 |
| --- | --- |
| 1 或回车 | 查看订阅和二维码 |
| 2 | 检查本机服务、网络防护、证书和代理转发，按需修复 |
| 3 | 检查 sing-box 稳定版本，确认后更新 |
| 4 | 管理 IPv6、重置凭据、查看详情、回滚或卸载 |

- 健康任务每分钟检查本地服务，持续异常才尝试修复，并限制重试频率。外网探测失败不会单独触发整机重启。证书进入到期前 30 天的续期窗口后自动处理。脚本保留系统的 APT 更新策略，并撤销旧版 AAA 自己创建且未被管理员改动的禁用配置。
- 卸载默认保留本机凭据备份。重置订阅和连接密码会使两个设备的旧信息同时失效。不能通过普通回滚恢复旧凭据、跨越 HE 开关状态或退到当前依赖安全基线之前。
- 排查速度时可运行 `sudo argosbx netdiag --seconds 30`，同时用电脑或手机下载，比较网络队列、TCP 重传、Fast Open 计数、UDP 缓冲错误和 CPU。比较不同时间段、不同运营商时使用同一目标和相同文件。脚本仅在系统允许时调节 BBR、FQ 和缓冲参数。
- 旧版若使用入口域名，希望改用固定 IPv4，可运行 `sudo argosbx endpoint 你的公网IPv4` 后刷新订阅。新安装默认固定已核验的 IPv4。旧版手动启用的高丢包实验配置可用 `sudo argosbx vless-rate off` 关闭。

## 构建与验证

```bash
python3 -B -m unittest discover -s tests
python3 -B tools/make_release.py --output dist/v0.4.0
cd dist/v0.4.0
sha256sum -c SHA256SUMS
sha256sum -c aaa-0.4.0.sh.sha256
bash aaa-0.4.0.sh --verify
```

锁定版本和校验值见 [dependencies.lock.json](dependencies.lock.json)。官方引擎校验与本地协议测试见 [验证流程](.github/workflows/verify.yml)。[IPv6 实验](tools/ipv6_lab.py) 和 [延迟模拟](tools/wan_lab.py) 只适合独立的临时网络命名空间。模拟结果不能预测国内三网晚高峰、真实 HE 路径、客户端界面行为或长期稳定性。
