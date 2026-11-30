# 快速上手（中文，v1.0.1）

> 注意：VPNGate 节点由志愿者运营，会记录连接元数据；"非 hosting" 不代表一定是住宅 IP。

## 准备

- 一台全新的主流 Linux VPS（支持 Debian / Ubuntu、RHEL / Oracle / Rocky / Alma / CentOS / Fedora、Arch、openSUSE、Alpine，以及 `x86_64` / `arm64` 等 Docker 支持架构），root 权限，已开启 TUN（`/dev/net/tun` 存在）。
- 一个解析到这台机器的域名，例如 `bridge.example.com`。
- 防火墙/安全组放行：80、443（TCP），20000–60000（TCP 给 VLESS，UDP 给 Hysteria2）。

## 一键安装

```sh
git clone https://github.com/chengamki-tech/vpngate-bridge.git
cd vpngate-bridge
sudo bash scripts/install.sh --domain bridge.example.com --email you@example.com
```

脚本会：安装 Docker 和依赖 → 构建网关与 sing-box 镜像 → 启动只监听本机的 3x-ui 面板（只存用户，不开任何入站）→ 申请 Let's Encrypt 证书 → 配置 nginx 的 HTTPS 订阅 → 创建第一个用户 `user1` → 安装 `vgb` 命令并启动 systemd 服务 `vpngate-bridge`。重复执行是安全的，不会覆盖已有密码和数据。

常用参数：

| 参数 | 作用 |
| --- | --- |
| `--countries US,JP` | 只扫描这些国家 |
| `--max-countries 4` | 最多同时启用几个国家，不填默认不限制 |
| `--cert F --key F` | 使用已有证书 |
| `--self-signed` | 自签证书，仅供测试 |
| `--panel-url/--panel-user/--panel-pass` | 使用已有的 3x-ui 面板（必须所有入站都关闭） |
| `--user NAME` | 第一个用户名 |

## 日常使用

```sh
vgb status                      # 服务状态和当前出口
vgb logs                        # 实时日志
vgb links                       # 每个用户的订阅链接（保密！）
vgb add-user 小明 50 30         # 新增用户：50 GiB，30 天；0 表示不限
vgb users                       # 用户列表、用量、到期
vgb gateways                    # 查看已创建的国家网关、延迟及本地中继端口
vgb create-gateway US both 2    # 通过管理 API 为指定国家创建网关（异步等待完成）
vgb swap-exit JP JP             # 立即替换指定出口为同国备用节点
vgb socks5-list                 # 查看静态 SOCKS5/HTTPS 代理池
vgb doctor                      # 环境自检
vgb version                     # 查看版本号 (1.0.1)
```

程序会自动通过 `vpngate.net` 主站及 `sites.aspx` 镜像站容灾拉取节点并提取 TCP/UDP 双协议配置，同时并发预筛可达的 TCP 端口以加速首次扫描。如果一个合格节点都没有，服务以退出码 75 结束，systemd 每 5 分钟自动重试。新增或删除用户后几秒内会自动生效；3x-ui 面板短时重启或会话过期会自动恢复，不会断开已建立的 OpenVPN 网关，已有用户的订阅链接保持不变。

面板只监听本机，需要时用 SSH 隧道访问：

```sh
ssh -L 2053:127.0.0.1:2053 root@bridge.example.com
```

然后在浏览器打开 `/etc/vpngate-bridge/panel.env` 里的 `PANEL_URL`。

## 崩溃后恢复

- 只有控制器被杀：桥接容器会在 10 秒租约到期后自己停下，并写出最终流量快照。下次启动时自动结算，不需要任何操作。
- 整台机器断电，或桥接容器被强杀：没有最终流量快照。服务下次启动会自动恢复：按崩溃前最后一次计数采样（最多约 5 秒前）结账，这是真实用量的下限、不会记成 0，那几秒之后的流量不计入；同时写入审计记录，把流量同步到面板，清理残留后重新开始。不需要手动操作。
- 想看历史结账记录：`vgb reconcile --audit`。

## 已知限制

- VPNGate 出口支持 TCP 和 UDP 目的地；静态 SOCKS5/HTTPS 代理出口仅支持 TCP。
- 证书续期后会自动重启服务，重启会重新扫描节点，期间订阅会短暂不可用。
