# 快速上手（中文）

> 实验性项目，不是生产就绪。VPNGate 节点由志愿者运营，会记录连接元数据；"非 hosting" 不代表一定是住宅 IP。

## 准备

- 一台全新的 Debian / Ubuntu 或 Oracle Linux 9 / RHEL 9 VPS，root 权限，已开启 TUN（`/dev/net/tun` 存在）。
- 一个解析到这台机器的域名，例如 `bridge.example.com`。
- 防火墙/安全组放行：80、443（TCP），20000–60000（TCP 给 VLESS，UDP 给 Hysteria2）。

## 一键安装

```sh
git clone https://github.com/chengamki-tech/vpngate-bridge.git
cd vpngate-bridge
sudo bash scripts/install.sh --domain bridge.example.com --email you@example.com
```

脚本会：安装 Docker 和依赖 → 构建网关与 sing-box 镜像 → 启动只监听本机的 3x-ui 面板（只存用户，不开任何入站）→ 申请 Let's Encrypt 证书 → 配置 nginx 的 HTTPS 订阅 → 创建第一个用户 `user1` → 启动 systemd 服务 `vpngate-bridge`。重复执行是安全的，不会覆盖已有密码和数据。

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
vgb status            # 服务状态和当前出口
vgb logs              # 实时日志
vgb links             # 每个用户的订阅链接（保密！）
vgb add-user 小明 50 30  # 新增用户：50 GiB，30 天；0 表示不限
vgb users             # 用户列表、用量、到期
vgb doctor            # 环境自检
```

首次扫描会逐个探测节点，通常需要 10–30 分钟；如果一个合格节点都没有，服务以退出码 75 结束，systemd 每 5 分钟自动重试。新增或删除用户后几秒内会自动生效，已有用户的订阅链接不变。

面板只监听本机，需要时用 SSH 隧道访问：

```sh
ssh -L 2053:127.0.0.1:2053 root@bridge.example.com
```

然后在浏览器打开 `/etc/vpngate-bridge/panel.env` 里的 `PANEL_URL`。

## 崩溃后恢复

- 只有控制器被杀：桥接容器会在 10 秒租约到期后自己停下，并写出最终流量快照。下次启动时自动结算，不需要任何操作。
- 整台机器断电，或桥接容器被强杀：没有可信的最终快照，服务会拒绝启动，以免把流量记成 0。处理步骤：

```sh
vgb stop
vgb reconcile                         # 先看：最后一次计数采样，最多是崩溃前约 5 秒
vgb reconcile --accept-last-sample --reason "机房断电"
vgb start
```

结算按最后一次采样的数值计（这是真实用量的下限），会写入审计记录，可以用 `vgb reconcile --audit` 查看。

## 已知限制

- VPNGate 出口支持 TCP 和 UDP 目的地；静态 SOCKS5 出口只支持 TCP。
- 证书续期后会自动重启服务，重启会重新扫描节点，期间订阅会短暂不可用。
