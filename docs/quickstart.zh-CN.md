# 快速上手（中文）

> 实验性项目，不是生产就绪。VPNGate 节点由志愿者运营，会记录连接元数据；"非 hosting" 不代表一定是住宅 IP。

## 准备

- 一台全新的 Debian / Ubuntu VPS，root 权限，已开启 TUN（`/dev/net/tun` 存在）。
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
| `--max-countries 4` | 最多同时启用几个国家 |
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

## 已知限制

- 只支持目的地为 TCP 的流量（SOCKS CONNECT），UDP 目的地尚未实现。
- 控制器被强制杀死（崩溃）后，流量账本需要人工对账才能再次启动；正常 `systemctl stop/restart` 没问题。
- 证书续期后会自动重启一次服务以加载新证书。
