# 免费节点订阅（自动更新）

从公开免费节点源聚合节点，做 TCP 连通性/延迟测速后，按延迟排序生成
**Clash / Mihomo** 与 **V2Ray / sing-box** 两种订阅，由 GitHub Actions
每天自动更新。目标是找能用于 YouTube / TikTok 的节点，但请先看下面的
「限制」——**不保证解锁**。

## 订阅链接（直接复制到客户端）

| 格式 | 链接 |
| --- | --- |
| Clash / Mihomo | `https://raw.githubusercontent.com/SoupD/-/main/subscriptions/clash.yaml` |
| V2Ray（base64） | `https://raw.githubusercontent.com/SoupD/-/main/subscriptions/v2ray.txt` |
| sing-box | `https://raw.githubusercontent.com/SoupD/-/main/subscriptions/sing-box.json` |
| 明文节点列表（排查用） | `https://raw.githubusercontent.com/SoupD/-/main/subscriptions/nodes.txt` |
| 测速报告 | `https://raw.githubusercontent.com/SoupD/-/main/subscriptions/report.json` |

> 仓库名就是一个连字符 `-`，链接里 `SoupD/-/main/...` 是正确写法，不要改。

## 怎么导入

- **Clash Verge Rev / Mihomo Party / ClashX Meta 等**：订阅/配置 → 新建 →
  粘贴 Clash 链接 → 更新。导入后在「代理」里选「自动测速」，或在
  「YouTube」「TikTok」分组里挑延迟低的节点；规则已把
  youtube.com / googlevideo.com / tiktok.com 等域名分流到对应分组。
- **v2rayN / v2rayNG / Shadowrocket（小火箭）等**：订阅设置 → 添加 →
  粘贴 V2Ray 链接 → 更新订阅，再对节点做一次本地延迟测试后选用。
- **sing-box 客户端（Hiddify / NekoBox 等）**：添加配置/订阅 → 粘贴
  sing-box 链接。注意这份 JSON 也可以直接当 sing-box 配置文件使用，
  默认本地混合入站端口 2080。

## 更新频率

- GitHub Actions 每天 UTC 02:17（约北京时间 10:17）自动运行一次：
  抓取 `sources.txt` 中的公开源 → 解析 vmess / vless / trojan / ss /
  hysteria2 / tuic → 去重 → 并发 TCP 测速 → 保留延迟最低的约 200 个 →
  重新生成订阅并提交回仓库。
- 也可以在仓库的 **Actions** 页面手动点 **Run workflow** 立即更新。
- 客户端里记得开启订阅自动更新（或手动刷新），否则拿到的是旧节点。

## ⚠️ 安全风险（重要）

- 这些是**陌生人运营的免费节点**，运营方可以看到你的连接目标，
  未加密流量甚至可能被监听、篡改或记录。
- **不要**用这些节点登录银行、邮箱、社交等重要账号，不要传输身份证、
  密码、支付等敏感数据；重要业务请用自己可信的付费服务或自建节点。
- 节点随时可能失效、限速或被封，速度和稳定性没有任何保证。
- 本仓库是公开仓库，订阅链接任何人都能访问和转发。

## 测速的限制（诚实说明）

- 脚本做的是 **TCP 端口连通性 + 握手延迟**测试，在 GitHub Actions 的
  服务器上运行。它只证明「测速机器能连上节点端口」，
  **不验证协议握手是否成功，不保证能打开 YouTube / TikTok**，
  更不代表你本地网络下的真实速度和延迟。
- YouTube / TikTok 能否使用还取决于节点出口 IP 的地区与风控
  （例如 TikTok 对部分地区 IP 直接拒绝服务）。导入后请在本地客户端
  里逐个实测，挑真正能播的节点。
- hysteria2 / tuic 是 UDP 协议，TCP 测速对它们无效，脚本会单独保留
  少量并在节点名中标注「UDP未测」，需本地实测。

## 自己改源 / 本地运行

- 节点来源在 `sources.txt`，每行一个公开订阅 URL，增删后下次
  Actions 运行自动生效。单个源失效只会被跳过并记录在
  `subscriptions/report.json` 里，不会让整次更新失败。
- 本地运行（只需 Python 3 标准库，无第三方依赖）：

  ```bash
  python3 update_nodes.py --max-test 800 --max-keep 200 --timeout 3
  ```

- 如果一次运行没有测到任何可用节点，脚本会报错退出并保留旧订阅文件，
  避免把好订阅覆盖成空文件。
