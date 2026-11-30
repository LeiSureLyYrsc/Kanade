# Kanade 管理员：STUN 与 TURN

在 **Kanade 首页 `/`** 用 Admin 或 Owner 登录一次，从门户进入「ICE 管理」，不是在 Foundation 面板配置。HTTP 和 HTTPS 使用相同的角色检查，也没有第二张管理员登录表单。管理页只做服务配置，不登记主机或客户端，不接受原生 PIN，也不提供“预览 TURN 密码”。

Web 会话最长 15 分钟；退出会在服务端作废整个门户会话。页面写操作检查同源和 CSRF，不需要浏览器保存访问令牌或刷新令牌。走 HTTPS 时会话 Cookie 带 `Secure`；直接走 HTTP 时不带，网络路径上的第三方可能读取密码或会话。如果由代理终止 TLS，应正确传递外部协议和主机名，只信任指定代理的转发头。

## 初次配置

1. 检查默认服务。新装选择 **Cloudflare Realtime TURN**、启用 STUN、关闭 Relay。选择提供者与授权签发是两件事；填写 `stun:stun.cloudflare.com:3478` 只能做地址发现。
2. 需要自建节点时，添加独立的 STUN 或 TURN 地址，设置区域和优先级。数字越小越优先；客户端的区域提示仅影响同等授权下的选择。替换 STUN 地址时，先添加并启用替代节点，再移除原节点。
3. 运维先在服务进程的秘密存储中部署提供者所需的值。管理页只填**引用名和版本**。不要在节点 URL、区域、备注、工单、日志或可提交文件中放账号 token、key ID、bearer 或共享秘密。
4. 确认费用负责人和告警阈值后，再开启 **允许此服务使用 TURN Relay**。打开管理页不会向 Cloudflare 请求凭证。“最近签发成功”只说明一次控制面请求成功，不是公网连通性证明。

## 关闭、轮换与故障

- **关闭 Relay 会立即停止新签发**；已交付的 600 秒凭证不会被主动撤销，现有 allocation 不保证同时断开。保留 STUN 可让设备继续进行地址发现；STUN 不保证 NAT 穿透。
- coturn 的共享秘密使用 `KANADE_TURN_SECRET_<REF>`。轮换时先准备新的独立引用，协调 coturn 信任域与 API 进程，切换节点引用和版本；不要把 Cloudflare bearer 当作 HMAC 密钥。先在隔离环境验证相同区域与优先级下的选择，再清退旧引用。
- Cloudflare 运行时使用**专用 TURN key 的 ID 和 bearer**，不使用账户管理 token。运行进程从 `KANADE_CLOUDFLARE_TURN_<REF>_<VERSION>_ID` 和 `KANADE_CLOUDFLARE_TURN_<REF>_<VERSION>_BEARER` 读取这一对值。引用名限 1–48 位大写字母、数字及下划线。真实联调前由运维另行核实 `account_id`、Calls/Realtime TURN 权限与预算。不要向浏览器提供创建密钥的入口。轮换时先向所有签发进程注入新版本，再切换管理页引用和版本；不要在原版本下静默换值。
- 401/403：核对所选版本及专用 key 的权限；429：遵循 `Retry-After`，降低签发频率并查看供应商限额。Kanade 的 TURN 签发预算为每会话每分钟 10 次、每服务每分钟 120 次；仅 STUN 不消耗签发预算。超时或无效响应时检查 HTTPS 出站与供应商状态。不要开启含请求头、完整 URL、用户名或响应体的调试记录。不要为了排错把真实 key 写进测试。没有可用 TURN 时，请分别查看 STUN 可用性与最近签发结果。

## 备份、升级与回退

停止旧签发实例并隔离其流量；不要让不认识 Relay 开关的旧实例与新实例同时对外服务。升级前对数据库做受访问控制的备份，记录 `alembic current` 以及 ICE 节点 ID、种类、区域、优先级、启停、引用名和版本。秘密存储按独立的灾备流程保管；**不要**把运行环境导出为配置备份。检查历史地址与类型是否相符，特别是被标作 STUN 的 TURN 地址。

在备份副本上先做 `alembic upgrade head`，核对节点数量、ID 与排序，再对停写后的目标库迁移。已有 coturn 配置不应切到 Cloudflare，也不应因此启用已禁用节点。先放行只读管理检查；确认策略、引用版本和已启用节点符合预期后再放行发证入口。

回退时先关闭新签发、隔离所有发证入口和实例，再恢复升级前的备份与匹配版本的程序。仅回退二进制或执行 `alembic downgrade` **不能**把“Relay 已关闭”传给旧代码。重新核对旧节点和 secret store，确认旧实例实际行为获准后才恢复流量。数据库恢复不会撤销已交付的凭证。

## 费用与发布门槛

独立点对点 Relay 按约 **US$0.05/GB 中继出站**预算，而非按发证次数预算。Realtime SFU 与 TURN 的特定互通流量不另收 TURN 费，不是任意 TURN 免费。上线前以账户实际[价格](https://developers.cloudflare.com/realtime/sfu/platform/pricing/)及[条款](https://developers.cloudflare.com/realtime/turn/faq/)确认为准。停止新签发不是账单硬封顶。

此功能不转发媒体。M2a Windows 双机和原生 LAN 回归仍待实测；本次不放行公网串流、M2b/M3/M4 或生产 coturn。

### 本次隔离验收（2026-11-21）

从 `D:\Github\RemoteAPP` 运行既有 D 盘测试环境。以下脚本为本工作区验收装置，不是生产启动命令；每次创建独立的回环 PostgreSQL 测试库。报告使用绝对路径，避免把 JUnit 写进源码目录。

```powershell
$run = "$PWD\build\kanade\webui-check\run.ps1"
$out = "$PWD\build\kanade\webui-check\out"
& $run -PytestArgs @('tests', '--ignore=tests/browser', '--ignore=tests/m2a', '-q', "--junitxml=$out/api-final.xml")
# 在独立 PowerShell 进程中启用真实浏览器验收：
$env:KANADE_BROWSER_TEST = '1'
& $run -PytestArgs @('tests/browser', '-q', "--junitxml=$out/browser-final.xml")
```

| 证据（`build/kanade/webui-check/out/`） | 结果 | 证明的范围 |
|---|---:|---|
| `api-final.xml` | 539 通过，0 失败、0 跳过 | 含 13 项迁移、108 项模拟适配器、27 项发证策略、38 项管理员权限、1 项 OpenAPI 一致性检查，以及既有回归 |
| `browser-final.xml` | 8 通过，0 失败、0 跳过 | 真实 Edge + 本地 HTTPS：登录、权限拒绝、策略与节点修改、最后一个 STUN 保护、跨站拒绝、Cookie 不能代设备、注销及泄漏检查 |

供应商测试使用模拟回包；未使用真实 Cloudflare key、创建 allocation 或产生串流流量。
