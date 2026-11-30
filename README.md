# Kanade：管理串流账号和设备的服务端

如果你想让朋友从 Moonlight 连接你的一台 Sunshine 主机，Kanade 负责两件事：认出朋友的账号，记住你允许他连接哪台主机。**游戏仍在 Sunshine 那台电脑上运行，画面由 Moonlight 接收。** 只在家里用局域网串流，不必安装 Kanade。

| 装在哪里 | 装什么 |
|---|---|
| 有域名的服务器 | **Kanade** 和数据库。用你已有的反向代理提供 HTTPS。 |
| 运行游戏的 Windows 电脑 | **Sunshine**。要登记为在线主机，再运行[主机连接器](docs/companion.md)。它是连接远程 Kanade 的小程序，不是让你在游戏电脑上再部署一套服务器。 |
| 看画面、操作游戏的设备 | 带「在线设备」入口的 **Moonlight**。填写和主机相同的 Kanade 服务地址。 |

## 在服务器上部署

默认 [Compose 文件](docker-compose.yml) 只有三个服务：`db` 存数据，`migrate` 更新数据库结构，`app` 提供 API 和网页。**不带反向代理、不申请证书、不占用 80/443，也不把数据库端口映射出来。**

1. 安装 Docker 和 Compose，按[部署说明](docs/deployment.md#env)准备 `/secure/kanade.env`。首次部署要自己生成数据库密码和 Kanade 密钥；不要把这个文件提交到 Git。
2. 在 `docker-compose.yml` 所在目录运行：

   ```sh
   docker compose --env-file /secure/kanade.env config --quiet
   docker compose --env-file /secure/kanade.env up -d
   docker compose --env-file /secure/kanade.env ps -a
   ```

   `db` 和 `app` 应为 `healthy`。**`migrate` 显示 `Exited (0)` 是正常的**：数据库升级完就退出了。
3. 在**已有的反向代理**里，把你的域名（例如 `https://kanade.example.com`）转到 `http://127.0.0.1:8000`。这是代理和 Docker 在同一台宿主机时的地址；如果代理也跑在容器里，`127.0.0.1` 指向代理自己，请看[容器代理的接法](docs/deployment.md#proxy)。
4. 在服务器终端创建第一个 **Owner**。没有默认账号或密码：

   ```sh
   docker compose --env-file /secure/kanade.env exec app python -m kanade.cli init-admin
   ```

   然后用浏览器打开 **Kanade 首页 `/`**，例如 `https://你的域名/` 或内网的 `http://服务器地址:端口/`。所有人只登录一次：普通用户看到自己的设备，Admin 和 Owner 在同一个门户里还会看到账号管理和 ICE 设置。Owner 可以创建管理员，管理员可以创建普通用户；这些角色不自动获得别人的设备权限。旧安装已有管理员的，按[账号升级说明](docs/account-roles.md)指定 Owner，不用重建账号。

## STUN / TURN：用第三方，还是自己搭？

**STUN 帮两台电脑找到彼此可能用得上的公网地址，不转发画面；TURN 在直连不通时提供中继，会消耗带宽。** 它们都不是网站的 HTTPS 反向代理。Kanade 只把节点地址和临时凭证发给已授权的设备，不替你运行中继。只测账号、登记和授权，不必开 TURN。

用 Owner 或 Admin 在首页登录，进入门户里的 **ICE 管理**（`/admin/ice`），无需再次登录。不要把这些地址填进 Sunshine 的局域网设置。新安装默认启用 STUN、关闭 TURN Relay；选了提供商也不会自动开启中继。

| 你想怎么用 | 怎么配 |
|---|---|
| **只用第三方 STUN** | 可用默认的 `stun:stun.cloudflare.com:3478`。换服务时，在「STUN / TURN 节点」新增提供商给的 `stun:` 或 `stuns:` 地址并启用。保持 Relay 关闭；不需要 TURN 密钥，也不能保证所有网络都能直连。 |
| **用第三方 TURN，不运维中继服务器** | 当前内置了 **Cloudflare Realtime TURN**。在提供商处创建专用 TURN key，将它的 **Key ID 和对应 bearer** 注入 Kanade 的 `app`；管理页选 Cloudflare，只填引用名（例如 `MAIN`）和版本（例如 `V1`）。确认流量费用和告警后再打开「允许此服务使用 TURN Relay」。不是把普通账号 API token 或任意供应商的静态用户名、密码贴进网页。 |
| **自己部署 STUN / TURN** | 在有公网连通性的机器上单独部署 [coturn](https://github.com/coturn/coturn)。只做 STUN 就添加自己的 `stun:turn.example.com:3478` 并关闭 Relay。要提供 TURN，则给 coturn 设置 `realm`，启用 `use-auth-secret` 并设置随机 `static-auth-secret`，把**同一共享密钥**注入 Kanade 的 `app`。管理页选「自有 coturn」，新增并启用 `turn:turn.example.com:3478?transport=udp` 节点，填写对应的 realm、密钥引用和版本，再开 Relay。若用 `turns:`，先在 coturn 配好匹配域名的证书和 TLS 监听。 |

自建时，可以从下面这几行理解两边怎样对应（coturn 的 `turnserver.conf` 片段，不是完整的公网部署配置）：

```ini
listening-port=3478
realm=turn.example.com
use-auth-secret
static-auth-secret=<换成你自己生成的随机密钥>
```

例如把节点引用命名为 `MAIN`，Kanade 的 `KANADE_TURN_SECRET_MAIN` 就要与 `static-auth-secret` **完全相同**。coturn 若在 NAT 后，还要正确设置它对外公布的地址、映射监听端口及中继端口范围。不要开启匿名中继，也不要把这份配置提交到 Git。

**密钥放哪里？** 以上面名字为例，Cloudflare 用 `KANADE_CLOUDFLARE_TURN_MAIN_V1_ID` 和 `KANADE_CLOUDFLARE_TURN_MAIN_V1_BEARER`；自建 coturn 用 `KANADE_TURN_SECRET_MAIN`（没有版本后缀）。只选自己那一组。可以用下面这个额外的 Compose 文件把私有变量文件交给 `app`，不必改默认编排：

```yaml
# compose.turn.yml：这个文件只写路径，不写密钥。
services:
  app:
    env_file:
      - /secure/kanade-turn.env
```

把所需的变量和值写入服务器上的 `/secure/kanade-turn.env`，限制为部署账号可读。在 Compose 目录执行 `docker compose --env-file /secure/kanade.env -f docker-compose.yml -f compose.turn.yml up -d app`。如果本来就用了测试镜像覆盖文件，保留原来的 `-p` 和 `-f` 参数，再追加 `-f compose.turn.yml`，不要意外换回 `latest`。**管理页只填引用名，不填密钥原文。**

**怎么验？** 自建节点要放行 coturn 实际配置的监听端口和 UDP 中继端口范围；仅在网站代理上放行 HTTPS 443 不够。先用支持 ICE 的测试客户端分别验证能取得 `srflx`（STUN 发现的地址）和 `relay`（TURN 实际分配的地址），再做双机串流。后台显示「签发成功」只证明发出了凭证，不证明画面走了中继。当前 Windows 固定路径实验也不是公网 TURN 串流验收。关闭 Relay 只会停发新凭证；费用、轮换和故障处理见 [STUN/TURN 管理说明](docs/ice-admin.md)。

## 怎么知道已经连上了？

- **能登录网页**：只说明账号和 HTTPS 入口可用，还没有登记主机。
- **能在 Moonlight 的「在线设备」里看到主机**：主机用连接器登记后，把设备码给客户端；主机批准申请，或通过独立的添加密码验证，客户端才得到授权。
- **能看到游戏画面**：这是另一步。首次串流仍要把 Moonlight 显示的 PIN 输入 **Sunshine** 的配对页面，不是在 Kanade 网页输入。当前在线音视频走的是双机实验路径，不能把登录成功当成公网串流已经跑通。

第一次联调，从[三端测试步骤](docs/online-mode-test.zh.md)开始。管理 STUN/TURN 看 [ICE 配置](docs/ice-admin.md)；本地开发、数据库测试和 Windows 工作区限制见[隔离运行说明](docs/isolated-run.md)和 [Windows 工具](scripts/windows/README.md)。
