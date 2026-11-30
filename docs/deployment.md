# 部署 Kanade：接到你已有的反向代理

默认接法：`用户 → 你的 HTTPS 反向代理 → 同机 127.0.0.1:8000 → Kanade API → 数据库`。服务器不需要安装 Sunshine 或 Moonlight。证书的申请、续期和 443 端口都由现有代理管理，Kanade 不再附带代理容器。

<a id="env"></a>
## 1. 准备镜像和环境变量

以下命令在**部署服务器**的 Compose 文件所在目录执行，需要 Docker Engine 和 Docker Compose **2.33.1 或以上**。确认版本：`docker compose version`。需要访问私有 GHCR 仓库时，先用有 `read:packages` 权限的账号登录 `ghcr.io`。不要把令牌写在命令行或配置仓库里。

在仓库外新建 `/secure/kanade.env`，只允许部署账号读取（例如 `chmod 600 /secure/kanade.env`）。下面是格式示例，不要直接用占位值：

```dotenv
POSTGRES_PASSWORD=替换为第一个随机值
KANADE_DATABASE_URL=postgresql+psycopg://kanade:替换为同一个数据库密码@db:5432/kanade
KANADE_SECRET=替换为另一个独立的随机值
```

可分别运行两次 `openssl rand -hex 32` 生成两个值。十六进制密码可以原样放入连接串；使用其他密码时，记得对连接串中的特殊字符做 URL 编码。**`KANADE_SECRET` 首次生成后要保存并备份，不要每次重启都换**。新部署无需设置 `KANADE_DOMAIN`。

默认镜像来自 `ghcr.io/leisurelyyrsc/kanade:latest`。生产升级建议通过 `KANADE_IMAGE` 固定经过验证的镜像摘要；`app` 和 `migrate` 必须用同一版本。**功能分支的测试镜像不等于 `latest`**，使用测试制品时看下文。

<a id="configure-and-start"></a>
## 2. 启动并创建账号

```sh
docker compose --env-file /secure/kanade.env config --quiet
docker compose --env-file /secure/kanade.env pull
docker compose --env-file /secure/kanade.env up -d
docker compose --env-file /secure/kanade.env ps -a
```

`db` 健康后才会迁移数据库；`migrate` 退出码为 0 后才会启动 `app`。如果失败，先看 `docker compose --env-file /secure/kanade.env logs migrate app`，不要删除数据库重试。只检查镜像名时用 `config --images`；完整的 `config` 输出可能包含密码。

从终端运行 `docker compose --env-file /secure/kanade.env exec app python -m kanade.cli init-admin`，按提示创建第一个 Owner。首次创建不要加 `-T`，也不要把密码写进命令。升级旧库、新建用户和转移所有权见[账号说明](account-roles.md)。

<a id="proxy"></a>
## 3. 填写已有反向代理的上游

| 你的代理在哪里 | 填什么上游 |
|---|---|
| 和 Docker 在同一台机器，代理直接运行在宿主机上 | `http://127.0.0.1:8000`。如果这个端口已占用，在私有环境文件设 `KANADE_PORT=18000`，重新 `up -d`，代理改填 `http://127.0.0.1:18000`。 |
| 代理是另一个 Docker 容器 | 不要填 `127.0.0.1`。将代理接入 Kanade 的 `edge` 网络（默认项目名下为 `kanade_edge`），在代理自己的编排里给它分配一个固定且未占用的地址。上游填 `http://app:8000`，将 `KANADE_PROXY_IP` 设为**代理在这个网络的实际 IPv4 地址**。不要接入数据库网络。 |
| 代理在另一台机器 | 默认的本机回环端口不能从远端访问，这是有意的。先建立私有隧道转到部署机的回环端口，或设计只允许指定代理访问的私网入口。不建议把 API 改成全网监听，更不要开放 5432。 |

代理端要**保留公网域名和非默认端口**（`Host`）、**覆盖而非透传客户端自带的 `X-Forwarded-Proto` 和 `X-Forwarded-For`**，并支持 WebSocket 升级（`/v1/events`）。对外是 HTTPS，所以传给上游的协议应为 `https`。用户不应直接访问上游 HTTP 地址登录。

Kanade 只信任一个直接代理地址。同机回环转发的默认设计使用 Docker 网桥网关；若与已有网段冲突，按 Compose 的中文注释一起调整子网、网关和受信地址。不要把受信地址改成 `*`，也不要将不可信的应用与 Kanade 放在同一宿主机信任边界内。

**验收**：从另一台机器打开 `https://你的域名/account`，证书应受信，普通测试账号应能登录。如果页面能开但登录或保存返回 403，先核对 `Host`、公开端口、协议头以及直接代理的实际 IP，不要关闭 HTTPS 或来源检查。

### 可选：内网直接用 HTTP，不配置访问域名

仅在可信测试网络中，可以给 `app` 设置 `KANADE_ALLOW_HTTP_ACCOUNT_LOGIN=1` 并重新创建该容器。在不经过代理的部署中，用 `uvicorn kanade.main:app --host 0.0.0.0 --port 8000 --no-proxy-headers` 直接运行 API，并按需要把宿主机的测试端口映射到容器 8000。这个开关不改变端口绑定，也不自动开放防火墙。旧的单地址变量 `KANADE_LAN_TEST_HTTP_ORIGIN` 不再使用；升级时须显式打开新开关。

普通用户在浏览器打开 `http://服务器地址:测试端口/account`。换网卡 IP 或域名不需要再登记，但要在新地址重新登录。**不需要配置 CORS 白名单**：账户网页和 API 本来就在同一个地址，Kanade 不授权其他来源的网页读取账户数据，写请求仍校验 `Origin`，注销还需要当前会话的 CSRF 令牌。HTTP 不能加密密码或 Cookie，请用专用测试账号；用户管理和 ICE 管理仍要求 HTTPS。

## 4. 旧版自带代理怎么迁移？

先记下当前镜像版本和 Compose 项目名，备份 PostgreSQL 及外部环境文件。在维护窗口里，**用旧版 Compose 文件**单独执行 `docker compose --env-file /secure/kanade.env stop proxy`、`docker compose --env-file /secure/kanade.env rm -f proxy`，释放它占用的端口。不要加 `-v`，不要运行 `down --volumes`。如果旧代理由别处管理，就不要执行这两条命令。

配置好外部代理和证书后，使用新版文件、原项目名和原数据库卷启动。确认迁移成功、外部域名可以登录，再恢复访问。旧证书卷不会自动转交给外部代理，应保留到迁移验证完成。若要回退跨数据库版本的升级，仅换镜像不够，须使用匹配的数据库备份。

<a id="isolated-rem-2-lab-no-registry-publication"></a>
## 单独测试功能分支镜像，不改生产部署

使用 Linux/amd64 测试机、独立数据库和 `kanade-online-server-linux-amd64-…` 制品，不要把测试镜像当成 GHCR 已发布版本。解压与该提交匹配的制品，执行 `sha256sum -c SHA256SUMS`、`docker load -i kanade-image.tar.gz`，核对 `docker image inspect --format '{{.Id}}' "$(cat IMAGE_TAG)"` 与 `IMAGE_ID`。将 `IMAGE_TAG` 中的值写入**测试**环境文件的 `KANADE_TEST_IMAGE`。

```sh
docker compose -p kanade-test --env-file /secure/kanade-test.env -f docker-compose.yml -f deploy/compose.online-test.yml config --images
docker compose -p kanade-test --env-file /secure/kanade-test.env -f docker-compose.yml -f deploy/compose.online-test.yml pull db
docker compose -p kanade-test --env-file /secure/kanade-test.env -f docker-compose.yml -f deploy/compose.online-test.yml up -d --pull never
```

测试环境默认使用自己的外部 HTTPS 入口；只测内网普通账号时，也可按上文启用 HTTP。如果和另一套部署共用宿主机，须选择不同的端口、无冲突的 Docker 子网／网关和独立项目名。后续 `exec`、`ps` 等命令沿用相同的 `-p`、`--env-file` 和两个 `-f` 参数。完成后按[三端测试说明](online-mode-test.zh.md)登记主机和客户端。
