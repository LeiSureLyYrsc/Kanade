# 在线模式：服务器、串流主机和客户端分别做什么

**Kanade 是独立部署的在线服务。** 它处理账号、设备目录、连接授权和会话租约。Sunshine 主机和 Moonlight 客户端分别作为设备连接到它。门户支持 HTTP 和 HTTPS，部署者决定是否使用反向代理。不要在 Sunshine 主机上为此安装 Kanade 服务器、PostgreSQL 或反向代理，也不要把 Sunshine 管理端口开放到公网。

| 位置 | 运行什么 | 测试成功时能看到什么 |
|---|---|---|
| 服务器 | Kanade API、数据库；是否使用 HTTPS 由部署者决定，Kanade 不自带代理 | 在 `/` 登录；普通用户能查看自己的设备，但不能打开管理员设置。 |
| Windows 串流主机 | 带内置主机连接器的 Sunshine Core | 在 Sunshine WebUI 登记主机后得到设备码；能看到另一个账号发来的申请。不在这台电脑部署 Kanade 服务端。 |
| Moonlight 客户机 | 带「在线设备」入口的 Moonlight | 用客户端账号登录同一服务，提交设备码经主机同意后，设备出现在在线列表。 |

## 先测登录、主机登记和跨账号授权

1. **服务器**：使用匹配本次测试的源代码或已核对的镜像，不要用未经核对的 `:latest`。在独立的测试部署上按 [部署说明](deployment.md) 准备域名、证书和独立的数据库。若用 Docker Compose，从同一版本的源代码根目录使用 `-f docker-compose.yml -f deploy/compose.online-test.yml`；在私有 `--env-file` 中设置 `KANADE_TEST_IMAGE` 指向**已经在该服务器装载或构建并核对**的测试镜像。该覆盖文件使 `app` 和 `migrate` 使用同一镜像，未设置则报错；它不会构建或下载镜像。Python wheel 不是容器镜像。先用 `docker compose … config --images` 核对，再启动测试部署。确认迁移到 `0004_owner_roles`，按 [账号角色说明](account-roles.md) 创建 Owner 和两个普通测试账号。不要对生产数据库试迁移。
2. **Sunshine 主机**：在 Core Web 面板的「在线模式」保存与客户端相同的服务地址，例如 `https://kanade.example.com:8443`。内网直连 HTTP 时填写实际的 `http://主机:端口`，客户端提示明文风险时按需确认。地址不带网页路径或 `/v1`，也不是 Sunshine 的管理地址。登录网页只验证人的账号，**不等于主机已登记**。
3. **第一次绑定自己的主机**：在 Sunshine WebUI 准备主机身份，复制显示的**公钥**。打开同一服务的 Kanade 首页 `/`，登录要拥有这台主机的账号。在绑定区核对账号、主机名和公钥，仅为自己正在配置的 Sunshine 生成**短时绑定码**。回到刚才的 Sunshine 页面粘贴绑定码、确认绑定。不要将绑定码交给别人。此流程需要双方都升级到支持网页绑定的版本；不要求在游戏主机安装 Python，也不用打开终端。
4. **Moonlight 客户机**：在「在线设备」用另一个测试账号登录同一地址，填写绑定后 Sunshine 显示的**设备码**，而非短时绑定码。选择主机确认后，在 Sunshine WebUI 核对申请者再批准或拒绝。**通过条件**：批准前看不到该主机，批准后能看到该授权；换一个没有授权的账号不会看到它。第一次原生串流仍需输入 **Sunshine PIN**。Moonlight 中的「打开 Kanade 门户」只是打开已登录服务的首页，不会把客户端密码或令牌交给浏览器。

网页版负责主机登记、在线心跳和处理申请，不代表音视频链路已经建立。旧版控制台[主机连接器](companion.md)以及下方的传输实验仍是独立流程；不要同时使用两套连接器重复登记同一台主机，也不要复制设备私钥来使不同运行身份相同。

## 再测音视频（独立的双机实验）

如果拿到 CI 的 `kanade-online-server-linux-amd64-…`，这是服务器的镜像归档，不是 Windows 主机连接器。在测试服务器解压后，先运行 `sha256sum -c SHA256SUMS` 和 `docker load -i kanade-image.tar.gz`，再比较 `docker image inspect --format '{{.Id}}' "$(cat IMAGE_TAG)"` 与 `IMAGE_ID`；将 `IMAGE_TAG` 的值填入上述私有环境文件。Windows 主机使用同一源码提交的 Python wheel；两台 Windows 机器使用同一份有来源记录的带标签侧车。不要用旧 `:latest` 代替。

上面的控制面检查不要求物理主机之间能直接串流；**实际串流要求额外条件**。当前 Windows 实验路径使用两台获准的机器、两端匹配的带 `kanade_transport` 标签的侧车、固定可直达的外层端点，以及经核对的主机／客户端实验清单，并非已验收的公网自动穿透方案。

- 主机的 `python -m kanade.windows_host_lab --config <主机清单>` 会启动并监管**独立的便携 Core**，不是接管正在使用的 Sunshine 服务。保留日常配置不变。实验配置只允许规定的七项（包括环回绑定、强制 LAN 加密和 `system_tray = disabled`）；**不能把含 `kanade_enabled` 的日常配置直接当实验配置**。若端口已占用，换用空闲的隔离测试机，不要强停生产服务。这种刻意隔离的实验模式没有托盘，正常桌面服务的托盘应另外验证。
- 客户机使用 `--kanade-lab-config <客户端清单>` 启动 Moonlight GUI，从已授权的在线设备发起连接。客户端清单与主机清单的格式不同。核对侧车和便携 Core 的哈希、对端的安装身份和公钥、相互对应的端点。不要在 Moonlight 手动添加环回地址来替代在线路径，也不要将原生管理端口映射进隧道。
- 首次原生配对时，**在对应实验 Core 的本机 PIN 页面输入 Moonlight 显示的 PIN**。随后分别确认应用列表、视频、声音、输入、续租和撤销后的断开。主机登记成功、网页登录成功或一项自动化测试通过，都不能代替这些观察。

先按[清单离线预检](online-lab-inputs.md)核对两侧的公开标识、地址和制品指纹；主机清单字段见 [Windows 主机实验协议](m2a-rem2-sidecar-ipc.md#foreground-lab-cli)。双机前提、已知限制和记录模板见 [验收单](m2a-windows-acceptance.md)。不要把密码、设备令牌、PIN 或私钥写入验收记录。
