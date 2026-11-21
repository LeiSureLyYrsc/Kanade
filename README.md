# Kanade · M1 登录与设备授权

Kanade 管理 **谁、从哪一台客户端、可以向哪台主机申请连接**。首次串流的四位 PIN 仍在 Foundation 原生面板人工确认。

| 状态 | 依据 | 撤销之后 |
|---|---|---|
| 已添加到 Kanade | 主机、用户、客户端安装三者绑定的有效 grant | 无法新建或续租该授权的会话 |
| 当前连接已授权 | 主机已接受且未过期的控制面租约（90 秒） | 服务端关闭会话；M1 不存在实际媒体连接 |
| 已与 Sunshine 配对 | Moonlight / Sunshine 验证过的原生证书 | Kanade 不知道此状态，也不会删除证书；原生信任在 Foundation 管理 |

## 本机启动

**当前宿主的受限 Python / uv 加载失败，Windows 门禁应阻止启动。** 在可用的隔离环境中运行服务和测试请看 [专用构建机 / D 盘 VM 的命令](docs/isolated-run.md)。下方 Windows 命令仅适用于门禁真正通过的环境。

需要 Python 3.12、uv、PostgreSQL，以及可创建表的专用数据库角色。Windows 工作区约定为 `D:\Github\RemoteAPP`。本机执行前使用 [D 盘启动入口](scripts/windows/README.md)；**门禁非零即停止**。数据库应已经运行在能证明数据、临时文件、WAL 和日志均不写宿主 C 盘的环境中，或使用独立构建机上的 PostgreSQL。不要在当前宿主运行 PostgreSQL 安装器。

从工作区根目录打开独立 PowerShell；以下环境变量只在此进程有效：

```powershell
Set-Location D:\Github\RemoteAPP
$w = 'D:\Github\RemoteAPP\Kanade\scripts\windows'
& "$w\Initialize-KanadeDDrive.ps1"
& "$w\Test-KanadeDDiskPreflight.ps1"
if ($LASTEXITCODE) { throw 'D 盘门禁未通过' }
$run = "$w\Invoke-KanadeTarget.ps1"
& $run sync
if ($LASTEXITCODE) { throw '依赖同步失败' }

# 替换为专用数据库的连接串；凭据不要写入仓库。
$env:KANADE_DATABASE_URL = 'postgresql+psycopg://kanade@127.0.0.1:5432/kanade'
# 首次开发启动生成索引密钥；以后从秘密存储加载同一值，换值会使旧设备码无法查找。
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$env:KANADE_SECRET = [Convert]::ToBase64String($bytes)
& $run alembic
if ($LASTEXITCODE) { throw '迁移失败' }
& $run cli -ExtraArgs @('user','create','--login','host-owner')
& $run cli -ExtraArgs @('user','create','--login','viewer')
& $run serve
```

服务默认只监听 `127.0.0.1:8000`，交互文档为 `/docs`，机器可读合同为 `/openapi.json`。跨机器使用时需要由受控 HTTPS/WSS 入口提供服务。没有公开注册接口。首次开发数据库如需 ICE 配置管理员，用预置账号命令的 `--role admin`；此角色没有额外的设备连接权。

管理员通过 **Kanade 的 HTTPS 首页 `/`** 配置 STUN/TURN。新安装默认选择 Cloudflare、启用 STUN、关闭 Relay。参见[配置、密钥轮换与升级回退](docs/ice-admin.md)和[设备发证合同](docs/ice-compatibility.md)。

### 两种添加

1. 打开独立的 [主机伴随界面](docs/companion.md)，用预置账号登录。界面登记主机安装密钥、领取显示码、发送心跳，并可设置独立的添加密码。设备码只作定位符。
2. 客户端调用 `POST /v1/auth/login`、`POST /v1/installations/challenge`、`POST /v1/installations`。用本机 Ed25519 私钥签署返回的 `canonical_message` 的 UTF-8 字节；用**安装**访问令牌调用设备接口。
3. `POST /v1/pair-requests` 传 `device_code`，以及 `method=password` 和添加密码，或 `method=confirm`。确认方式要求主机核对账号、安装名称、指纹和过期时间，再签署接受或拒绝。重连后可拉取仍有效的主机待办。
4. `GET /v1/devices` 查看自己的主机和授权设备；`DELETE /v1/grants/{id}` 撤销。新客户端安装需重新添加。[通知合同](contracts/events.md) 说明断线恢复和事件去重。

## 验收入口

```powershell
$env:KANADE_TEST_DATABASE_URL = 'postgresql+psycopg://kanade@127.0.0.1:5432/kanade_test'
& $run test
& $run build
```

测试库名称必须以 `_test` 结尾，角色需有建 schema 权限；每个数据库用例运行 Alembic 并在独立随机 schema 中执行。`tests/test_acceptance.py` 从真实登录和签名登记走到跨用户/跨安装授权、并发决定、撤销和续租；`tests/test_events.py` 检查通知隔离。服务端测试不能替代 [双机 LAN 的 PIN、重连与证书变更验收](docs/lan-acceptance.md)。仓库比较结果见 [M0 基线](docs/baseline.md)。

## 本轮范围

M1 中的 session、ticket 和 TURN 签发只代表服务端控制状态。TURN 共享秘密由受控环境变量引用，普通账号看不到；凭证过期不是回收既有 allocation 的证明。未部署生产 coturn，未进入 M2a 端口映射、M2b ICE/P2P、M3 Relay 或 M4 客户端集成。公网串流尚未验证。

## 容器部署

参见 [Docker Compose 与私有 GHCR 部署说明](docs/deployment.md)，了解镜像拉取、TLS、数据库迁移和首个管理员的创建方式。
