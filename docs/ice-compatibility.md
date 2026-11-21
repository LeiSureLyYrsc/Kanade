# ICE 发证合同基线

实施前：`11ef94d`，工作树干净。`contracts/openapi.json` 的 Git blob 为
`6e1b53c5203ad0bdacdf4c7b88d6297af8272525`；`tests/test_sessions.py` 为
`6a2c383040c8a584183f7f92741035e2cf29d02b`。可用 `git show 11ef94d:<路径>` 对照，无须回滚工作树。

旧 OpenAPI 对发证成功响应只声明对象，并非客户端实际合同。在这一版本的仓内调用方中，
`tests/test_acceptance.py` 与 `tests/test_sessions.py` 检查以下字段；主机伴随程序不调用发证接口。

| 旧字段 | 必须保留的含义 |
|---|---|
| `session_id`, `role` | 已授权的活跃会话、当前安装在该会话中的身份 |
| `urls`, `username`, `credential`, `expires_at` | STUN 可无认证；一组可用同一凭证的 TURN 地址。coturn 用户名使用到期时间和新随机别名，TTL 600 秒，不随租约缩短 |
| `turn_available`, `servers` | 是否发出中继凭证、当前允许的节点摘要，不是公网连通性测试 |
| `realm`, `region`, `key_version`, `secret_ref` | 所选 coturn 节点元数据；引用是名称，不是密钥。区域仅改变优先选择，不改变授权 |

旧路径 `POST /v1/sessions/{session_id}/ice-credentials` 默认使用扁平格式。新客户端显式使用
`?format=ice-servers` 获取凭证分组；不得将不同用户名或密码归并为一组。配置面不预览这些凭证。

## 本次合同差异

- 发证成功响应从任意对象变为 `IceCredentialsLegacy | IceCredentialsGrouped`。仅 STUN 时，分组项只含 `urls`，顶层仍返回 `turn_available: false` 和 `expires_at: null`；有 TURN 时认证信息只属于对应分组。两种响应均为 `Cache-Control: no-store`。
- 旧格式遇到多个不同凭证组时返回 `409 multiple_turn_credentials`；调用方重新请求 `?format=ice-servers`。不要把整个 `servers` 数组当作所有已配置节点的目录：该目录属于管理员，设备只看到本次策略允许的地址。
- 节点 CRUD 的路径不变。新增 `GET/PATCH /v1/admin/ice-services/{service_id}`，首版只接受 `default`；新增管理员 Web 登录、会话读取与退出路径 `/v1/admin/web/{login,session,logout}`。这些权限不扩展到设备路由。
- 可用 `git diff 11ef94d -- contracts/openapi.json` 审查完整差异；`tests/test_ice_openapi.py` 直接将发布合同与 FastAPI 生成结果比较。
