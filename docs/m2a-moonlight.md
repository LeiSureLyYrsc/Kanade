# Moonlight 与 common-c：从主机记录追到最终 socket

Qt `490923396a0bc53350dfadf88d5cf39bc9a39362`，`moonlight-common-c/moonlight-common-c` gitlink `733025a254e6e166a4afb577cbe056c10257f950`。下表 `src/*.c` 指这个精确 gitlink，不是 Foundation 的另一个版本。公开文件缓存与 blob 核验见[复核命令](m2a.md)。

1. **地址会再次选择。** `app/backend/computermanager.cpp:35–52,96–113,863–869,927–964` 以 UUID 查已知主机，轮询 `uniqueAddresses()`，同 UUID 的成功结果可更新现有记录。`app/backend/nvcomputer.cpp:210–212,513–565,651–653` 存放/更新 `activeAddress`。手动添加环回或首选成功不构成这一会话的硬限制。撤销后，旧 LAN 地址仍可达且有相同证书时，重新选路有源码依据。
2. **原生信任留在 Qt。** `app/backend/nvhttp.cpp:146–205` 发现阶段用 HTTP 取得 HTTPS 端口；有钉扎后优先 HTTPS，服务端状态 401 有受限恢复路径，本地 TLS 错误不是触发该恢复的 401。`:564,600–603,729–773,863–896` 检查叶证书与已配对证书，即使系统 CA 原本信任也须匹配。`nvpairingmanager.cpp:260–263,344–395` 是原生证书取得、挑战与最终配对确认；Kanade 不介入。
3. **URL 与连线对象分开。** `app/backend/nvhttp.cpp:314` 取 `sessionUrl0`；`app/streaming/session.cpp:4113–4124,4173–4199` 把活动地址快照和 RTSP URL 分别交给 `SERVER_INFORMATION`。common-c `src/Connection.c:201–224,295–314,457–494` 取 URL 中的 RTSP 端口，失败用 48010；解析的是 `serverInfo->address`，各探测端口不是历史主机地址。保存 `RemoteAddr` 并推导 `LocalAddr`。`src/RtspConnection.c:428,1141–1173,1201–1205`：URL 还可影响 RTSP scheme / 请求目标，但 TCP 和旧 ENet 分支的 socket 都取 `RemoteAddr`。只看 `sessionUrl0` 不能判流量走哪条路。
4. **媒体与输入。** `src/RtspConnection.c:883–914,1458–1471,1531–1545,1629–1637` 从 SETUP 解析 `server_port`，失败分别有音频 48000、视频 47998、控制 47999 的兼容值。`src/VideoStream.c:72–73,352`、`src/AudioStream.c:85–86,140` 均用 `RemoteAddr` 配对应协商端口发 ping，从本地 UDP socket 接收；`src/ControlStream.c:2338–2359` 建立指向 `RemoteAddr:ControlPortNumber` 的 ENet peer；当前世代输入经 `src/InputStream.c:261,312` 发往控制流。不能拿老协议的额外 TCP 或麦克风端口当作扩大白名单的理由。合法协商若超出可安全支持的端口，停止该形态，不扩成通用代理。
5. **包长。** `app/streaming/session.cpp:4339–4362` 默认 1392，VPN/远端等路径可能用 1024；环回并不必然选 VPN 档。实际媒体还包含 RTP/加密开销。不要关原生加密来满足 MTU。

**杀门判断：** 静态核查支持「在会话快照仍为选定环回地址、且协商端口吻合时，RTSP 和上述媒体可走同一路径」，不支持「关闭侧车后原版永不尝试历史地址」。双机前不宣称透明成立；仅地址选择有问题时提交仅限会话端点的最小提案，改动须另行放行。
