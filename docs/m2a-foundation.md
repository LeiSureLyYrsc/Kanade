# M2a · Foundation 源码核对（锁定 83438ebc）

**状态：静态核对完成，双机实测待用户指定主机/客户机。** 本文只回答「锁定版本的程序会选什么地址、什么端口、报文发往哪里」，不构成 M2a 验收，也不代表映射可用。

核对对象与复核方式（均在工作区 `D:\Github\RemoteAPP` 内只读执行）：

| 项 | 值 |
|---|---|
| foundation-sunshine HEAD | `83438ebc1b4c3ba5a57ee91f5bd57c83d0822cdb`（`master`，2026-11-19 20:28:30 +0800） |
| 工作树状态 | `git status --short` 为空；20 个子模块均未初始化（`git submodule status` 行首为 `-`） |
| 其 common-c gitlink | `61dcbc33165430637b8e5b9855e4c36c80898082`（`git ls-tree HEAD third-party/moonlight-common-c`） |
| moonlight-qt HEAD / 其 gitlink | `490923396a0bc53350dfadf88d5cf39bc9a39362` / `733025a254e6e166a4afb577cbe056c10257f950` |
| 未初始化子模块的替代读本 | `.cache/m2a-source/common-c/`（逐文件副本，无 `.git`） |

该副本自证一致性：`git hash-object --no-filters` 得到 `Connection.c`=`a19d57603b4b319844672ef30e3ea86dd9a8a186`、`RtspConnection.c`=`6678f7845eace14f67f21c5af6102f699370aaa2`、`SdpGenerator.c`=`4c5f56a23a74d7c4e6f71432efddccbaca334f1e`、`VideoStream.c`=`5d5e6e63b7e2f8886c6ca494795d1e9ff143c163`、`Limelight-internal.h`=`7273e611775438b53ef37478171a66dc8cb07a37`。该目录对应 Qt 的部分树；Foundation 自身的两份 endpoint refresh 头文件另按其 gitlink 核验，见 §5.3。

---

## 1. 端口布局（事实）

`net::map_port(offset)` = `config::sunshine.port + offset`，无其它修正（`src/network.cpp:313-323`）。基准端口默认 `47989`（`src/config.cpp:648`、`docs/configuration.md:1478-1504`），允许区间 `1029-65514`（`src/config.cpp:1688`，下界即 `1024 + PORT_HTTPS`，保证 `B-5 ≥ 1024`；上界保证 `B+21 ≤ 65535`）。

| 用途 | 偏移 | 默认端口 | 绑定处 |
|---|---|---|---|
| nvhttp 明文 HTTP | `PORT_HTTP = 0` | 47989/TCP | `src/nvhttp.h:45`，`src/nvhttp.cpp:1107,1359-1360` |
| nvhttp mTLS HTTPS | `PORT_HTTPS = -5` | 47984/TCP | `src/nvhttp.h:50`，`src/nvhttp.cpp:1108,1344-1345` |
| 配置面 / Web UI | `confighttp::PORT_HTTPS = 1` | **47990/TCP** | `src/confighttp.h:11`，`src/confighttp.cpp:35,42-43` |
| RTSP over TCP（SETUP 端口） | `rtsp_stream::RTSP_SETUP_PORT = 21` | 48010/TCP | `src/rtsp.h:31`，`src/rtsp.cpp:2320` |
| 视频 RTP | `stream::VIDEO_STREAM_PORT = 9` | 47998/UDP | `src/stream.h:32`，`src/stream.cpp:4396` |
| 控制（ENet） | `stream::CONTROL_PORT = 10` | 47999/UDP | `src/stream.h:33`，`src/stream.cpp:4367` |
| 音频 RTP | `stream::AUDIO_STREAM_PORT = 11` | 48000/UDP | `src/stream.h:34`，`src/stream.cpp:4410` |
| 麦克风（本 fork 扩展） | `stream::MIC_STREAM_PORT = 12` | 48001/UDP | `src/stream.h:35`，`src/stream.cpp:967,982` |

与 PLAN 第 2 节一致；`B+1=47990` 是管理面，`B+12` 麦克风本轮不启用。

绑定时机不同（影响「占用即报错并退出」的实现方式）：

- HTTP/HTTPS、Web UI、RTSP 在进程启动阶段就 bind；失败走 `BOOST_LOG(fatal)` 并 `shutdown_event->raise(true)`，进程随即以非零 `lifetime::desired_exit_code` 结束（`src/nvhttp.cpp:1362-1409`、`src/confighttp.cpp:103-133`、`src/rtsp.cpp:2319-2325`、`src/main.cpp:916-920`、`src/entry_handler.cpp:124-143`）。**它不会改绑 `0.0.0.0` 或静默换端口**：地址来自 `net::get_bind_address()`（`src/network.cpp:207-215`），未设 `bind_address` 时就是 `0.0.0.0` / `::`。
- 三个媒体 UDP 端口在**首个串流会话**才 bind：`broadcast_shared = safe::make_shared<broadcast_ctx_t>(start_broadcast, end_broadcast)`（`src/stream.cpp:1132`）在 `session::start` 里 `.ref()`（`src/stream.cpp:4969`），`start_broadcast` 里依次 bind 控制/视频/音频（`src/stream.cpp:4367,4396,4410`）。
- 麦克风端口更晚，且默认 `stream_mic = true`（`src/config.cpp:540`）：只有会话 `enable_mic` 时才 `setup_mic_for_session`（`src/stream.cpp:5047-5051`）→ `open_mic_socket_locked`（`src/stream.cpp:957-991,1097`）。侧车端口预检若只看启动时刻，会漏掉 48001 晚绑定；本轮不映射它，但预检报告里应写明。

---

## 2. `/serverinfo`：回什么、依据是什么

处理函数 `src/nvhttp.cpp:486-611`，HTTPS 路由 `src/nvhttp.cpp:1250`，HTTP 路由 `:1355`。

| 字段 | 依据 | 行号 |
|---|---|---|
| `status_code` | 编码器探测未完成时先回 503 + `Sunshine is still starting; try again in a few seconds`，最多等 10 s | `:490-499`，`src/startup_gate.h:66-83` |
| `hostname` | `config::nvhttp.sunshine_name` | `:528` |
| `appversion` / `GfeVersion` | `VERSION = "7.1.431.-1"` / `"3.23.0.74"`（负号第 4 段是 Sunshine 标记） | `:530-531`，`src/nvhttp.h:35,40` |
| `uniqueid` | `http::unique_id`，来自状态文件，不是请求方给的 | `:533` |
| `HttpsPort` | `map_port(PORT_HTTPS)` = `B-5` | `:534` |
| `ExternalPort` | `map_port(PORT_HTTP)` = `B` | `:535` |
| `LocalIP` | **本次请求的 TCP 本地端点地址**；仅当端点是非 v4-mapped 的 IPv6 才写 `127.0.0.1` | `:547-561` |
| `mac` | HTTPS 请求：按 `local_endpoint` 反查网卡；HTTP 请求：`00:00:00:00:00:00` 占位 | `:538-545`，`src/platform/windows/misc.cpp:200-220` |
| `ServerCodecModeSupport` | 由 `video::active_*_mode` 与 4:4:4 探测结果拼位 | `:563-591` |
| `PairStatus` / `currentgame` / `state` | 仅 HTTPS 且带 `uniqueid` 查询参数时 `PairStatus=1`；`state` 为 `SUNSHINE_SERVER_FREE`/`_BUSY` | `:513-521,592-595` |
| `appListEtag`、`FsCapabilityVersion`、`FsFeatures`、`poster_variants`、以及配对后才有的 `FsPlatform/FsOsVersion/FsGpu/FsDisplayModes/FsHostIcon` | `client_interface::append_serverinfo` | `:597`，`src/client_interface.cpp:162-185` |
| `AiCapability`、`VddCapabilityVersion` | AI 代理与 VDD 版本能力 | `:599-605` |

**没有 `ExternalIP`**：`src/nvhttp.cpp` 全文无该 `tree.put`。对客户端的影响见 §4：`remoteAddress` 会保持空。

`LocalIP` 的语义决定了侧车路径的一个关键副作用：客户端经 `127.0.0.1` 访问时，`LocalIP` 就是 `127.0.0.1`，而 Moonlight 会把 `127.*` 的 `LocalIP` 直接丢弃（`moonlight-qt/app/backend/nvcomputer.cpp:173-177`）。这不是保护，只是让该候选为空。

---

## 3. 原生证书 / PIN：钉扎在哪里生效

**服务端信任库。** 配对成功的客户端证书进入 `client_root.named_devices` 并加入 `crypto::cert_chain_t`（`src/nvhttp/pairing.cpp:268-299,539-544`）。TLS 层的校验回调是 `https_server.verify`：`SSL_get1_peer_certificate` → `pairing::verify_client_certificate`（`src/nvhttp.cpp:1197-1230`），失败即回 401 且关连接（`:1234-1247`）。身份（`client_uuid`）由 `https_server.identify` 在**握手时**按证书算出并缓存在连接上（`:1232`，`src/nvhttp/pairing.cpp:549-562`，`src/http/types.h:62-65`）。所以：

- HTTP（`B`，47989）也能出 `/serverinfo`，但 `mac` 是占位、`PairStatus` 恒 0（`src/nvhttp.cpp:513-521,538-545`）。
- 客户端证书删除/禁用后，已建立的 keep-alive 连接仍带旧 `client_uuid`；`/launch`、`/resume` 的准入又按 `client_cert_uuid` 复查（`src/nvhttp.cpp:822-824`，`src/rtsp.cpp:822-824,2256-2259`）。**撤销 Kanade grant ≠ 删除 Sunshine 证书**，两者是独立状态。

**PIN 流程（原生，四人手输）。** `/pair` 同时挂在 HTTP 与 HTTPS 上（`src/nvhttp.cpp:1251,1356`）。四阶段在 `pair_impl`（`src/nvhttp/pairing.cpp:301-455`）：`phrase=getservercert` 建 session 并要求 `salt` ≥ 32 hex 字符（`:614-619`），AES 密钥 = `crypto::gen_aes_key(salt, pin)`（`:623`）；PIN 必须是 4 位数字（`:783-791`）。未带有效预设 PIN 时请求进入 pending 队列，默认 5 分钟过期（`src/nvhttp/pairing_pending.cpp:39,361-369`），并有按 IP 的尝试/挂起限速（`src/nvhttp/pairing.cpp:332-338,399-406`）。

本地人工面（本轮不映射，仅记录可复用性）：

- `GET /api/pairing/pending?since=&wait=`、`DELETE /api/pairing/pending/{id}`（`src/confighttp/pairing.cpp:231-232`）
- `POST /api/pin`、`POST /api/pairing/pin`（`src/confighttp/clients.cpp:572-573`），走 `authenticate()`（`:156-158`）并把 `{id,name,pin}` 交给 `nvhttp::pin` / `pin_for_pending_request`（`:189-191`）

**客户端钉扎（Moonlight 侧，锁定 49092339）。** 钉的是**叶子证书**：`PairedCertificate::matches` 是 `pinned == peer`（`app/backend/pairedcertificate.h:12-15`），`canIgnoreErrors` 只放行「错误里的证书正好等于钉扎证书」的情形（`:17-28`），`enforce` 在每次切换身份时 `clearConnectionCache()` 并在 `encrypted` 信号里对不匹配的对端 `abort()`（`:34-52`）。首次配对前后 `serverCert` 的赋值路径：`NvHTTP::NvComputer` 构造时取 `http.serverCert()`（`app/backend/nvcomputer.cpp:132`），配对成功后写回并持久化（`app/backend/computermanager.cpp:622-627`，`app/backend/nvcomputer.cpp:93,665`）。

**端口发现顺序（决定侧车必须同时暴露 `B` 与 `B-5`）。** 轮询构造 `NvHTTP(address, httpsPort = 0, serverCert, ...)`（`app/backend/computermanager.cpp:35`）；`getServerInfo` 的条件是「有钉扎证书**且** httpsPort≠0」（`app/backend/nvhttp.cpp:150-151`）。因此**每次轮询都先发明文 HTTP `/serverinfo`**，从回包里取 `HttpsPort`（`:196-200`），有钉扎证书时再递归走 HTTPS（`:202-206`）。侧车若只转发 TLS，配对前的首次添加和后续轮询都会失败。

---

## 4. `sessionUrl0`：地址与端口从哪来

`/launch` 与 `/resume` 用同一表达式：

```
src/nvhttp.cpp:795-797  (launch)
src/nvhttp.cpp:984-986  (resume)

launch_session->rtsp_url_scheme
  + net::addr_to_url_escaped_string(request->local_endpoint().address())
  + ':' + std::to_string(net::map_port(rtsp_stream::RTSP_SETUP_PORT))
```

要点（事实）：

1. **主机部分 = 本次 HTTPS 请求的 TCP 本地端点**，不是 `bind_address`，不是网卡枚举，也不是 `external_ip`。`addr_to_url_escaped_string` 只做 v4-mapped 归一化，IPv6 加方括号（`src/network.cpp:255-266`）。
2. **端口恒为 `B+21`**（`src/rtsp.h:31`）。
3. **scheme 取决于客户端是否报 `corever >= 1`**：是则 `rtspenc://` 且会话带 AES-GCM 上下文（`src/nvhttp.cpp:284-292`）。Moonlight 在 launch 查询里恒定追加 `&corever=1`（`.cache/m2a-source/common-c/Connection.c:713-716`，调用点 `moonlight-qt/app/backend/nvhttp.cpp:302`），因此默认路径是**加密 RTSP**。
4. `sessionUrl0` 与 `ExternalIP` 无关；`ExternalIP` 根本不下发（见 §2）。`ExternalPort` 只影响客户端记录的远端端口，不影响 `sessionUrl0`。
5. `/launch` 的必填参数是 `rikey`、`rikeyid`、`localAudioPlayMode`、`appid`（`src/nvhttp.cpp:645-656`）；`/resume` 只要 `rikey`、`rikeyid`（`:887-896`）。缺参回 400 且 `root.gamesession=0` / `root.resume=0`。
6. 票据注册失败回 403（未配对/被禁）、409（同客户端已有握手）、503（全局容量），且仅为本次 launch 启动的应用会被回滚终止（`src/nvhttp.cpp:347-372,785-792`；票据语义见 `docs/rtsp_launch_ticket_manager.md`）。

### 客户端实际连到哪里（这是最容易误判的一处）

`sessionUrl0` 的**主机名部分不决定 RTSP TCP 连接目标**：

- 连接目标来自 `serverInfo->address` 解析出的 `RemoteAddr`，端口来自 `sessionUrl0` 最后一个冒号后的数字：`parseRtspPortNumberFromUrl`（`Connection.c:201-225`）→ `RtspPortNumber`（`:307-315`）；实际 `connectTcpSocket(&RemoteAddr, AddrLen, RtspPortNumber, …)`（`RtspConnection.c:428`）。
- `sessionUrl0` 的**主机字符串**只用于构造 RTSP 请求行 target 和 `Host` 头：`parseUrlAddrFromRtspUrlString`（`RtspConnection.c:1035-1086`）→ `urlAddr` / `rtspTargetUrl`（`:1159-1169`），`initializeRtspRequest` 加 `Host: urlAddr`（`:104-106`）。
- 因此：**`serverInfo->address` 是唯一的媒体与 RTSP 目的地锚点**。它来自客户端的 `NvComputer::activeAddress`（`app/backend/nvhttp.cpp:51` → `app/backend/nvcomputer.cpp:210`）。

由此得到两条可直接落地的判据：

| 情形 | `sessionUrl0` 主机 | 客户端 RTSP/UDP 目的地 | 后果 |
|---|---|---|---|
| 客户机侧车接受 `127.0.0.1:47984`；主机侧车再从 `127.0.0.1:47984` 连 Foundation | `127.0.0.1` | `127.0.0.1` | 地址自洽，端口自洽 |
| 客户机侧车接受 `127.0.0.1`；主机侧车改拨主机 LAN 地址转给 Foundation | 主机 LAN 地址 | `127.0.0.1` | 靠端口仍能走通，但**回包里出现了裸 LAN 地址**；任何尊重 `sessionUrl0` 主机的客户端都会绕开隧道 |

第二种形态正是 PLAN 第 2 节「不改写受 TLS 保护的响应」要避免的：`sessionUrl0` 在 mTLS 保护的应用层 XML 内，侧车要改它就必须介入 TLS。**待实测项**：在指定双机上抓 Foundation 日志的 `Launch timing` 与 `RTSP …` 行，确认 `sessionUrl0` 中出现的地址与客户机实际拨号地址一致。

---

## 5. RTSP 与媒体：端口从哪来、报文发到哪

### 5.1 RTSP 服务端

- 监听：`server.bind(af_from_enum_string(address_family), map_port(RTSP_SETUP_PORT), ec)`（`src/rtsp.cpp:2320`），地址取 `get_bind_address`（`:720`）；`reuse_address = true`（`:718`），`listen(4096)`（`:732`）。
- 命令表：`OPTIONS/DESCRIBE/SETUP/ANNOUNCE/PLAY`（`src/rtsp.cpp:2313-2317`）。
- 票据认领分两条路：明文按源地址唯一匹配（`launch_session_manager.cpp:120-149`，重名/多候选一律 `nullptr`）；加密按 GCM tag 验证，源地址只是尝试顺序（`:151-201`）。规范见 `docs/rtsp_launch_ticket_manager.md`。
- `SETUP` 回包只给 `server_port=<port>`（`src/rtsp.cpp:1493-1497`），并按 `streamid=…` 的类型映射到 §1 的 UDP 端口（`:1449-1484`）。控制流的 `SETUP` 另带 `X-SS-Connect-Data`，其余带 `X-SS-Ping-Payload`（`:1499-1510`）。
- 未启用麦克风时，`SETUP streamid=mic` 仍回 200 但明确不授权（`src/rtsp.cpp:1467-1478`）。
- DESCRIBE 只显式写 `m=audio <B+12>`（`src/rtsp.cpp:1384`，仅在 `stream_mic` 时）；视频音频的 `m=` 行由公共头生成，不在本文件。

### 5.2 客户端如何用这些端口

- `server_port=` 用 `strstr("server_port=")` 解析（`RtspConnection.c:883-909`）；解析失败按 `47998/48000/47999/47996` 兜底（`:1540,1461,1632,1578`）。
- 视频/音频的**目的地**是 `RemoteAddr`（= `serverInfo->address`）+ 上述端口：`VideoStream.c:72-73,85-88`、`AudioStream.c:85-86,98-101`。
- 本机收包端口是临时端口，绑定到 `LocalAddr`（由到 `RemoteAddr:RtspPortNumber` 的 UDP connect 推出）：`Connection.c:491-501`，`VideoStream.c:352-354`，`AudioStream.c:140`。
- **真正的对端地址会被首个合法 PING 覆盖**：`recv_ping` 读 `recv_peer` 后 `peer = recv_peer`（`src/stream.cpp:4530,4549-4550`），并做 payload 匹配（`:4534-4541`）。所以映射只要能双向转发，首包来源即可自洽。
- 控制流走 ENet，`x-nv-general.useReliableUdp=13`（`SdpGenerator.c:205`）；服务端按 `connect_data` 匹配会话（`src/stream.cpp:1156-1178`），并在此时把 **`session->localAddress` 定为控制连接的本地地址**（`:1180-1187`）。这个地址随后成为视频/音频发送的源地址（`:4023,4101,4303,4337`）。
- 视频包长来自客户端 SDP 的 `x-nv-video[0].packetSize`（`SdpGenerator.c:396-397` → `src/rtsp.cpp:1847`）；Moonlight 默认 1392，判定为 VPN 时 1024（`app/streaming/session.cpp:4337-4369`）。满长预算的换算见 [Windows 验收单](m2a-windows-acceptance.md) 第 18 行。

### 5.3 端口自动刷新（与「不得回落到历史地址」相关）

当且仅当客户端同时满足「`x-ml-general.endpointAutoRefreshVersion=1`」「RTSP 已加密」「`controlProtocolType==13`」「featureFlags 同时含 `ML_FF_SESSION_ID_V1` 与 `ML_FF_ENDPOINT_AUTO_REFRESH`」时才启用（`src/rtsp.cpp:1858-1866`）。启用后，认证过的 `EAPR` 探测可以**改写目的端口**（`src/stream.cpp:3517-3558,3764-3787,4209-4232`，实现见 `src/endpoint_refresh.h`）。它只改端口，不改地址（`endpoint_refresh_t` 只保存 `boost::asio::ip::address address` 做校验，`src/endpoint_refresh.h:38-40,73`）。

**已按两条 gitlink 分别核实。** Foundation 侧 `.cache/m2a-source/foundation-common-c/Limelight-internal.h:122` 定义 `ML_FF_ENDPOINT_AUTO_REFRESH=0x8000`；同目录 `EndpointRefreshProtocol.h:30` 定义 `LI_ER_VERSION=1`。两份文件的 blob 均已与 `61dcbc33` 的提交树比对。Qt 侧则应查看另一个 gitlink 的 `SdpGenerator.c:276–320`，不能以服务端支持推断本客户端进行了协商。可离线复核：

```powershell
git hash-object --no-filters .cache/m2a-source/foundation-common-c/EndpointRefreshProtocol.h
# e2070c784f3ce892ef5af7285d921b586aa6438a
git hash-object --no-filters .cache/m2a-source/foundation-common-c/Limelight-internal.h
# 9be80f3fc388f617d7cba96598558d8b4519b04c
```

锁定 Qt 侧的这段 SDP 生成代码未设置 `0x8000` 或宣告上述端口刷新版本；本轮不能依赖该扩展。两机实际使用的版本及 SDP 仍待确认。该机制与 Qt 对历史地址的轮询是两个独立问题。

---

## 6. Windows UDP 源地址钉扎：精确触发、共享范围

实现全部在 `src/platform/windows/misc.cpp`，属于**进程级**状态（文件作用域 `static`，位于 `namespace platf` 内，`:125-2652`）。

### 6.1 机制（事实）

```cpp
:1985  static std::atomic<bool> source_pin_disabled { false };
:1990  should_pin_source_address(addr)
:1991    return !addr.is_unspecified() && !source_pin_disabled.load(relaxed);
```

- 正常路径：每次 `send()`（`:2189-2247`）与 `send_batch()`（`:2092-2186`）在 `should_pin_source_address(send_info.source_address)` 为真时写入 `IP_PKTINFO`/`IPV6_PKTINFO`（`:1998-2025`），把源地址钉在 `session->localAddress` 上（`ipi_ifindex/ipi6_ifindex = 0`，由 OS 选接口）。
- **唯一置位点**：`handle_wsasendmsg_failure(winerr)`（`:2056-2063`）

```cpp
:2058  if (winerr == WSAEINVAL && !source_pin_disabled.exchange(true)) {
:2059    BOOST_LOG(warning) << "Pinned source address is no longer valid (likely a host network change); "
:2060                          "disabling source address pinning and letting the OS choose the source interface";
```

即需要**同时**满足：① 走的是**非批量** `send()` 且 `WSASendMsg` 返回 `SOCKET_ERROR`；② `WSAGetLastError() == WSAEINVAL (10022)`（`:2241-2243`）。

- **`send_batch()` 自己不会触发**：它只返回 `WSASendMsg(...) != SOCKET_ERROR`，不读错误码，并有注释说明「USO 不支持与源地址失效在返回值上不可区分，自愈逻辑放在非批量回退路径」（`:2180-2185`）。但 `send_batch` 失败会让调用方逐包回退 `platf::send`（`src/stream.cpp:4086-4107`），只有在回退也拿到 `WSAEINVAL` 时才会置位。
- **清除点**：`on_unicast_address_change`（`:2068-2073`），由 `NotifyUnicastIpAddressChange(AF_UNSPEC, …)` 在**首次发送时**注册（`:2077-2087`），句柄故意泄漏到进程结束。任何单播地址表变更（增/删/改）都会把它翻回 `false`。

### 6.2 共享影响（这是必须阻止的那一半）

`source_pin_disabled` 没有按会话、按客户端、按 socket 分区。置位后：

- 同一 Foundation 进程内**所有后续视频、音频发送**都跳过 PKTINFO，包括**普通 LAN 会话**、其他已配对客户端、以及此后新开的会话（`should_pin_source_address` 是全局读）。
- 源地址改由 OS 按路由选择。多宿主主机（有线 + Wi-Fi + VPN + Hyper-V/WSL 虚拟网卡）上，这可以直接把 LAN 流量的源地址换到另一块网卡，后果是回程不对称、被客户端丢弃，或命中 Windows 防火墙的接口绑定规则。
- 恢复时机不受控：要等下一次地址表变更。若网络已经稳定，退化会**一直持续到进程重启或网卡事件**。

### 6.3 与侧车形态的关系（事实推论 + 待实测）

推论：**只要侧车路径能产生一次 `WSAEINVAL`，退化就是进程级的**，与「这次连接走的是隧道」无关，因此会污染同机普通 LAN。侧车本身不写入 `source_address`，它只能通过「让钉扎的源地址对某个 socket 失效」来间接触发，例如：让控制连接的本地地址（`session->localAddress`）与实际可用接口不一致。这正是 `src/stream.cpp:1180-1187` 的地址来源。

必须实测的对照（同一 Foundation 进程内，中间不重启，A/B/A = 原生 LAN → 侧车 → 原生 LAN）：

| 观测项 | 位置 / 判据 |
|---|---|
| 置位日志出现次数与时间 | `sunshine.log` 中 `Pinned source address is no longer valid …`（warning，`misc.cpp:2059-2060`） |
| 同一秒被抑制的后续错误数 | `WSASendMsg() failed: <code> (<n> similar errors suppressed in the last second)`（warning，`misc.cpp:2042-2046`） |
| 是否恢复 | `Host network address change detected; re-enabling source address pinning`（info，`misc.cpp:2071`） |
| 监听器是否注册失败 | `NotifyUnicastIpAddressChange() failed: <err>`（warning，`misc.cpp:2084`） |
| 是否发生批量→逐包回退 | `Falling back to unbatched send`（**verbose**，`src/stream.cpp:4091`）—— 默认 `min_log_level=2`（info，`src/config.cpp:639`）时**看不到**，必须临时调到 verbose 才可观测 |
| 实际源地址 | 客户端侧收到的 UDP 源 IP + 主机侧 `Get-NetUDPEndpoint`/抓包，二者要能对上；不能只看「还有画面」 |

判定：**若置位可在同一进程内重复触发，或置位后普通 LAN 的 UDP 源地址发生改变，则阻止该映射形态**；不放宽为 WFP，也不改上游发送逻辑（PLAN 第 2 节末段、`m2a-windows-acceptance.md` 第 16 行）。

对照的 Linux 侧只作参考：`src/platform/linux/misc.cpp:441-560,651-720` 无条件写 `in_pktinfo/in6_pktinfo`，没有等价的自愈开关。因此「Linux 原型通过」不能外推到 Windows 的这一条。

---

## 7. 客户端侧的历史地址与「撤销后不得回退」

这部分不是 Foundation 的行为，但直接由 §2/§4 的字段驱动，必须一起核对。

- 候选顺序：`pinned → active → local → remote → ipv6 → manual`（`app/backend/nvcomputer.cpp:506-539`），轮询逐个尝试（`app/backend/computermanager.cpp:100-113`）；成功即 `markAddressTestSucceeded(address)` 并把 `activeAddress` 设为该地址（`app/backend/computermanager.cpp:44-53`，`app/backend/nvcomputer.cpp:210`）。
- **经侧车轮询不会清掉旧的 LAN 候选**。`LocalIP` 为 `127.*` 时新状态里的 `localAddress` 为空（`app/backend/nvcomputer.cpp:173-177`），而 `update()` 对空值不覆盖（`ASSIGN_IF_CHANGED_AND_NONNULL(localAddress)`，`:630-645`），`localAddress` 又持久化在 `localaddress/localport` 键里（`:13-14,32-33,85-86`）。所以「同一个 UUID 的旧 LAN 地址」会一直留在记录中。
- 没有 `ExternalIP`（§2），`remoteAddress` 保持空（`app/backend/nvcomputer.cpp:191-197`）；它不构成回退路径，但也意味着记录里少了一个非 LAN 候选。
- 「仅使用本会话地址」的适配提案因此只作用于**显式托管连接**的端点选择；证书匹配无法区分「经隧道连到该证书」与「经旧 LAN 地址连到同一证书」。

---

## 8. 结论与待实测清单

**可核实的事实**

1. `sessionUrl0` 主机 = HTTPS 请求的 TCP 本地端点，端口 = `B+21`，scheme 默认 `rtspenc://`（`src/nvhttp.cpp:795-797,984-986,284-292`）。
2. 客户端的 RTSP TCP 与全部媒体 UDP 都发往 `serverInfo->address`，`sessionUrl0` 的主机字符串只进 `Host` 头（`Connection.c:201-315,461-484`，`RtspConnection.c:428,1035-1086,1159-1169`，`VideoStream.c:72-88`，`AudioStream.c:85-101`）。
3. 媒体端口由 RTSP `SETUP` 的 `server_port=` 协商（`src/rtsp.cpp:1449-1497`），服务端固定 `B+9/+10/+11`（`src/stream.h:32-35`），`B+12` 仅在启用麦克风时晚绑定（`src/stream.cpp:5047-5051,957-991`）。
4. `B+1=47990` 是 Web UI（`src/confighttp.h:11`，`src/confighttp.cpp:35`），与 GameStream 端口组无交集。
5. 客户端轮询**先文明文 HTTP** 才用 `HttpsPort` 升级（`app/backend/computermanager.cpp:35`，`app/backend/nvhttp.cpp:150-206`）：侧车必须同时转发 `B` 与 `B-5`。
6. Windows 源地址钉扎退化是**进程级、跨会话**的，唯一触发是「非批量 `WSASendMsg` 返回 `WSAEINVAL`」，唯一恢复是网卡地址表变更（`src/platform/windows/misc.cpp:1985-2087,2241-2243`）。

**待实测（不得在实测前写成结论）**

- 主机侧车拨 `127.0.0.1` 与拨主机 LAN 地址两种形态下，`sessionUrl0` 的实际主机字符串（§4 表格第二行）。
- 侧车路径能否产生 `WSAEINVAL`；置位后普通 LAN 会话的 UDP 源地址与回包是否改变；A/B/A 是否可重复（§6.3 全表）。
- 端口自动刷新是否被协商（依赖 `ML_FF_ENDPOINT_AUTO_REFRESH`，见 §5.3 的待核实项）。
- 立体声高音质判定：`Host` 头为 `0.0.0.0` 时主机降级音频（`src/rtsp.cpp:2111-2122`）。这是码率/声道决定的，与映射无关，但对照实验必须把两端码率、声道数固定，否则音频差异会被误记为映射问题。
- 断开/恢复与撤销后的地址选择（§7）。

**未做**：双机实测、M2b/M3/M4、生产 coturn、公网串流、任何 fork、配置、旧会话或 secret 的改动。本轮未运行双机，未改 foundation-sunshine / moonlight-qt / moonlight-common-c 的任何文件，未 push。
