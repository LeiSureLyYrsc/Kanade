# M2a · 双端固定映射实验

**Windows 双机验收：待用户指定主机、客户机。** 本轮的判断分三层：锁定源码说明程序会选择什么地址和端口；隔离 socket 实验说明映射在指定条件下能传什么；只有 Windows 双机对照能证明原生配对、串流链路及普通 LAN 没有退化。

| 证据 | 能回答的问题 |
|---|---|
| [Moonlight / common-c 源码记录](m2a-moonlight.md) | HTTP(S)、RTSP、媒体各用哪个地址，哪些操作会再次选择历史候选 |
| [Foundation 源码记录](m2a-foundation.md) | URL、媒体协商和回包的依据，Windows 源地址钉扎的作用域 |
| 工作区 `build/kanade/test-results/m2a/source-pins.txt` | 两个父仓库的独立 gitlink，以及按各自 commit tree 核对的 common-c 文件 blob；不依赖 `master` 或修改子模块 |
| [Windows 双机验收单](m2a-windows-acceptance.md) | 在同一对已指明的机器上如何给上述假设做正、负对照 |
| [M1 原生 LAN 验收单](lan-acceptance.md) | 与 sidecar 路径分开验证原生 PIN、再连接、换证和撤销 |

### 复验边界

既有 M1 结果位于工作区 `build/kanade/test-results/junit-latest.xml`，SHA-256 `f400e3faff1d37b3451ce6c1856ea61e7468b6d80aacfeb2231fe63f71cd32c9`。353 项中 349 通过，0 失败、0 错误、4 项仅 Windows 可运行而跳过（盘符、内核路径、ACL、真实 DPAPI）；其中 `tests.test_acceptance` 19 项均通过。该文件不是 M2a 的测试输出。

隔离入口（Windows PowerShell，从现有工作区根运行）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Kanade\scripts\windows\replay-m2a.ps1
```

完整隔离运行记录：工作区 `build/kanade/test-results/m2a/vm-20261120T063815024Z.txt`（从已关机的同一来宾冷启动、测试、关机）；先前热机运行 `vm-20261120T063421722Z.txt` 结果一致。文件包含源文件 SHA-256、来宾版本、逐项断言、外层头部统计和 `M2A_ISOLATED_PASS`。该标志只针对下述 Linux 夹具。实现见 [agents/m2a](../agents/m2a/README.md) 与[固定映射合同](m2a-contract.md)。

该入口使用 `.cache/vm/disk/root.qcow2` 和已有的 SSH 主机钉扎，只接受自身受限 QEMU 配置在 `127.0.0.1:2222` 的转发。若该端口或磁盘已有其他使用者，报告冲突并停止。没有整个仓库打包、宿主文件夹挂载或来宾外网；每次运行逐文件校验 SHA-256。输出在工作区 **`build/kanade/test-results/m2a/`**，不会覆盖 M1 JUnit。

可加 `-TransportOnly` 单独复验一个更窄的负对照：同一来宾内两个无默认路由的 netns，以临时双向 ESP transport SA 接通。一次实测 `1408` 字节 ICMP 数据在对端 veth 上为 `IPv4 proto=50`、最大 `1472` 字节、无分片；保持必需的 policy、撤掉发送 SA 后同一探测失败。记录 `vm-20261120T061405492Z.txt`。这是 IP 层夹具的证据，不是媒体映射或取消 grant 的证明。

`-KernelOnly` 复验固定路径内核映射：两个隔离网络空间各自使用 `127.0.0.1`，真实 TCP/UDP 经 nftables、连接跟踪和临时双向 ESP SA 转发，用户态只充当测试收发端及端口持有者。固定只允许三 TCP、三 UDP。覆盖末端 UDP 通配占用后的整组回滚、TCP 半关闭、两张均受测试 CA 库信任的证书间换证拒绝、不同源 UDP 回程、排除管理与麦克风口、关通道后阻断已建立及新流量并释放端口。撤销信号是**来宾显式拆映射**，没有与 M1 的 grant 事件打通。实验内的 ESP 是固定路径保护，不是另起 L3 产品路线或 M2b 密钥协商。

记录 `vm-20261120T062249781Z.txt`：MTU 1500，`1072` 和 `1408` 字节的 UDP 实包往返；设置 DF 后 `1436` 字节送达，对端外层最大 IPv4 长度 `1500`，未见分片；`1440` 字节返回 Linux `EMSGSIZE`（90）。**该封装预算不足以透明承载锁定版本 1392 档原生加密的满长视频包。** 保留原生加密，优先在指定双机上用现有 1024 档作对照；这不是提高 Windows 链路 MTU 或保证一路使用 1024 的证据。

M1 的 `.cache/vm/replay.ps1` 依赖 Windows Python 执行 `make_archive.py` 和 wheelhouse 审计；此次使用同一 VM 的专用 M2a 入口是为了避免宿主 `0xC0000142` 和与本实验无关的打包。无需安装工具或基础服务。

源码证据可独立复核（从工作区根执行，不初始化子模块）：

```powershell
git -C moonlight-qt ls-tree 49092339 moonlight-common-c/moonlight-common-c
git -C foundation-sunshine ls-tree 83438ebc third-party/moonlight-common-c
git hash-object --no-filters .cache/m2a-source/common-c/RtspConnection.c
git hash-object --no-filters .cache/m2a-source/foundation-common-c/Video.h
```

前两条给出两个不同的 gitlink，后两条应分别是 `6678f7845eace14f67f21c5af6102f699370aaa2`、`8bd2cb39bbb6164eee4ab7049e931bd4e7b53912`。这些是 `qiin2333/moonlight-common-c` 对应提交里的 Git blob ID，不是分支名或下载时间。

### 路线决策

关闭本地监听只证明 Kanade 路径关闭。Moonlight 原版按主机 UUID 合并记录，轮询可尝试其他候选再设置 `activeAddress`；证书匹配并不能区分「经选定隧道连到该证书」和「经历史 LAN 地址连到同一证书」。因此不能宣称未改客户端具有托管会话的禁止回退语义。

若剩余障碍仅在地址选择，提案是**只为显式的托管连接保存不可变会话端点**：其轮询、启动、恢复及媒体初始化共用该端点；端点失败或租约终止即停止该操作，不尝试 UUID 记录里的下一个地址。保持普通 LAN 主机记录和原生证书验证逻辑。此项仅提案，需另行放行。若需改写 TLS、长期修改 common-c、无法约束目标或无法完整转发合法协商端口，则停止该映射形态，另审虚拟网卡/L3。若映射可重复触发 Windows 进程级源地址钉扎退化，同样阻止发布。
