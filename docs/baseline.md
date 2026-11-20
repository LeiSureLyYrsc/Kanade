# M0：Windows x64 工作区基线（2026-11-19）

在修改业务源码前对三个已有 `origin` 执行了 `git fetch --no-tags --no-recurse-submodules origin refs/heads/*:refs/remotes/origin/*`，再用 `git rev-list --left-right --count HEAD...origin/<branch>` 比较。没有更新本地分支、推送或初始化子模块。

| 本地目录 | 分支 / 本地 HEAD | GitHub origin 分支 HEAD | 本地独有 / 远端独有 |
|---|---|---|---|
| foundation-sunshine | master / `83438ebc1b4c3ba5a57ee91f5bd57c83d0822cdb` | LeiSureLyYrsc/foundation-sunshine-kanade / `9687c868f414bdb93f5e0130333feab8140f41ff` | 0 / 2 |
| moonlight-qt | master / `490923396a0bc53350dfadf88d5cf39bc9a39362` | LeiSureLyYrsc/moonlight-vpluspc-kanade / `490923396a0bc53350dfadf88d5cf39bc9a39362` | 0 / 0 |
| Kanade | main / `cb6cfb06e6f4bb48f248a2adffa14ee6d8a6dd19` | LeiSureLyYrsc/Kanade / `cb6cfb06e6f4bb48f248a2adffa14ee6d8a6dd19` | 0 / 0 |

Foundation 远端两个提交为 `5cd92b83`（安装位置）和 `9687c868`（面板变更，含 gitlink）。本轮参考的是本地锁定基线；没有用本地历史覆盖这两项。Foundation 的 20 个、Moonlight 的 8 个子模块均未初始化。Moonlight 跟随 `qiin2333/moonlight-qt`。

Git 来自 `D:\Git\cmd`，uv 来自 `D:\Dev\uv`，Python 3.12.10 来自 `D:\Dev\Python312`。检查时 C、D 可用空间约 7.8 / 95.8 GiB。PATH 中未发现 CMake、Ninja、qmake、MSBuild、cl 或 psql。C++、Qt、WiX 和系统安装器未启动。

## 本次门禁结果

- **Windows 宿主：拒绝 Python 目标。** 已建立 `R\.cache` 与 `R\build\kanade`。受限令牌的 ACL 检查与实际执行能力分开判断：ACL 检查通过，但 `python -V` 和 `uv --version` 的受限子进程在加载阶段返回 `0xC0000142`。启动器以退出码 7 拒绝构建，不将 `HOME`、`TEMP` 等变量正确等同于隔离成功。一次错误的诊断尝试在 `C:\Windows` 建探针；进程未完成初始化，事后检查目标文件不存在。
- **测试 VM：独立来宾写盘。** 使用便携 QEMU 11.1.3 的纯软件模拟（TCG），`-no-user-config -nodefaults -display none`，没有宿主文件夹挂载。只读 Ubuntu 24.04 系列底图、可写 qcow2、NoCloud 种子、临时目录和控制台日志均位于 `R\.cache\vm`；测试交付件位于 `R\build\kanade\vm`。PostgreSQL 集群在来宾磁盘内，Python 3.12 与 uv 的缓存也在来宾中。来宾的系统级依赖安装不触碰宿主包管理器。
