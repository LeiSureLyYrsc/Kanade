# M2a 双端固定映射（仅隔离来宾）

入口 `m2a-proto.sh` 运行一次完整生命周期。由 `scripts/windows/replay-m2a.ps1` 送入既有 D 盘 Ubuntu VM，外层使用独立网络、PID、挂载空间和私有 tmpfs。不要在真实工作站上直接执行。实现只依赖来宾已有工具。

`lib/m2a-net.sh` 建立两端、先安装加密再激活映射、最后撤销。`lib/m2a-common.sh` 通过 stdin 建立定向临时 ESP SA，不向终端、日志或文件导出密钥。两个 loopback 用相同的六个端口；不接受外部端口/目标参数。端口持有者及测试用的内层客户端/服务器见 `tests/m2a/kernel_probe.py`。TCP/UDP 实际转发由内核完成，Python 不在转发路径上。进程和网络对象的寿命受外层命名空间限制。

复跑命令、证据与门槛见 [M2a 实验记录](../../docs/m2a.md)。这是 Linux 的实验实现，不是 Windows 发布件或 M1 grant 事件的订阅器。