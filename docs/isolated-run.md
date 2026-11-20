# 在专用构建机或 D 盘承载的 VM 验收

当前 Windows 宿主的受限令牌下，CPython / uv 加载器出现 `0xC0000142`。只改 TEMP、用管理员权限或禁用门禁都不是解决办法。以下命令用于**单独的构建环境**，不在空间不足的宿主上执行。

若用 Windows 来宾，可保持 `D:\Github\RemoteAPP` 的源码树与仓内 `.venv`，整个来宾的系统盘、工作盘、页面文件和快照均须已知落在宿主 D 盘。若用专用 Linux 构建机，下面的命令可验收相同的服务端与数据库行为；这不等于验证 Windows 原生 DPAPI 窗口或双机 LAN。

## 依赖与数据库

在构建机上预备 `python3.12`、`uv` 和 PostgreSQL。新建服务库和名字以 `_test` 结尾的测试库；角色仅需在对应数据库中建 schema 和表。使用数据库现有的凭据注入机制，不把密码放进 shell 历史。

```sh
cd /path/to/Kanade
export KANADE_VERIFY_ROOT="$(dirname "$PWD")/build/kanade"
export TMPDIR="$KANADE_VERIFY_ROOT/tmp" UV_CACHE_DIR="$KANADE_VERIFY_ROOT/uv"
mkdir -p "$TMPDIR" "$UV_CACHE_DIR"
export UV_PYTHON_DOWNLOADS=never PYTHONNOUSERSITE=1
export KANADE_DATABASE_URL='postgresql+psycopg://kanade@127.0.0.1:5432/kanade'
export KANADE_TEST_DATABASE_URL='postgresql+psycopg://kanade@127.0.0.1:5432/kanade_test'
# 从秘密存储导出稳定的 KANADE_SECRET；仅首次建立临时开发库时可如下生成。
export KANADE_SECRET="$(python3.12 -I -S -B -c 'import secrets;print(secrets.token_hex(32))')"
sh scripts/verify-isolated.sh
```

脚本执行锁定的 wheel 依赖恢复、数据库迁移测试、两用户多安装交叉测试及项目 wheel 打包。退出非零就检查第一条失败；JUnit 在 `$KANADE_VERIFY_ROOT/test-results/pytest.xml`。需要定位失败时可传 `-x tests/test_acceptance.py` 等 pytest 参数。

## 运行控制面

```sh
export PYTHONPATH="$PWD/src"
.venv/bin/python -m alembic upgrade head
.venv/bin/python -m kanade.cli user create --login host-owner
.venv/bin/python -m kanade.cli user create --login viewer
.venv/bin/python -m uvicorn kanade.main:app --host 127.0.0.1 --port 8000 \
    --no-access-log --ws-max-size 4096 --ws-max-queue 4
```

在 Windows 测试机运行 [主机伴随界面](companion.md)。同机开发可以使用 `http://127.0.0.1:8000`；经网络连接时，使用 HTTPS/WSS 和受信任的证书。另见 [原生 LAN 验收单](lan-acceptance.md)。
