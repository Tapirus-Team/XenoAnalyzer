# AGENTS.md — XenoAnalyzer

给在本仓库工作的 agent 的构建/测试/边界说明。

## 构建

```powershell
python scripts/bootstrap.py          # venv + pip install -e . + 构建 3rdparty
python scripts/build_tools.py --check
uv run xa doctor --json
```

## 测试

```powershell
python tests/make_fixtures.py       # 生成确定性 fixture
uv run pytest -q                    # 单元测试，不依赖样本
```

样本门控测试读 `XA_SAMPLE_VMP` / `XA_SAMPLE_THEMIDA` / `XA_SAMPLE_TVM` / `XA_SAMPLE_APK`；
变量缺失时测试必须 `pytest.skip("NOT_RUN ...")`，不得伪造 PASS。

## 硬约束

- `3rdparty/` 只读，不修改上游源码。
- 默认不执行原始样本；唯一例外是显式 `--allow-host-exec` 的 `xa devirt verify`（运行的是打过补丁的镜像）。
- 所有产物路径必须在 workspace 内；拒绝绝对路径、`..`、Windows ADS 名称。
- 没有实际运行就没有 PASS：缺样本/缺工具写 `not_run`。
- 报告不得把“能跑”写成“语义等价”；`truncated` / `likely` / `unsupported` 必须原样传递。
