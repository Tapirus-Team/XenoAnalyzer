# PyPI 发布

本项目的分发包名是 **`xenoanalyzer`**，命令是 `xa` / `xenoanalyzer`。

## 一次性配置

在 PyPI 的 *Publishing* 设置里添加 **pending trusted publisher**：

| 字段 | 值 |
| --- | --- |
| PyPI project name | `xenoanalyzer` |
| Owner | `Tapirus-Team` |
| Repository | `XenoAnalyzer` |
| Workflow name | `publish.yml` |
| Environment | 留空 |

仓库的 `.github/workflows/publish.yml` 在推送 `v*` tag 或手动
`workflow_dispatch` 时构建 sdist/wheel，并通过 OIDC 上传，不保存 PyPI token。

## 发布新版本

```powershell
# 同步 pyproject.toml 的 version；先清掉旧版本产物
Remove-Item dist/* -Force
uv build
uv publish --dry-run dist/*.whl dist/*.tar.gz

git tag v0.1.0
git push origin v0.1.0
```

离线工具包不打进仓库、wheel 或 PyPI，发布时在本地打包并上传到同一 GitHub Release：

```powershell
python scripts/package_tools.py
# 将 dist/xenoanalyzer-tools-win64-complete.zip 上传为 GitHub Release 资产
```

`src/xenoanalyzer/install.py` 的 `TOOLS_BUNDLE_TAG` 必须指向该 Release tag，`TOOLS_BUNDLE_SHA256` 必须与上传资产一致。

Tag 推送后 GitHub Actions 执行发布；发布完成后：

```powershell
uvx --from xenoanalyzer xa --version
uvx --from xenoanalyzer xa install tools
```

本地临时上传（例如首次项目配置前）可使用 PyPI token，不要提交 token：

```powershell
$env:UV_PUBLISH_TOKEN = "<token>"
uv publish dist/*.whl dist/*.tar.gz
```

## 检查

```powershell
Remove-Item dist/* -Force
uv build
uv publish --dry-run dist/*.whl dist/*.tar.gz
python -m zipfile -l dist/xenoanalyzer-0.1.0-py3-none-any.whl
```

Wheel 必须包含 `share/xenoanalyzer/` 下的 skill 与 protector rules。
仓库目前没有顶层 `LICENSE` 文件；正式对外发布前需要确定项目许可证并加入包元数据。
