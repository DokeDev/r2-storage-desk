# R2 Storage Desk · R2 文件管家

A local-first Cloudflare R2 file manager with backup, restore, access analysis, and backup-first cleanup.

基于 Python、FastAPI、SQLite 和原生网页的本地 R2 管理工具，无前端构建步骤。支持 Windows 和 macOS 一键启动。

## 功能

- **文件盘点**：多账户连接、桶与目录浏览、组合筛选、分页扫描、暂停/继续、历史清单、CSV / JSON 导出。
- **文件管理**：受限图片/文本预览、单文件下载、批量 ZIP 下载、上传、新建目录、复制、移动和重命名。
- **备份恢复**：整桶、指定目录或选中文件备份到本地；SHA-256 核验；恢复到指定桶，同名默认跳过，覆盖需再次确认。
- **访问分析**：CDN / R2 日志、日志桶增量采集、Cloudflare 查询 API、JSONL / CSV 导入、人工保护名单。
- **安全清理**：冻结清单，完整本地备份，输入桶名再次确认后删除；保护、对象变化或校验失败时跳过，保存操作记录。

## 快速开始

需要 Python **3.11 或更高版本**。首次运行需要联网安装依赖。

**macOS**：双击 `启动.command`，或在项目目录执行：

```sh
chmod +x 启动.command
./启动.command
```

**Windows**：安装 Python 时勾选 **Add Python to PATH**，双击 `启动.bat`。

**手动启动**：

```sh
python3 launch.py
```

打开 [http://127.0.0.1:8765](http://127.0.0.1:8765)。关闭终端或按 `Ctrl+C` 停止服务。首次使用可点击“体验模拟数据”，验证扫描和模拟操作。

- `.venv` 由当前电脑自动创建，迁移时不要复制其他系统的虚拟环境。
- `python3 launch.py --no-browser` 可关闭自动打开浏览器。
- `R2_PORT` 更换端口；`R2_DATA_DIR` 更改本地运行数据目录。
- `.env.example` 仅提供变量示例，程序**不会自动加载 `.env`**，请在运行环境中设置变量。

## 账户与凭据

在页面填写 Account ID、R2 Access Key ID 和 Secret Access Key，选择地域及授权桶。无法列桶时可手动指定桶名。

只扫描和备份时使用最小桶范围的只读凭据。上传、复制目标、恢复、移动和删除需要相应对象读写/删除权限，工具不会自动扩大权限。

默认凭据仅在服务端内存保存，重启需重新填写，历史报告仍可查看。需要加密持久保存时，通过环境变量 `R2_MASTER_KEY` 提供主密钥。可以用下面命令生成：

```sh
# macOS；Windows 使用 .venv\Scripts\python.exe
.venv/bin/python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
```

主密钥需在项目之外安全保存和备份。丢失主密钥将无法解密已保存凭据，切勿提交账户配置或密钥。

## 文件操作

顶部“文件操作”支持上传、新建目录；复制、移动、重命名先在“文件管理”中勾选文件。先生成冻结计划，核对来源和目标路径，输入桶名确认后才写入云端。修改表单不改变已有计划。

| 操作 | 行为与限制 |
| --- | --- |
| 上传 | 先暂存校验，再确认上传；单文件最多 256 MiB，每批 100 个 / 1 GiB |
| 新建目录 | 创建 `/` 结尾的零字节占位对象；已有目录占位跳过 |
| 复制 | 同一连接内可跨桶，每批最多 100 个；不隐式递归扩大范围 |
| 移动 | 先本地备份，再复制核验目标，最后检查并删除来源 |
| 重命名 | 单文件，保留原目录和桶；使用与移动相同的备份、检查流程 |
| 同名处理 | 默认跳过；覆盖需单独再次确认，并检查冻结目标是否变化 |

复制/移动目标 = 目标目录前缀 + 去掉来源目录前缀后的路径。例如 `media/a.jpg`，目标目录 `archive/`，去掉来源前缀 `media/`，得到 `archive/a.jpg`；不去掉则为 `archive/media/a.jpg`。

保护来源可复制，但不能移动、重命名或删除；保护的目标不可写入。失败可能留下两份文件，不自动回滚目标；停止不能撤销已发出的请求。操作记录可导出，执行后请重新扫描。

上传成功项的暂存自动清理；失败、中断或未执行项可点击“清理本地暂存 / 未完成分片”。清理待执行上传计划会取消该计划，重试需重新选择文件。已知未完成分片 ID 保留在记录中；若中断发生在创建分片返回 ID 前，需在 Cloudflare 检查未完成分片。

## 备份与恢复

在“备份”中选择连接、桶和范围，通过“选择文件夹”选择运行工具电脑的保存位置。每次生成独立目录，包含内容、元数据、`manifest.jsonl`、`summary.json` 和核验脚本。

```sh
python3 verify_backup.py /path/to/r2-backup-directory
```

备份支持暂停、继续和重试。分页清单不是时间点快照；源对象变化、磁盘不足或本地文件修改会报告失败，不会把部分备份视为完整备份。

恢复时选择具体备份目录和目标桶，先核验并生成计划，再确认上传。同名默认跳过，覆盖需再次确认。保留原始对象键和支持的元数据，不恢复桶设置、域名、原有最后修改时间或缓存状态。模拟备份不含真实内容，不能恢复到真实桶。

## 访问分析

创建日志来源，选择同一连接和桶的扫描任务。CDN 和 R2 来源分开分析，不直接累加。

- **日志桶自动采集**：先在 Cloudflare 配置 HTTP Requests Logpush → R2，再选择日志桶和前缀。数据集可用性取决于账户方案和权限。
- **R2 查询 API**：先启用桶的 Data Access Logs，配置 Account ID 和独立 Cloudflare API Token。当前官方查询接口要求 Observability Write 或 Workers Observability Write；此 Token 不等于 R2 S3 密钥。
- **手动导入**：JSONL、CSV、gzip，压缩前后每次最多 64 MiB，需声明实际覆盖时间和采样情况。
- 自动同步默认关闭，可立即同步；启用后仅在本地程序运行期间采集，默认每 300 秒回看 24 小时并避开最近 10 分钟。

通用 JSONL 示例，值均为演示数据：

```json
{"timestamp":"2026-01-01T00:00:00Z","key":"images/example.jpg","method":"GET","status":200,"bytes":12345,"event_id":"example-request-id"}
```

只保存归一化证据，不保存原始 IP、User-Agent 或 URL 查询参数。启用日志不能补回更早历史；R2 日志尽力交付，不能完整反映 CDN 缓存命中。覆盖不足、采样或无法映射时保持未知，不会把未知当作零。最后修改不是最后访问，低访问也不能证明没有项目引用。

## 清理与并发限制

文件管理或访问分析勾选后加入安全清理，每批最多 500 个。完整本地备份后，再核对清单、备份位置并输入桶名确认删除。删除前核对本地 SHA-256、云端 ETag、大小、修改时间和当前保护规则。

**真实删除、移动、重命名前，必须暂停相关项目对来源和目标范围的写入。** R2 当前文档没有列出原子条件删除支持，先检查再删除无法锁定外部写入；移动也不是跨对象原子事务。本工具内写入、恢复、删除串行，不控制其他程序。请求结果不明或程序中断会记录“结果未知”，不会自动重试。

备份不是云端回收站。工具不会根据访问规则定时自动删除，也不会自动清除 CDN 缓存。

## 本地模式与隐私

当前版本是**本机单用户工具**，仅监听 `127.0.0.1`，包含 Host / CSRF 检查。不要直接通过反向代理公开服务；多人登录、用户隔离和公网 HTTPS 尚未实现。

运行数据包含账户配置、对象路径、日志证据和备份，需视为私有数据。本仓库不附带实际账户、数据库、日志、备份或预设业务连接。

- 不要提交 `data/`、`.env`、主密钥、私钥、数据库、日志、备份和上传暂存。
- `.gitignore` 不能替代发布检查；选择项目之外的备份目录时，也要避免提交到其他仓库。
- 发布截图或报告前，检查桶名、对象键、域名和本地路径。
- 预览、下载、查询和写入可能产生请求及费用，以 Cloudflare 实际计费规则为准。

## 开发与测试

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Windows 使用 `.venv\Scripts\python.exe`。`requirements.lock` 记录开发环境依赖快照。测试使用临时目录、演示凭据和模拟对象存储，无需真实账户；真实云端写入、长时间大桶任务及 Windows 实机仍需在专用环境验收。

```text
r2manager/          # 服务端与 static 原生网页
tests/             # 离线测试
launch.py          # 跨平台启动
verify_backup.py   # 独立备份核验
启动.command       # macOS 入口
启动.bat           # Windows 入口
```

## 官方资料

- [R2 S3 API](https://developers.cloudflare.com/r2/api/s3/api/)
- [R2 条件操作](https://developers.cloudflare.com/r2/api/s3/conditional-operations/)
- [R2 Data Access Logs](https://developers.cloudflare.com/r2/buckets/data-access-logs/)
- [Logpush 写入 R2](https://developers.cloudflare.com/logs/logpush/logpush-job/enable-destinations/r2/)
