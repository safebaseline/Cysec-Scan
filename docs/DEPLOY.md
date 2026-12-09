# 部署文档

## 一、直接编译运行（推荐）

依赖：Go ≥ 1.24；如需重新构建前端，还需 Node.js ≥ 20（前端产物已预嵌入，仅改后端时无需 Node）。

```bash
make build          # 构建前端并嵌入，产出 dist/cysec 单一二进制（约 28MB）
./dist/cysec -config configs/config.yaml
```

仅改后端代码时的快速编译：

```bash
cd server && CGO_ENABLED=0 go build -o ../dist/cysec ./cmd/cysec
cd .. && ./dist/cysec -config configs/config.yaml
```

**首次启动自动初始化**：程序启动时检测 `-config` 指定的配置文件与数据库文件——不存在则自动生成（配置生成带注释的默认模板、数据库自动建全部数据表并创建默认管理员），已存在则跳过，日志以「[初始化]」标注。

数据存储在配置指定的 SQLite 文件（默认 `data/cysec.db`，位于运行目录下），自动建表、自动创建默认管理员。日志可重定向：`./dist/cysec -config configs/config.yaml > logs/cysec.log 2>&1 &`

> 若构建环境访问 `proxy.golang.org` 超时，使用镜像：`GOPROXY=https://goproxy.cn,direct`

## 二、一键远程部署（远程 Linux 测试机）

前置：本机 Python 3.8+ 且已 `pip install paramiko`；目标机可 SSH、账号有 sudo、已安装 Docker。

```bash
make deploy-test                                        # 构建并部署到默认测试机 192.168.31.200 (whoami)
make deploy-test DEPLOY_HOST=x.x.x.x DEPLOY_USER=root   # 指定其他目标机
CYSEC_DEPLOY_PW=xxx make deploy-test                    # 密码走环境变量，未设置时交互输入
```

脚本 `deploy/deploy_remote.py` 自动完成：目标机 Docker 部署 MySQL 8.4（Docker Hub 不可达时自动切换国内镜像源）→ 上传二进制/配置到 `/opt/cysec`（SHA-256 校验，无变化自动跳过上传）→ 安装 systemd **用户级**服务并启用 linger（开机自启、崩溃自动重启）→ 端到端验证（应用日志 / Web / 登录 API / 自动建表）。幂等可重复执行：首次为全新部署，之后重复运行为增量更新（无变化不重启服务）。

数据库默认 MySQL（`deploy/docker-compose.mysql.yml` 同款参数）；`python deploy/deploy_remote.py --db sqlite` 可改用 SQLite。常用参数：`--app-dir`（默认 /opt/cysec）、`--app-port`（默认 8080）、`--mirror`（自定义镜像源，可多次）、`--strict-hostkey`（严格校验主机指纹）、`--skip-verify`。注意：在 Git Bash 下给 `--app-dir` 等传以 `/` 开头的路径需加 `MSYS_NO_PATHCONV=1`。

## 三、本地一键运行（SQLite / MySQL 双模式）

前置：Git Bash（Windows）或 Linux；本机构建需 Go ≥ 1.24（已有 dist 产物则免）；MySQL 模式需本机 Docker。

```bash
make local-run                     # SQLite 模式：零依赖，前台运行（Ctrl+C 停止）
make local-run DETACH=--detach     # 后台运行（PID/日志写入 local-run/）
make local-mysql                   # MySQL 模式：本机 Docker 起 mysql:8.4 → 等健康 → 运行
make local-stop                    # 停止本地应用（make local-stop 不停库）
bash deploy/local.sh stop-mysql    # 停止 MySQL 容器（数据卷保留）
bash deploy/local.sh status        # 查看应用/容器状态
```

常用环境变量：`PORT`（默认 8080）、`RUN_DIR`（默认 `<仓库>/local-run/`，含 config.yaml、data/、logs/）、`MYSQL_PORT/MYSQL_CONTAINER/MYSQL_USER/MYSQL_PASSWORD/MYSQL_DATABASE/MYSQL_ROOT_PASSWORD`、`SKIP_BUILD=1`。示例：`PORT=18080 make local-mysql DETACH=--detach`。

首次启动自动初始化（生成配置、建表、创建默认管理员 admin/admin123）；SQLite 数据落在 `local-run/data/cysec.db`，MySQL 数据在 Docker 卷 `cysec-mysql-local-data`，重复执行不丢数据。

## 四、Docker 部署（可选）

```bash
cd deploy
docker compose up -d          # 构建并启动，端口 8080
docker compose logs -f
```

数据卷 `cysec-data` 持久化 SQLite 数据库；配置通过 `configs/config.yaml` 挂载。

## 五、配置说明（configs/config.yaml）

| 配置项 | 默认值 | 说明 |
|---|---|---|
| server.host / server.port | 0.0.0.0 / 8080 | 监听地址 |
| database.path | data/cysec.db | SQLite 数据库路径 |
| worker.concurrency | 8 | 全局默认并发 |
| auth.bootstrap_admin_user / pass | admin / admin123 | 首次启动创建的管理员（**部署后请修改**） |
| auth.token_ttl_hours | 72 | 登录 Token 有效期 |
| scan.timeout_seconds | 5 | 单次探测超时 |
| scan.max_targets_per_task | 65536 | 单任务目标上限（防护） |
| scan.max_ports_per_target | 1024 | 端口范围解析上限 |
| scan.top_ports | 常用 28 端口 | 默认扫描端口集合 |
| proxy.enable / type / host / port | false / http | 全局出站代理：`type` 支持 `http`、`socks5` |
| proxy.username / password | 空 | 代理认证（HTTP Basic / SOCKS5 用户名密码），留空为匿名代理 |

### 全局代理说明

启用后扫描出站流量统一经代理出口，包括：TCP 存活探测与端口扫描、Banner 抓取、HTTP/HTTPS Web 探测、深度模式 URL 爬取、TLS 风险检测。**空间测绘引擎（FOFA/Quake/Shodan/0.zone/ZoomEye）的 API 请求始终直连，不走代理。**SOCKS5 支持任意 TCP 隧道；HTTP 代理通过 CONNECT 隧道转发 TCP 流量（需代理放行 CONNECT，仅支持 Basic 认证）。

域名 DNS 解析仍走系统解析器（UDP DNS 不经代理）；如需代理 DNS，可改用 socks5 且由远端解析。启动日志会打印 `出站代理: socks5://host:port (auth)` 便于确认生效。

```yaml
proxy:
  enable: true
  type: socks5
  host: 192.168.1.100
  port: 1080
  username: scan
  password: secret
```

### 空间测绘数据源

`mapping:` 配置段（或 系统设置→空间测绘 界面）管理 FOFA / Quake / Shodan / 0.zone / ZoomEye 五个测绘引擎的
开关与密钥。密钥建议在 Web 界面填写（存于本地数据库，不落配置文件）；`enabled: true` 且某引擎 `*_enable: true`
并配置密钥后，标准/深度扫描任务会在端口扫描前自动调用该引擎扩展资产，单个引擎失败仅记录告警不影响任务。
各引擎调用消耗账户额度，请按需设置 `size`（单次查询条数，上限 1000）。

## 六、环境变量 / Go 代理

若构建环境访问 `proxy.golang.org` 超时，可使用镜像：

```bash
GOPROXY=https://goproxy.cn,direct go build ./cmd/cysec
```

## 七、安全建议

1. 首次登录后修改默认管理员密码（更新配置中的 bootstrap 值不影响已建用户，需直接删除数据库或用 SQL 更新）。
2. 平台仅对任务中声明的授权目标发起探测；请确保目标在授权范围内。
3. 建议将服务置于反向代理（TLS）之后对外提供。
4. 定期备份 `data/cysec.db`。

## 八、验收自检清单（对应需求文档 第四十一节）

1. ✅ 创建项目并导入授权 IP / 域名 / URL
2. ✅ IP 进入空间测绘流程（端口→服务→URL 扩展）
3. ✅ 测绘结果归一为统一资产表
4. ✅ IP/域名/端口/服务/URL 关联（`GET /api/assets/ip/{ip}`）
5. ✅ 自动识别 Web 资产
6. ✅ 基础 Web 技术指纹
7. ✅ 任务创建/暂停/恢复/终止
8. ✅ 风险检测结果统一保存
9. ✅ 资产与漏洞去重
10. ✅ IP → 关联 URL 查看；URL → IP/端口/技术栈/风险
11. ✅ CSV / JSON 导出
12. ✅ 超时、并发、权限控制
13. ✅ 扫描限定授权目标范围
14. ✅ 核心 discovering/mapping/scanning 插件化
