#!/usr/bin/env bash
# Cysec-Scan 本地一键部署（SQLite / MySQL 双数据库模式）
#
# 用法（Git Bash / Linux）：
#   ./deploy/local.sh sqlite                # SQLite 模式：构建(按需)→初始化目录→前台运行
#   ./deploy/local.sh mysql                 # MySQL 模式：本机 Docker 起 MySQL→等健康→运行
#   ./deploy/local.sh sqlite --detach       # 后台运行（写 app.pid / logs/app.log）
#   ./deploy/local.sh stop                  # 停止本地应用
#   ./deploy/local.sh stop-mysql            # 停止 MySQL 容器
#   ./deploy/local.sh status                # 查看应用/容器状态
#
# 可用环境变量（均可省略，默认值见下）：
#   PORT=8080                应用监听端口
#   RUN_DIR=<仓库>/local-run 运行目录（配置/数据/日志）
#   MYSQL_PORT=3306          MySQL 宿主机映射端口
#   MYSQL_CONTAINER=cysec-mysql-local
#   MYSQL_PASSWORD=cysec_2024 / MYSQL_ROOT_PASSWORD=cysec_root_2024 / MYSQL_DATABASE=cysec / MYSQL_USER=cysec
#   SKIP_BUILD=1             跳过构建，直接用 dist 下现成产物
#
# 目录布局：RUN_DIR/{config.yaml, data/, logs/app.log, app.pid}
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${PORT:-8080}"
RUN_DIR="${RUN_DIR:-$REPO/local-run}"
MYSQL_PORT="${MYSQL_PORT:-3306}"
MYSQL_CONTAINER="${MYSQL_CONTAINER:-cysec-mysql-local}"
MYSQL_USER="${MYSQL_USER:-cysec}"
MYSQL_PASSWORD="${MYSQL_PASSWORD:-cysec_2024}"
MYSQL_DATABASE="${MYSQL_DATABASE:-cysec}"
MYSQL_ROOT_PASSWORD="${MYSQL_ROOT_PASSWORD:-cysec_root_2024}"

log()  { printf '[%s] %s\n' "$1" "$2"; }
die()  { log 失败 "$1"; exit 1; }

# 运行目录安全校验：必须位于仓库内（防误写到外部路径）
case "$RUN_DIR" in
  "$REPO"|"$REPO"/*) : ;;
  *) die "RUN_DIR 必须位于仓库目录内：$REPO" ;;
esac

bin_path() {
  if [[ "${OSTYPE:-}" == msys* || "${OSTYPE:-}" == cygwin* || "${OS:-}" == "Windows_NT" ]]; then
    echo "$REPO/dist/cysec.exe"
  else
    echo "$REPO/dist/cysec"
  fi
}

# ---------- 构建（按需） ----------
build_if_needed() {
  local bin; bin="$(bin_path)"
  if [[ "${SKIP_BUILD:-0}" == "1" ]]; then
    [[ -f "$bin" ]] || die "--skip-build 但产物不存在：$bin"
    log 构建 "复用现成产物 $bin"; return
  fi
  if ! command -v go >/dev/null 2>&1; then
    [[ -f "$bin" ]] || die "本机未安装 Go 且无现成产物；请安装 Go ≥ 1.24 后重试"
    log 构建 "本机无 go，复用现成产物 $bin"; return
  fi
  [[ -f "$REPO/server/cmd/cysec/webdist/index.html" ]] || die "前端产物缺失：请先执行 make frontend"
  if [[ -f "$bin" ]]; then log 构建 "产物已存在，跳过编译（rm 后重跑可强制）：$bin"; return; fi
  log 构建 "go build（本机平台）..."
  ( cd "$REPO/server" && CGO_ENABLED=0 GOTOOLCHAIN=auto go build -o "$bin" ./cmd/cysec ) \
    || ( cd "$REPO/server" && CGO_ENABLED=0 GOTOOLCHAIN=auto GOPROXY=https://goproxy.cn,direct go build -o "$bin" ./cmd/cysec ) \
    || die "编译失败"
  log 构建 "产物：$bin"
}

# ---------- 配置渲染（heredoc 写文件，变量只进文件内容不进命令行） ----------
write_config() {  # $1 = sqlite|mysql
  mkdir -p "$RUN_DIR/data"
  if [[ "$1" == "mysql" ]]; then
    cat > "$RUN_DIR/config.yaml" <<EOF
server:
    host: 0.0.0.0
    port: $PORT
database:
    driver: mysql
    path: data/cysec.db
    mysql:
        host: 127.0.0.1
        port: $MYSQL_PORT
        user: $MYSQL_USER
        password: $MYSQL_PASSWORD
        database: $MYSQL_DATABASE
EOF
  else
    cat > "$RUN_DIR/config.yaml" <<EOF
server:
    host: 0.0.0.0
    port: $PORT
database:
    driver: sqlite
    path: data/cysec.db
EOF
  fi
  log 配置 "已生成 $RUN_DIR/config.yaml（driver=$1，port=$PORT）"
}

# ---------- MySQL（本机 Docker） ----------
mysql_up() {
  command -v docker >/dev/null 2>&1 || die "MySQL 模式需要本机 Docker；或改用 ./deploy/local.sh sqlite（零依赖）"
  if ! docker info >/dev/null 2>&1; then
    if sudo -n docker info >/dev/null 2>&1; then
      die "当前用户无 docker 权限：请把用户加入 docker 组（usermod -aG docker \$USER 后重登录），或用 sudo 运行本脚本"
    fi
    die "docker 不可用（守护进程未启动？）；或改用 ./deploy/local.sh sqlite"
  fi
  local state
  state="$(docker inspect --format '{{.State.Running}}' "$MYSQL_CONTAINER" 2>/dev/null || true)"
  if [[ "$state" == "true" ]]; then
    log MySQL "容器 $MYSQL_CONTAINER 已在运行"
  elif [[ "$state" == "false" ]]; then
    docker start "$MYSQL_CONTAINER" >/dev/null
    log MySQL "已启动停止的容器 $MYSQL_CONTAINER"
  else
    log MySQL "创建容器 $MYSQL_CONTAINER（mysql:8.4，数据卷 ${MYSQL_CONTAINER}-data）..."
    docker run -d --name "$MYSQL_CONTAINER" --restart no \
      -p "$MYSQL_PORT:3306" \
      -e "MYSQL_ROOT_PASSWORD=$MYSQL_ROOT_PASSWORD" \
      -e "MYSQL_DATABASE=$MYSQL_DATABASE" \
      -e "MYSQL_USER=$MYSQL_USER" \
      -e "MYSQL_PASSWORD=$MYSQL_PASSWORD" \
      -e TZ=Asia/Shanghai \
      -v "${MYSQL_CONTAINER}-data:/var/lib/mysql" \
      --health-cmd "sh -c 'mysqladmin ping -h 127.0.0.1 -u\$MYSQL_USER -p\$MYSQL_PASSWORD'" \
      --health-interval=5s --health-timeout=3s --health-retries=30 \
      mysql:8.4 \
      --character-set-server=utf8mb4 --collation-server=utf8mb4_unicode_ci \
      --default-time-zone=+08:00 --max_allowed_packet=256M --innodb_buffer_pool_size=512M \
      >/dev/null || die "MySQL 容器创建失败：docker logs $MYSQL_CONTAINER"
  fi
  log MySQL "等待健康检查 ..."
  local i st
  for i in $(seq 1 60); do
    st="$(docker inspect --format '{{.State.Health.Status}}' "$MYSQL_CONTAINER" 2>/dev/null || true)"
    [[ "$st" == "healthy" ]] && { log MySQL "容器 healthy（127.0.0.1:$MYSQL_PORT/$MYSQL_DATABASE）"; return; }
    [[ "$st" == "exited" || "$st" == "dead" ]] && die "MySQL 容器异常退出：docker logs $MYSQL_CONTAINER"
    sleep 3
  done
  die "MySQL 健康检查超时（约 180s）"
}

# ---------- 应用进程 ----------
app_pid() { [[ -f "$RUN_DIR/app.pid" ]] && cat "$RUN_DIR/app.pid" || true; }

stop_app() {
  local pid; pid="$(app_pid)"
  if [[ -z "$pid" ]]; then log 停止 "无运行记录（$RUN_DIR/app.pid 不存在），应用可能未在运行"; return; fi
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    sleep 1
    kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true
    log 停止 "已终止应用进程 PID=$pid"
  else
    log 停止 "进程 $pid 已不存在"
  fi
  rm -f "$RUN_DIR/app.pid"
}

wait_health() {  # $1=端口 $2=超时秒
  local i=0
  while (( i < $2 )); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; then exec 3>&- 3<&-; return 0; fi
    sleep 1; ((i+=1))
  done
  return 1
}

run_app() {  # $1=--detach|"" ; $2=bin
  cd "$RUN_DIR"
  if [[ "$1" == "--detach" ]]; then
    mkdir -p logs
    nohup "$2" -config "$RUN_DIR/config.yaml" > logs/app.log 2>&1 &
    echo $! > app.pid
    log 启动 "应用已后台运行 PID=$(cat app.pid)（日志 logs/app.log）"
    if wait_health "$PORT" 60; then
      log 完成 "本地部署就绪：http://127.0.0.1:$PORT （默认 admin/admin123，请尽快改密）"
      log 管理 "停止：./deploy/local.sh stop   日志：$RUN_DIR/logs/app.log"
    else
      die "应用未在 60s 内就绪，查看日志：$RUN_DIR/logs/app.log"
    fi
  else
    log 启动 "前台运行中（Ctrl+C 停止）；就绪后访问 http://127.0.0.1:$PORT"
    exec "$2" -config "$RUN_DIR/config.yaml"
  fi
}

status() {
  local pid; pid="$(app_pid)"
  # 端口从运行目录配置读取（后台实例可能不是当前 $PORT 默认值）
  local port="$PORT"
  if [[ -f "$RUN_DIR/config.yaml" ]]; then
    local p; p="$(awk '/^server:/{f=1;next} f && /port:/{print $2; exit}' "$RUN_DIR/config.yaml" 2>/dev/null || true)"
    [[ -n "$p" ]] && port="$p"
  fi
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
    log 状态 "应用运行中 PID=$pid 端口=$port（http://127.0.0.1:$port）"
  else
    log 状态 "应用未在运行"
  fi
  if command -v docker >/dev/null 2>&1; then
    local st; st="$(docker inspect --format '{{.State.Health.Status}}' "$MYSQL_CONTAINER" 2>/dev/null || true)"
    [[ -n "$st" ]] && log 状态 "MySQL 容器 $MYSQL_CONTAINER：$st" || log 状态 "MySQL 容器未创建"
  fi
}

# ---------- 入口 ----------
MODE="${1:-}"
DETACH="${2:-}"
case "$MODE" in
  sqlite)
    build_if_needed
    write_config sqlite
    run_app "$DETACH" "$(bin_path)" ;;
  mysql)
    build_if_needed
    mysql_up
    write_config mysql
    run_app "$DETACH" "$(bin_path)" ;;
  stop)      stop_app ;;
  stop-mysql) docker stop "$MYSQL_CONTAINER" >/dev/null && log MySQL "容器 $MYSQL_CONTAINER 已停止" ;;
  status)    status ;;
  *) cat <<'USAGE'
用法：./deploy/local.sh <sqlite|mysql|stop|stop-mysql|status> [--detach]
  sqlite   本地一键运行（SQLite，零依赖）          例：./deploy/local.sh sqlite --detach
  mysql    本地一键运行（MySQL，本机 Docker）       例：MYSQL_PORT=3307 ./deploy/local.sh mysql
  stop     停止本地应用
  stop-mysql 停止 MySQL 容器
  status   查看应用/容器状态
环境变量：PORT RUN_DIR MYSQL_PORT MYSQL_CONTAINER MYSQL_USER MYSQL_PASSWORD MYSQL_DATABASE MYSQL_ROOT_PASSWORD SKIP_BUILD
USAGE
  exit 1 ;;
esac
