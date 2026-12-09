#!/usr/bin/env bash
# Cysec-Scan 一键安装脚本（Linux amd64，源码构建）
# 用法：把项目包解压后在项目根目录执行  bash deploy/install.sh
# 可选环境变量：
#   INSTALL_DIR   安装目录（默认 /opt/cysec）
#   SERVICE_USER  运行用户（默认当前用户；将自动配置 systemd 用户级服务+开机自启）
#   NO_START=1    只安装不启动
#   USE_MYSQL=1   使用 Docker MySQL 8（默认 SQLite 零依赖）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="${INSTALL_DIR:-/opt/cysec}"
SERVICE_USER="${SERVICE_USER:-$(id -un)}"
GO_MIN=1.21
NODE_MIN=18

log()  { printf '\033[36m[install]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null || die "缺少 curl，请先安装（apt install -y curl 或 yum install -y curl）"

# ---------- 1. 依赖检查与自动安装 ----------
ensure_go() {
  if command -v go >/dev/null; then
    log "Go 已安装：$(go version)"; return
  fi
  log "自动安装 Go（需要 root 或 sudo 权限）…"
  V=$(curl -fsSL https://go.dev/VERSION?m=text | head -1 || echo "1.23.4")
  [ -n "${V}" ] || V=1.23.4
  curl -fsSL "https://golang.google.cn/dl/${V}.linux-amd64.tar.gz" -o /tmp/go.tgz \
    || curl -fsSL "https://golang.org/dl/${V}.linux-amd64.tar.gz" -o /tmp/go.tgz \
    || die "Go 下载失败，请手动安装 Go ≥ ${GO_MIN} 后重试"
  sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tgz
  grep -q '/usr/local/go/bin' ~/.bashrc || echo 'export PATH=$PATH:/usr/local/go/bin:~/go/bin' >> ~/.bashrc
  export PATH=$PATH:/usr/local/go/bin:~/go/bin
  log "Go ${V} 安装完成"
}

ensure_node() {
  if command -v node >/dev/null && [ "$(node -v | cut -dv -f2 | cut -d. -f1)" -ge "${NODE_MIN}" ]; then
    log "Node 已安装：$(node -v)"; return
  fi
  log "自动安装 Node.js LTS（NodeSource）…"
  if command -v apt-get >/dev/null; then
    curl -fsSL https://deb.nodesource.com/setup_lts.x | sudo -E bash - >/dev/null
    sudo apt-get install -y nodejs >/dev/null
  elif command -v yum >/dev/null; then
    curl -fsSL https://rpm.nodesource.com/setup_lts.x | sudo -E bash - >/dev/null
    sudo yum install -y nodejs >/dev/null
  else
    die "无法自动安装 Node.js ≥ ${NODE_MIN}，请手动安装后重试"
  fi
  log "Node.js 安装完成：$(node -v)"
}

ensure_go
ensure_node
command -v go    >/dev/null || die "Go 不可用"
command -v node  >/dev/null || die "Node 不可用"
log "依赖就绪：$(go version | cut -d' ' -f3) / $(node -v)"

# ---------- 2. 构建 ----------
log "构建前端（npm install + vite build）…"
( cd "${ROOT}/web" && npm install --no-fund --no-audit >/dev/null 2>&1 && npm run build >/dev/null )

log "内嵌前端并构建后端（linux/amd64）…"
rm -rf "${ROOT}/server/cmd/cysec/webdist"
cp -r "${ROOT}/web/dist" "${ROOT}/server/cmd/cysec/webdist"
( cd "${ROOT}/server" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "${ROOT}/dist/cysec" ./cmd/cysec )
[ -x "${ROOT}/dist/cysec" ] || die "后端构建失败"
log "构建完成：dist/cysec（$(du -h "${ROOT}/dist/cysec" | cut -f1)）"

# ---------- 3. 安装目录与配置 ----------
log "安装到 ${INSTALL_DIR} …"
sudo mkdir -p "${INSTALL_DIR}"/{bin,app,configs,data}
sudo cp "${ROOT}/dist/cysec" "${INSTALL_DIR}/bin/cysec"
sudo cp "${ROOT}/configs/config.example.yaml" "${INSTALL_DIR}/configs/config.yaml"
sudo chown -R "${SERVICE_USER}" "${INSTALL_DIR}"

# 可选：Docker MySQL 后端
if [ "${USE_MYSQL:-0}" = "1" ]; then
  command -v docker >/dev/null || die "USE_MYSQL=1 需要已安装 Docker"
  log "启动 Docker MySQL 8（cysec-mysql）…"
  docker compose -f "${ROOT}/deploy/docker-compose.mysql.yml" up -d || \
    docker-compose -f "${ROOT}/deploy/docker-compose.mysql.yml" up -d
  sed -i 's/driver: sqlite/driver: mysql/' "${INSTALL_DIR}/configs/config.yaml"
  log "已切换 MySQL 后端（连接参数见 configs/config.yaml database.mysql 段）"
fi

# ---------- 4. systemd 用户级服务 + 开机自启 ----------
log "配置 systemd 用户级服务…"
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/cysec.service <<UNIT
[Unit]
Description=Cysec-Scan 攻击面资产发现与风险检测平台
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}/app
ExecStart=${INSTALL_DIR}/bin/cysec -config ${INSTALL_DIR}/configs/config.yaml
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=default.target
UNIT
systemctl --user daemon-reload
systemctl --user enable cysec.service >/dev/null 2>&1 || warn "enable 失败（无 systemd 用户会话时可手动启动）"
# linger：用户不登录也保持运行（开机自启）
loginctl enable-linger "${SERVICE_USER}" 2>/dev/null || sudo loginctl enable-linger "${SERVICE_USER}" 2>/dev/null \
  || warn "enable-linger 失败：服务器重启后需登录一次才会拉起服务"

# ---------- 5. 启动 ----------
if [ "${NO_START:-0}" != "1" ]; then
  log "启动服务…"
  systemctl --user restart cysec.service
  sleep 3
  systemctl --user --no-pager status cysec.service | head -5 || true
  log "完成！访问 http://<本机IP>:8080（默认账号见 ${INSTALL_DIR}/configs/config.yaml，初始 admin/admin123，登录后请立即修改）"
else
  log "NO_START=1：未启动。手动启动：systemctl --user start cysec"
fi
log "常用命令：systemctl --user {start|stop|restart|status} cysec；日志：journalctl --user -u cysec -f"
