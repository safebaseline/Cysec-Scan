#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cysec-Scan 一键远程部署（MySQL 后端 / systemd 用户级服务）。

构建由 Makefile 负责（先 make deploy-test 生成 dist/cysec-linux-amd64），本脚本只做远端部署：
    python deploy/deploy_remote.py --host <IP> --user <SSH用户>
上传二进制/配置到 /opt/cysec；Docker 运行 mysql:8.4（国内镜像源拉取）；
systemd 用户级服务 + loginctl enable-linger 开机自启。
仅依赖标准库 + paramiko（缺失时提示: pip install paramiko）。
"""
import argparse
import getpass
import hashlib
import json
import os
import shlex
import sys
import tempfile
import time
import urllib.request

# Windows GBK 控制台下强制 UTF-8 输出，避免中文日志乱码
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# 仓库根目录（本脚本位于 deploy/ 下）；远端暂存目录名（SFTP 先传再原子改名）
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGING = "cysec-deploy-staging"

# systemd 用户级服务单元模板（%-dict 格式化；WantedBy=default.target 配合 linger 自启）
UNIT_TEMPLATE = """[Unit]
Description=Cysec-Scan 攻击面资产发现与风险检测平台
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%(user)s
WorkingDirectory=%(app_dir)s
ExecStart=%(app_dir)s/cysec -config %(app_dir)s/configs/config.yaml
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=default.target
"""

def sha256_file(path):
    """计算本地文件 SHA-256。"""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def replace_section(lines, header, block):
    """把顶层键段落（如 "database:"）替换为 block；找不到 header 抛 RuntimeError。

    段落范围：header 行起，到下一个顶层行（非空、首字符非空白且非 #）之前。
    """
    start = None
    for i, line in enumerate(lines):
        if line.rstrip() == header:
            start = i
            break
    if start is None:
        raise RuntimeError("配置模板中未找到段落: %s" % header)
    end = len(lines)
    for j in range(start + 1, len(lines)):
        first = lines[j][0] if lines[j] else ""
        if lines[j].strip() and not first.isspace() and first != "#":
            end = j
            break
    return lines[:start] + block + lines[end:]

def render_config(args):
    """读取 configs/config.example.yaml 并按部署参数渲染为配置字节串。"""
    with open(os.path.join(REPO, "configs", "config.example.yaml"), encoding="utf-8") as handle:
        lines = handle.read().splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    # server 段落始终按部署参数覆盖
    lines = replace_section(lines, "server:", [
        "server:\n", "    host: 0.0.0.0\n", "    port: %d\n" % args.app_port])
    if args.db == "mysql":
        # database 段落整体替换为 MySQL 后端（4 空格缩进，与模板一致）
        lines = replace_section(lines, "database:", [
            "database:\n",
            "    driver: mysql\n", "    path: data/cysec.db\n", "    mysql:\n",
            "        host: %s\n" % args.mysql_host, "        port: %d\n" % args.mysql_port,
            "        user: %s\n" % args.mysql_user, "        password: %s\n" % args.mysql_password,
            "        database: %s\n" % args.mysql_database,
        ])
    else:
        print("[配置] --db sqlite，database 段保持模板原样", flush=True)
    return "".join(lines).encode("utf-8")

class Remote(object):
    """SSH/SFTP 远程操作封装（基于 paramiko）。"""

    def __init__(self, args):
        try:
            import paramiko  # 延迟导入：仅在真正部署时才需要
        except ImportError:
            raise RuntimeError("缺少 paramiko 依赖，请先执行: pip install paramiko")
        self.client = paramiko.SSHClient()
        if args.strict_hostkey:
            # 严格模式：加载本地 known_hosts，未知主机直接拒绝
            self.client.load_system_host_keys()
            self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            # 默认 AutoAddPolicy：自动接受新主机密钥。注意这是 SSH 主机密钥
            # （known_hosts 机制），不是 TLS 证书；内网测试部署可接受，
            # 面向生产建议加 --strict-hostkey。
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.client.connect(hostname=args.host, port=args.port, username=args.user,
                            password=(args.password or None), key_filename=args.ssh_key,
                            timeout=15, banner_timeout=15, auth_timeout=15)
        self.sudo_password = args.sudo_password or ""
        self.sftp = self.client.open_sftp()
        self.home = self.sftp.normalize(".")  # SFTP 不解析 ~，统一用绝对家目录
        print("[连接] SSH 已连接 %s@%s:%d（家目录 %s）" % (args.user, args.host, args.port, self.home), flush=True)

    def run(self, cmd, sudo=False, timeout=120, check=True, quiet=False):
        """执行远端命令返回 (退出码, stdout, stderr)；sudo=True 时加 "sudo -S -p '' " 前缀并经 stdin 喂密码；
        check=True 且退出码非 0 抛 RuntimeError（附输出尾部 800 字符）。"""
        full = ("sudo -S -p '' " + cmd) if sudo else cmd
        if not quiet:
            shown = full if len(full) <= 120 else full[:117] + "..."
            print("[执行] %s" % shown, flush=True)
        stdin, stdout, stderr = self.client.exec_command(full, timeout=timeout)
        if sudo:
            stdin.write(self.sudo_password + "\n")
            stdin.flush()
        stdin.channel.shutdown_write()
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        code = stdout.channel.recv_exit_status()
        if check and code != 0:
            raise RuntimeError("远端命令失败（退出码 %d）: %s\n%s" % (code, cmd, (out + err).strip()[-800:]))
        return code, out, err

    def upload(self, local, remote):
        """SFTP 上传本地文件到远端路径。"""
        print("[上传] %s -> %s" % (os.path.basename(local), remote), flush=True)
        self.sftp.put(local, remote)

    def place(self, src, dst):
        """远端同盘原子改名，用于安全替换正在运行的二进制。"""
        try:
            self.sftp.posix_rename(src, dst)
        except (AttributeError, IOError):
            try:  # 回退：旧版 paramiko 无 posix_rename 时
                self.sftp.remove(dst)
            except IOError:
                pass
            self.sftp.rename(src, dst)

    def chmod(self, path, mode):
        """修改远端文件权限。"""
        self.sftp.chmod(path, mode)

    def remote_hash(self, path):
        """取远端文件 SHA-256（sha256sum），文件不存在返回空串。"""
        _, out, _ = self.run("sha256sum %s 2>/dev/null || true" % shlex.quote(path), check=False, quiet=True)
        parts = out.split()
        if parts and len(parts[0]) == 64 and all(c in "0123456789abcdefABCDEF" for c in parts[0]):
            return parts[0].lower()
        return ""

    def close(self):
        """关闭 SFTP 与 SSH 连接。"""
        for name in ("sftp", "client"):
            try:
                getattr(self, name).close()
            except Exception:
                pass

def probe(r, args):
    """探测远端环境：x86_64 架构、docker 存在、sudo 密码可用。"""
    print("[探测] 检查远端环境 %s ..." % args.host, flush=True)
    _, out, _ = r.run("uname -sm; id -un; command -v docker || true", check=False)
    lines = [x.strip() for x in out.splitlines() if x.strip()]
    uname_line = lines[0] if lines else ""
    if "x86_64" not in uname_line:
        raise RuntimeError("目标机架构不是 x86_64: %s" % uname_line)
    docker_path = lines[2] if len(lines) > 2 else ""
    if not docker_path:
        raise RuntimeError("目标机未安装 docker（command -v docker 无结果）")
    print("[探测] 系统: %s，用户: %s，docker: %s" %
          (uname_line, lines[1] if len(lines) > 1 else "?", docker_path), flush=True)
    try:
        r.run("sudo -v", sudo=True)  # 经 sudo -S 预校验 sudo 密码
    except RuntimeError:
        raise RuntimeError("sudo 密码预校验失败，请检查 --sudo-password（默认同 --password）")

def ensure_mysql(r, args):
    """确保 MySQL 容器可用：镜像（国内镜像源拉取）→ 创建/启动 → 等待健康。"""
    img = args.mysql_image
    print("[MySQL] 检查镜像 %s ..." % img, flush=True)
    _, out, _ = r.run("docker image inspect %s --format ok 2>/dev/null || true" % shlex.quote(img),
                      sudo=True, check=False, quiet=True)
    if "ok" not in out:
        print("[MySQL] 本地无镜像，尝试国内镜像源拉取 ...", flush=True)
        pulled = False
        for mirror in args.mirror:
            print("[MySQL] 探测镜像源 %s ..." % mirror, flush=True)
            # -w '%{http_code}' 输出纯数字即视为可达（拼接写法避免 % 转义）
            _, cout, _ = r.run("curl -m 6 -s -o /dev/null -w '%{http_code}' https://" +
                               shlex.quote(mirror) + "/v2/", check=False, quiet=True)
            if not cout.strip().isdigit():
                print("[MySQL] 镜像源不可达，跳过", flush=True)
                continue
            full = mirror + "/library/" + img
            print("[MySQL] 从 %s 拉取镜像（可能需要数分钟）..." % mirror, flush=True)
            code, _, cerr = r.run("docker pull %s && docker tag %s %s" %
                                  (shlex.quote(full), shlex.quote(full), shlex.quote(img)),
                                  sudo=True, check=False, timeout=600, quiet=True)
            if code == 0:
                pulled = True
                break
            print("[MySQL] 拉取失败: %s" % cerr.strip()[-200:], flush=True)
        if not pulled:
            raise RuntimeError("MySQL 镜像拉取失败：所有镜像源均不可用，请检查网络或用 --mirror 指定可用源")
    name = args.mysql_container
    _, out, _ = r.run("docker inspect --format '{{.State.Running}}' %s 2>/dev/null || true" %
                      shlex.quote(name), sudo=True, check=False, quiet=True)
    state = out.strip()  # "true"=运行中，"false"=停止，空=不存在
    if state == "true":
        print("[MySQL] 容器 %s 已在运行" % name, flush=True)
    elif state == "false":
        print("[MySQL] 容器 %s 已停止，正在启动 ..." % name, flush=True)
        r.run("docker start %s" % shlex.quote(name), sudo=True)
    else:
        # 创建容器（参数与 deploy/docker-compose.mysql.yml 一致）
        print("[MySQL] 创建容器 %s ..." % name, flush=True)
        create = " ".join([
            "docker run -d --name", shlex.quote(name), "--restart unless-stopped",
            "-p", shlex.quote("%d:3306" % args.mysql_port),
            "-e MYSQL_ROOT_PASSWORD=" + shlex.quote(args.mysql_root_password),
            "-e MYSQL_DATABASE=" + shlex.quote(args.mysql_database),
            "-e MYSQL_USER=" + shlex.quote(args.mysql_user),
            "-e MYSQL_PASSWORD=" + shlex.quote(args.mysql_password),
            "-e TZ=Asia/Shanghai", "-v mysql-data:/var/lib/mysql",
            "--health-cmd=" + shlex.quote("mysqladmin ping -h 127.0.0.1 -u%s -p%s" %
                                          (args.mysql_user, args.mysql_password)),
            "--health-interval=5s --health-timeout=3s --health-retries=30", shlex.quote(img),
            "--character-set-server=utf8mb4 --collation-server=utf8mb4_unicode_ci",
            "--default-time-zone=+08:00 --max_allowed_packet=256M --innodb_buffer_pool_size=512M",
        ])
        r.run(create, sudo=True, timeout=120)
    print("[MySQL] 等待容器健康（首次启动约 30-60 秒）...", flush=True)
    for i in range(40):
        time.sleep(5)
        _, hout, _ = r.run("docker inspect --format '{{.State.Health.Status}}' %s 2>/dev/null || true" %
                           shlex.quote(name), sudo=True, check=False, quiet=True)
        status = hout.strip()
        if status == "healthy":
            print("[MySQL] 容器已 healthy", flush=True)
            return
        if status in ("exited", "dead"):
            raise RuntimeError("MySQL 容器异常退出（状态 %s），请远端 docker logs %s 排查" % (status, name))
        if (i + 1) % 6 == 0:
            print("[MySQL] 仍在等待（%d/40 次，状态 %s）..." % (i + 1, status or "未知"), flush=True)
    raise RuntimeError("等待 MySQL 健康超时（40 次 x 5 秒），请远端 docker logs %s 排查" % name)

def stage_upload(r, staging_dir, name, data, dst):
    """字节内容经本地临时文件上传到远端暂存区，再原子改名到 dst。"""
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".tmp")
    try:
        tmp.write(data)
        tmp.close()
        r.upload(tmp.name, staging_dir + "/" + name)
        r.place(staging_dir + "/" + name, dst)
    finally:
        if os.path.exists(tmp.name):
            os.unlink(tmp.name)

def install_app(r, args, binary_path, config_bytes):
    """上传二进制/配置/服务单元（SHA-256 相同则跳过），返回是否存在变更。"""
    print("[应用] 安装文件到 %s ..." % args.app_dir, flush=True)
    changed = False
    unit_text = UNIT_TEMPLATE % {"user": args.user, "app_dir": args.app_dir}
    # 安装目录：sudo 创建并移交归属，之后文件放置全走 SFTP，无需 root
    r.run("mkdir -p %s %s" % (shlex.quote(args.app_dir + "/configs"),
                              shlex.quote(args.app_dir + "/data")), sudo=True)
    r.run("chown -R $(id -u):$(id -g) " + shlex.quote(args.app_dir), sudo=True)
    # 远端暂存目录：先传到这里再原子改名，安全替换正在运行的文件
    staging_dir = r.home + "/" + STAGING
    r.run("mkdir -p ~/" + STAGING)
    # 1) 二进制
    bin_remote = args.app_dir + "/cysec"
    bin_hash = sha256_file(binary_path)
    if r.remote_hash(bin_remote) == bin_hash:
        print("[应用] 二进制无变化，跳过上传", flush=True)
    else:
        print("[应用] 上传二进制（约几十 MB，请耐心等待）...", flush=True)
        staging_bin = staging_dir + "/cysec-linux-amd64"
        r.upload(binary_path, staging_bin)
        r.place(staging_bin, bin_remote)
        r.chmod(bin_remote, 0o755)
        if r.remote_hash(bin_remote) != bin_hash:
            raise RuntimeError("二进制上传后 SHA-256 复核不一致")
        changed = True
    # 2) 配置
    cfg_remote = args.app_dir + "/configs/config.yaml"
    if r.remote_hash(cfg_remote) == hashlib.sha256(config_bytes).hexdigest():
        print("[应用] 配置无变化，跳过上传", flush=True)
    else:
        stage_upload(r, staging_dir, "config.yaml", config_bytes, cfg_remote)
        print("[应用] 配置已更新", flush=True)
        changed = True
    # 3) systemd 用户级服务单元
    r.run("mkdir -p $HOME/.config/systemd/user")
    unit_remote = r.home + "/.config/systemd/user/cysec.service"
    unit_bytes = unit_text.encode("utf-8")
    _, uout, _ = r.run("cat %s 2>/dev/null | sha256sum" % shlex.quote(unit_remote), check=False, quiet=True)
    uparts = uout.split()
    remote_unit_hash = uparts[0] if uparts and len(uparts[0]) == 64 else ""
    if remote_unit_hash == hashlib.sha256(unit_bytes).hexdigest():
        print("[应用] 服务单元无变化，跳过上传", flush=True)
    else:
        stage_upload(r, staging_dir, "cysec.service", unit_bytes, unit_remote)
        print("[应用] 服务单元已更新", flush=True)
        changed = True
    # 清理远端暂存目录（zsh 对空目录的通配符会报错，直接删整个目录）
    r.run("rm -rf " + shlex.quote(staging_dir))
    if not changed:
        print("[应用] 所有文件均无变化", flush=True)
    return changed

def start_service(r, args, changed):
    """daemon-reload 后按需重启/启动服务，并启用 linger 开机自启。"""
    print("[服务] 配置 systemd 用户级服务 ...", flush=True)
    env = "export XDG_RUNTIME_DIR=/run/user/$(id -u); "
    r.run(env + "systemctl --user daemon-reload")
    _, out, _ = r.run(env + "systemctl --user is-active cysec 2>/dev/null || true", check=False, quiet=True)
    active = out.strip() == "active"
    if active and not changed:
        print("[服务] 无更新且已在运行，跳过重启", flush=True)
    elif active:
        r.run(env + "systemctl --user restart cysec")
        print("[服务] 服务已重启", flush=True)
    else:
        r.run(env + "systemctl --user enable --now cysec")
        print("[服务] 服务已启动并设为自启", flush=True)
    r.run("loginctl enable-linger %s" % shlex.quote(args.user), sudo=True)
    print("[服务] linger 已启用（开机自启）", flush=True)

def verify(r, args):
    """部署后验证：应用日志、HTTP 首页、登录 API、MySQL 建表数。"""
    print("[验证] 应用日志尾部:", flush=True)
    env = "export XDG_RUNTIME_DIR=/run/user/$(id -u); "
    r.run(env + "journalctl --user -u cysec --no-pager -n 6 -o cat || true", check=False)
    base = "http://%s:%d" % (args.host, args.app_port)
    try:
        with urllib.request.urlopen(base + "/", timeout=8) as resp:
            print("[验证] 首页 HTTP %s，%d 字节" % (resp.status, len(resp.read())), flush=True)
    except Exception as exc:
        print("[验证] 警告: 本机无法访问 %s（%s），请在浏览器自行确认" % (base, exc), flush=True)
    try:
        payload = json.dumps({"username": "admin", "password": "admin123"}).encode("utf-8")
        req = urllib.request.Request(base + "/api/login", data=payload,
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=8) as resp:
            text = resp.read().decode("utf-8", "replace")
        if "token" in text:
            print("[验证] 登录 API OK", flush=True)
        else:
            print("[验证] 登录接口未返回 token（默认口令可能已修改，属正常）", flush=True)
    except Exception:
        print("[验证] 登录接口请求失败（默认口令可能已修改，属正常）", flush=True)
    if args.db != "mysql":
        return
    sql = ("SELECT COUNT(*) FROM information_schema.tables "
           "WHERE table_schema='%s';" % args.mysql_database)
    cmd = ("docker exec " + shlex.quote(args.mysql_container) +
           " mysql -u" + shlex.quote(args.mysql_user) +
           " -p" + shlex.quote(args.mysql_password) +
           " " + shlex.quote(args.mysql_database) + " -N -e " + shlex.quote(sql))
    try:
        _, out, _ = r.run(cmd, sudo=True, check=False, quiet=True)
        count = out.strip()
        if count.isdigit():
            print("[验证] MySQL 数据库 %s 共 %s 张表" % (args.mysql_database, count), flush=True)
        else:
            print("[验证] 警告: 建表数查询无结果（容器可能仍在初始化）", flush=True)
    except RuntimeError as exc:
        print("[验证] 警告: 建表数查询失败（%s）" % str(exc).splitlines()[0], flush=True)

def parse_args():
    """解析命令行参数（帮助文本中文，展示默认值）。"""
    parser = argparse.ArgumentParser(
        description="Cysec-Scan 一键远程部署（MySQL 后端 / systemd 用户级服务）",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--host", required=True, help="目标机 IP 或域名")
    parser.add_argument("--user", required=True, help="SSH 登录用户（需有 sudo 权限）")
    parser.add_argument("--port", type=int, default=22, help="SSH 端口")
    parser.add_argument("--password", default=os.environ.get("CYSEC_DEPLOY_PW", ""),
                        help="SSH 密码；默认读环境变量 CYSEC_DEPLOY_PW，为空且无 --ssh-key 时交互输入")
    parser.add_argument("--sudo-password", default=None, help="sudo 密码，默认同 --password")
    parser.add_argument("--ssh-key", default=None, help="SSH 私钥路径（提供则用密钥认证）")
    parser.add_argument("--strict-hostkey", action="store_true",
                        help="严格校验 SSH 主机密钥（加载本地 known_hosts，未知主机拒绝）")
    parser.add_argument("--app-dir", default="/opt/cysec", help="远端应用安装目录")
    parser.add_argument("--app-port", type=int, default=8080, help="应用 HTTP 端口")
    parser.add_argument("--db", choices=("mysql", "sqlite"), default="mysql",
                        help="数据库类型；sqlite 时跳过 MySQL 部署且配置保持模板原样")
    parser.add_argument("--mysql-image", default="mysql:8.4", help="MySQL 镜像")
    parser.add_argument("--mysql-container", default="cysec-mysql", help="MySQL 容器名")
    parser.add_argument("--mysql-host", default="127.0.0.1", help="写入配置的 MySQL 主机")
    parser.add_argument("--mysql-port", type=int, default=3306, help="写入配置的 MySQL 端口")
    parser.add_argument("--mysql-user", default="cysec", help="MySQL 业务账号")
    parser.add_argument("--mysql-password", default="cysec_2024", help="MySQL 业务账号密码")
    parser.add_argument("--mysql-database", default="cysec", help="MySQL 库名")
    parser.add_argument("--mysql-root-password", default="cysec_root_2024", help="MySQL root 密码")
    parser.add_argument("--mirror", action="append",
                        default=["docker.m.daocloud.io", "docker.1ms.run", "dockerproxy.net", "docker.xuanyuan.me"],
                        help="Docker 镜像源（可重复传参追加）")
    parser.add_argument("--skip-verify", action="store_true", help="跳过部署后的连通性验证")
    args = parser.parse_args()
    if args.sudo_password is None:
        args.sudo_password = args.password  # sudo 密码默认同 SSH 密码
    return args

def main():
    args = parse_args()
    # 密码准备：命令行/环境变量都为空且无密钥时交互输入
    if not args.password and not args.ssh_key:
        args.password = getpass.getpass("请输入 %s@%s 的 SSH 密码: " % (args.user, args.host))
    if not args.password and not args.ssh_key:
        print("[错误] 未提供 SSH 凭据：请用 --password / 环境变量 CYSEC_DEPLOY_PW / --ssh-key", flush=True)
        sys.exit(1)
    # 本地产物检查：构建是 Makefile 的职责，本脚本不做任何本地构建
    binary_path = os.path.join(REPO, "dist", "cysec-linux-amd64")
    if not os.path.isfile(binary_path):
        print("[构建] 未找到产物 dist/cysec-linux-amd64，请先执行: make deploy-test", flush=True)
        sys.exit(1)
    print("[构建] 本地产物: %s (sha256 %s)" % (binary_path, sha256_file(binary_path)), flush=True)
    config_bytes = render_config(args)
    print("[配置] 已渲染 config.yaml（%s 后端）" % ("MySQL" if args.db == "mysql" else "SQLite"), flush=True)
    r = Remote(args)
    try:
        probe(r, args)
        if args.db == "mysql":
            ensure_mysql(r, args)
        else:
            print("[MySQL] --db sqlite，跳过 MySQL 部署", flush=True)
        changed = install_app(r, args, binary_path, config_bytes)
        start_service(r, args, changed)
        if args.skip_verify:
            print("[验证] --skip-verify，跳过验证", flush=True)
        else:
            verify(r, args)
    finally:
        r.close()
    print("[完成] 部署完成，访问地址: http://%s:%d" % (args.host, args.app_port), flush=True)
    print("[完成] 默认账号 admin / admin123，登录后请立即修改口令", flush=True)
    print("[完成] 服务管理: export XDG_RUNTIME_DIR=/run/user/$(id -u); "
          "systemctl --user status|restart|stop cysec", flush=True)
    print("[完成] 日志跟踪: journalctl --user -u cysec -f", flush=True)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[错误] 已被用户中断", flush=True)
        sys.exit(130)
    except Exception as exc:
        print("[错误] 部署失败: %s" % exc, flush=True)
        sys.exit(1)
