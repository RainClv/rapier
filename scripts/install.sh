#!/usr/bin/env bash
# RAPIER 安装脚本：① 全部 Docker  ② 本地编译运行
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

# ── docker 环境检测 / 自动安装 ───────────────────
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "已检测到 docker 与 docker compose"; return
  fi
  warn "未检测到 docker / docker compose"
  case "$(uname -s)" in
    Linux)
      if [ "$(ask '自动安装 Docker? (y/n)' y)" = y ]; then
        curl -fsSL https://get.docker.com | sh
        sudo usermod -aG docker "$USER" || true
        ok "Docker 安装完成（用户组变更需重新登录后免 sudo）"
      else
        die "请自行安装 docker 后重试"
      fi ;;
    Darwin) die "macOS 请安装 Docker Desktop：https://www.docker.com/products/docker-desktop/" ;;
    *)      die "请自行安装 docker 后重试" ;;
  esac
}

# ── ① 全部 Docker ───────────────────────────────
install_docker(){
  ensure_docker
  if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null || true
    local pw key
    pw="$(ask 'Postgres 密码（回车随机生成）' "$(rand)")"
    key="$(ask 'ANTHROPIC_API_KEY（可留空，后续在 UI 配）' '')"
    # 用 Python 写 .env：sed 替换表达式里 | / & \ 都是元字符，强口令常含这些，
    # 直接拼进 sed 会注入额外命令段或把口令替换成整行匹配内容。
    python3 - "$pw" "$key" <<'PY'
import sys
pw, key = sys.argv[1], sys.argv[2]
p = ".env"
lines = open(p, encoding="utf-8").read().splitlines()
out = []
for ln in lines:
    if ln.startswith("POSTGRES_PASSWORD="):
        out.append("POSTGRES_PASSWORD=" + pw)
    elif ln.startswith("ANTHROPIC_API_KEY="):
        out.append("ANTHROPIC_API_KEY=" + key)
    else:
        out.append(ln)
open(p, "w", encoding="utf-8").write("\n".join(out) + "\n")
PY
    ok "已生成 .env（POSTGRES_PASSWORD 已设置）"
  else
    info "沿用已存在的 .env"
  fi
  info "拉取镜像并启动…"
  docker compose pull || true
  docker compose up -d
  ok "启动完成 → http://localhost:8091"
  info "查看日志：docker compose logs -f rapier"
}

# ── ② 本地编译运行 ──────────────────────────────
install_local(){
  echo "数据库安装方式："
  echo "  1) 连接已有 PostgreSQL"
  echo "  2) 用 Docker 起一个 PostgreSQL（需要 docker）"
  case "$(ask '选择' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask 'Postgres 密码（回车随机）' "$(rand)")"
      docker run -d --name rapier-pg -p 127.0.0.1:5432:5432 \
        -e POSTGRES_USER=rapier -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=rapier \
        -v rapier-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=rapier DB_PASS="$pw" DB_NAME=rapier DB_SSL=disable ;;
    *)
      DB_HOST="$(ask '数据库地址' 127.0.0.1)"
      DB_PORT="$(ask '端口' 5432)"
      DB_USER="$(ask '账号' rapier)"
      DB_PASS="$(ask '密码' '')"
      DB_NAME="$(ask '数据库名' rapier)"
      DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
  esac

  # 生成 config.json：用 Python json.dump，避免口令/账号含 " 或 $ 时
  # 破坏 JSON 结构（无引号 heredoc 会做变量与命令替换）。
  python3 - "$DB_HOST" "$DB_PORT" "$DB_USER" "$DB_PASS" "$DB_NAME" "$DB_SSL" <<'PY'
import json, sys
host, port, user, password, dbname, sslmode = sys.argv[1:7]
data = {"database": {
    "host": host, "port": int(port), "user": user,
    "password": password, "dbname": dbname, "sslmode": sslmode,
}}
with open("config.json", "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
    f.write("\n")
PY
  ok "已生成 config.json"

  # go 环境检查
  command -v go >/dev/null 2>&1 || die "未检测到 Go，请先安装 Go（>=1.26）：https://go.dev/dl/"
  ok "Go: $(go version)"

  # 内嵌前端需要 node 出静态产物
  if command -v npm >/dev/null 2>&1; then
    info "构建前端静态产物…"
    ( cd web && npm ci && npm run build:static )
    rm -rf pkg/server/webui/dist && cp -r web/out pkg/server/webui/dist
    info "编译内嵌单二进制…"
    RAPIER_BUILD_VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
    RAPIER_BUILD_VERSION="${RAPIER_BUILD_VERSION#v}"
    CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "-X main.version=${RAPIER_BUILD_VERSION}" -o rapier ./cmd/rapier
  else
    warn "未检测到 npm：将编译**不内嵌前端**的后端（前端需另跑 npm run dev）"
    RAPIER_BUILD_VERSION="${RAPIER_BUILD_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
    RAPIER_BUILD_VERSION="${RAPIER_BUILD_VERSION#v}"
    CGO_ENABLED=0 go build -ldflags "-X main.version=${RAPIER_BUILD_VERSION}" -o rapier ./cmd/rapier
  fi
  ok "编译完成 → ./rapier"

  info "启动…（Ctrl-C 退出）"
  ./rapier
}

echo "=============================="
echo "  RAPIER 安装"
echo "  1) 全部 Docker 安装"
echo "  2) 本地运行（go 编译）"
echo "=============================="
case "$(ask '选择' 1)" in
  1) install_docker ;;
  2) install_local ;;
  *) die "无效选择" ;;
esac
