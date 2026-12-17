# syntax=docker/dockerfile:1
#
# 运行镜像（不在镜像里编译）：只装常用工具，放入**预编译好的 Linux 单二进制**。
# 二进制由 CI 的 binaries job 交叉编译（纯 Go、无 QEMU），按目标架构放在
# 构建上下文的 dist/<TARGETARCH>/rapier。这样多架构构建时 arm64 只需模拟 apt 层，
# 不再模拟 Next/Go 编译，速度快得多。
#
# 本地手动构建镜像时，先自行准备二进制：
#   cd web && npm run build:static && cd ..
#   cp -r web/out pkg/server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/rapier ./cmd/rapier
#   docker build -t rapier:local .
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# 常用工具：ripgrep / curl / vim，加一批 recon 常备件（按需增删）。
# Node 从 NodeSource 装 22.x（与 release CI 一致）：bookworm 自带 apt nodejs 是 18，Playwright 要求 >=20。
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# 预装 Playwright MCP 与 CLI（全局），运行时不再 npx 联网下载。
# @playwright/mcp：browser MCP 直接 `npx @playwright/mcp`（已全局装好，无需 -y/@latest）。
# @playwright/cli：提供 playwright-cli，装完顺带 --help 验证可执行。
# 再装 playwright（提供浏览器管理），装完用 --with-deps 预置 chromium 及其系统依赖，
# 这样容器内 MCP/CLI 首次启动即可用，不再联网下载浏览器。
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# 预编译好的对应架构二进制（dist/amd64/rapier 或 dist/arm64/rapier）
COPY dist/${TARGETARCH}/rapier /app/rapier
# 守护启动脚本：进程退出后按退出码决定是否重新拉起，页面一键更新靠它完成换装。
# 它同时负责把 SIGTERM 转发给 rapier —— docker stop 只把信号发给 PID 1，
# 不转发的话 rapier 收不到、做不了优雅关闭，10 秒后被 SIGKILL 硬杀。
COPY start.sh /app/start.sh
RUN chmod +x /app/rapier /app/start.sh
COPY skills/ /app/skills/
# data/ 持久化点：本地 SQLite 流量库、JWT/加密密钥与各运行态文件；
# 主业务库是外部 PostgreSQL（由 RAPIER_PG_DSN 指定），不在该卷内。
VOLUME ["/app/data"]
EXPOSE 8091 8099
# 以非 root 运行：网络服务与渗透工具不该在容器内持有 root。/app/data 交给
# 该用户属主，保证运行时能写密钥与流量库（密钥仍由程序自身 0600 落盘）。
RUN useradd --create-home --uid 10001 rapier \
    && mkdir -p /app/data \
    && chown -R rapier:rapier /app/data \
    && chown rapier:rapier /app
USER rapier
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8091", "-proxy", ":8099"]
