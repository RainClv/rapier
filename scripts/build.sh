#!/usr/bin/env bash
# RAPIER cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./scripts/build.sh --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   RAPIER_TARGET_OS=linux             One target OS in single-target mode.
#   RAPIER_TARGET_ARCH=amd64           One target arch in single-target mode.
#   RAPIER_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   RAPIER_BUILD_VERSION=V2.0.2        Version embedded in the binary and archive name.
#   RAPIER_OUTPUT=/path/to/rapier       Explicit binary path in single-target mode.
#   RAPIER_OUTPUT_DIR=dist             Directory for default binary paths.
#   RAPIER_PACKAGE=1                   Create a zip archive for each target.
#   RAPIER_PACKAGE_DIR=dist            Directory for release archives.
#   RAPIER_COMPRESS=off                UPX mode: off, auto, or required.
#   RAPIER_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   RAPIER_SKIP_FRONTEND=1             Reuse pkg/server/webui/dist (for CI artifact builds).
#   RAPIER_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   RAPIER_GOSUMDB=sum.golang.org      Go checksum database.
set -euo pipefail

cd "$(cd "$(dirname "$0")/.." && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
用法：
  ./scripts/build.sh                         编译当前系统当前架构
  ./scripts/build.sh --target linux/amd64   编译一个指定目标
  ./scripts/build.sh --release               编译并打包全部支持的目标

选项：
  --release              构建 linux/{amd64,arm64}、darwin/{amd64,arm64}、windows/amd64 并生成 zip
  --target OS/ARCH       设置单个目标，例如 windows/amd64
  --upx                  强制使用 UPX 压缩二进制（可能影响部分 Linux 环境兼容性）
  --no-compress          不使用 UPX，仅使用 Go linker 裁剪并压缩 zip
  --help                 显示帮助

多目标列表可通过 RAPIER_TARGETS 覆盖，例如：
  RAPIER_TARGETS=linux/amd64,windows/amd64 ./scripts/build.sh --release
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
RAPIER_RELEASE="${RAPIER_RELEASE:-0}"
RAPIER_COMPRESS="${RAPIER_COMPRESS:-off}"
RAPIER_PACKAGE="${RAPIER_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      RAPIER_RELEASE=1
      RAPIER_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target 需要 OS/ARCH 参数"
      target_arg="$2"
      case "$target_arg" in
        */*)
          RAPIER_TARGET_OS="${target_arg%%/*}"
          RAPIER_TARGET_ARCH="${target_arg##*/}"
          RAPIER_TARGETS="$target_arg"
          ;;
        *) die "目标必须是 OS/ARCH，例如 linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      RAPIER_COMPRESS=0
      shift
      ;;
    --upx)
      RAPIER_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "未知参数：$1（使用 --help 查看用法）" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "未检测到 Go（项目需要 Go 1.26 或更高版本）"

RAPIER_GOSUMDB="${RAPIER_GOSUMDB:-sum.golang.org}"
if [ -z "${RAPIER_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    RAPIER_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    RAPIER_BUILD_VERSION="dev"
  fi
fi
# Release tags are commonly passed as V2.0.2; keep the binary version consistent.
RAPIER_BUILD_VERSION="${RAPIER_BUILD_VERSION#v}"
RAPIER_OUTPUT_DIR="${RAPIER_OUTPUT_DIR:-dist}"
RAPIER_PACKAGE_DIR="${RAPIER_PACKAGE_DIR:-$RAPIER_OUTPUT_DIR}"
RAPIER_UPX_ARGS="${RAPIER_UPX_ARGS:---best --lzma}"

if [ "${RAPIER_RELEASE}" = "1" ]; then
  RAPIER_TARGETS="${RAPIER_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  RAPIER_TARGET_OS="${RAPIER_TARGET_OS:-$(GOSUMDB="$RAPIER_GOSUMDB" go env GOOS)}"
  RAPIER_TARGET_ARCH="${RAPIER_TARGET_ARCH:-$(GOSUMDB="$RAPIER_GOSUMDB" go env GOARCH)}"
  RAPIER_TARGETS="${RAPIER_TARGETS:-${RAPIER_TARGET_OS}/${RAPIER_TARGET_ARCH}}"
fi

if [ "${RAPIER_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d pkg/server/webui/dist ] || die "RAPIER_SKIP_FRONTEND=1 但 pkg/server/webui/dist 不存在"
else
  command -v npm >/dev/null 2>&1 || die "未检测到 npm（前端静态构建需要 Node.js/npm）"
  command -v rsync >/dev/null 2>&1 || die "未检测到 rsync"
  info "构建前端静态资源"
  if [ "${RAPIER_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci)
  fi
  (cd web && npm run build:static)
  info "同步前端资源到 pkg/server/webui/dist"
  mkdir -p pkg/server/webui/dist
  rsync -a --delete web/out/ pkg/server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$RAPIER_COMPRESS" in
    0|off|false|none)
      info "跳过 UPX：$binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "RAPIER_COMPRESS 必须是 off、auto 或 required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$RAPIER_COMPRESS" = "required" ]; then
      die "RAPIER_COMPRESS=required 但未检测到 upx"
    fi
    warn "未检测到 upx，保留 linker 压缩结果：$binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$RAPIER_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$RAPIER_COMPRESS" = "required" ]; then
      die "UPX 压缩失败：$binary"
    fi
    warn "UPX 不支持该目标格式，保留未压缩二进制：$binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX 压缩完成：$binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="rapier-${RAPIER_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${RAPIER_PACKAGE_DIR}/${package_name}"
  archive="${RAPIER_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "打包需要 zip"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  # 守护启动脚本是正式入口：页面上的一键更新要靠它在进程退出后重新拉起，
  # 直接跑 rapier 本体的话更新完就再也起不来了。按目标系统只带对应的那一份。
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$RAPIER_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release 压缩包：$archive"
}

# sync_skills_to copies ./skills next to a single-target binary so that its
# runtime skillDir (which defaults to the executable's directory) is populated.
# Without it, a plain ./scripts/build.sh output has no skills and the UI's skill list is
# empty unless RAPIER_SKILL_DIR is set by hand.
sync_skills_to() {
	dest="$1/skills"
	mkdir -p "$dest"
	if command -v rsync >/dev/null 2>&1; then
		rsync -a --delete skills/ "$dest/"
	else
		cp -R skills/. "$dest/"
	fi
	ok "同步技能目录：$dest"
}

# sync_launcher_to puts the supervised launcher next to the binary. Single-target
# builds used to sync only skills/, leaving the output directory with a bare
# executable: on SIGTERM that process is simply gone — no backoff restart, no
# exit-code-75 update restart, and no SIGTERM forwarding for a graceful shutdown
# of in-flight tasks. The alternative (running start.sh from the repo root) is
# worse: it resolves ./rapier to the root copy, so keyDir differs and jwt.key /
# rapier_secret.key split from the deployed ones.
sync_launcher_to() {
	dir="$1"
	goos="$2"
	if [ "$goos" = "windows" ]; then
		[ -f start.bat ] || return 0
		cp start.bat "$dir/"
		ok "同步守护脚本：$dir/start.bat"
	else
		[ -f start.sh ] || return 0
		cp start.sh "$dir/"
		chmod +x "$dir/start.sh"
		ok "同步守护脚本：$dir/start.sh"
	fi
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "无效目标：$target（必须是 OS/ARCH）" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "不支持的系统：$goos（支持 linux、darwin、windows）" ;;
  esac

  binary_name="rapier"
  [ "$goos" = "windows" ] && binary_name="rapier.exe"
  if [ -n "${RAPIER_OUTPUT:-}" ] && [ "$RAPIER_RELEASE" != "1" ]; then
    output="$RAPIER_OUTPUT"
  else
    output="${RAPIER_OUTPUT_DIR}/rapier-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "编译 ${goos}/${goarch}，版本 ${RAPIER_BUILD_VERSION}"
  GOSUMDB="$RAPIER_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags embedui \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${RAPIER_BUILD_VERSION}" \
    -o "$output" \
    ./cmd/rapier

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  # Dockerfile 的 COPY 路径是 dist/<arch>/rapier，和上面的发布目录
  # dist/rapier-<os>-<arch>/rapier 不同。本地单目标构建时再放一份到 Docker
  # 上下文路径，避免按 Dockerfile 注释操作却 COPY 不到文件。
  if [ "$goos" = "linux" ] && [ "$RAPIER_PACKAGE" != "1" ] && [ -z "${RAPIER_OUTPUT:-}" ]; then
    docker_dir="${RAPIER_OUTPUT_DIR}/${goarch}"
    mkdir -p "$docker_dir"
    cp -f "$output" "$docker_dir/${binary_name}"
    ok "Docker 上下文二进制：$docker_dir/${binary_name}"
  fi
  if [ "$RAPIER_PACKAGE" = "1" ]; then
    package_binary "$output" "$goos" "$goarch"
  else
    # 单目标构建不走打包流程，但运行时 skillDir 默认解析到二进制同级目录，
    # 缺 skills/ 会让系统页「技能」与 Agent 编辑器的技能选项全空（只能靠
    # RAPIER_SKILL_DIR 手动指路）。补一份，与 --release 产出的目录结构同构。
    # 守护脚本同理：缺了它，进程被信号带走就再也回不来（见 sync_launcher_to）。
    if [ -d skills ]; then
      sync_skills_to "$(dirname "$output")"
    fi
    sync_launcher_to "$(dirname "$output")" "$goos"
  fi
  ok "编译完成：$output"
  # 只保留最近 N 个编译版本（默认 3）；RAPIER_KEEP_BUILDS 可覆盖。
  if [ -x "./scripts/prune-backups.sh" ]; then
    ./scripts/prune-backups.sh || true
  fi
}

write_checksums() {
  [ "$RAPIER_PACKAGE" = "1" ] || return 0
  checksum_file="$RAPIER_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$RAPIER_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$RAPIER_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "未检测到 sha256sum 或 shasum，跳过 SHA256SUMS"
    return 0
  fi
  ok "校验文件：$checksum_file"
}

mkdir -p "$RAPIER_OUTPUT_DIR"
if [ "$RAPIER_PACKAGE" = "1" ]; then mkdir -p "$RAPIER_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$RAPIER_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "RAPIER_TARGETS 不能为空"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$RAPIER_PACKAGE" = "1" ]; then
  write_checksums
  info "Release 包已生成于：$RAPIER_PACKAGE_DIR"
fi
