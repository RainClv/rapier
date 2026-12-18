#!/usr/bin/env bash
# 保留最近 N 个编译版本：当前 rapier + 最近 N-1 个 rapier.bak.*，其余删除。
# 幂等，可重复运行；macOS bash 3.2 兼容（不用 mapfile / 关联数组）。
#   RAPIER_KEEP_BUILDS=3 scripts/prune-backups.sh   默认保留 3 个版本
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEEP="${RAPIER_KEEP_BUILDS:-3}"
case "$KEEP" in ''|*[!0-9]*) KEEP=3 ;; esac
[ "$KEEP" -ge 1 ] || KEEP=3

cd "$ROOT" || exit 1
keep_bak=$((KEEP - 1))

count=0
removed=0
while IFS=$'\t' read -r _mtime name; do
  [ -n "$name" ] || continue
  count=$((count + 1))
  if [ "$count" -gt "$keep_bak" ]; then
    if rm -f "$name"; then
      echo "[prune] 删除旧备份: $name"
      removed=$((removed + 1))
    fi
  fi
done < <(
  for f in rapier.bak.*; do
    [ -f "$f" ] || continue
    m="$(stat -f '%m' "$f" 2>/dev/null || stat -c '%Y' "$f" 2>/dev/null)"
    [ -n "$m" ] && printf '%s\t%s\n' "$m" "$f"
  done | sort -rn
)

kept_bak=$count
[ "$kept_bak" -gt "$keep_bak" ] && kept_bak="$keep_bak"
echo "[prune] 保留 $((kept_bak + 1)) 个版本（当前 rapier + $kept_bak 个备份），删除 $removed 个"
