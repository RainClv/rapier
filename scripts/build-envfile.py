#!/usr/bin/env python3
"""从 .env 生成 RAPIER 运行环境变量文件（0600）。

用法：python3 scripts/build-envfile.py <root> <out>

只白名单运行必需项与本地靶场开关，避免把 .env 里的 compose 专用键
（RAPIER_TAG / RAPIER_LLM_* 等）带进本地二进制。
"""
import os
import sys
import urllib.parse


def main():
    if len(sys.argv) != 3:
        sys.exit("用法: build-envfile.py <root> <out>")
    root, out = sys.argv[1], sys.argv[2]

    env = {}
    with open(os.path.join(root, ".env"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                env[k] = v.strip().strip('"').strip("'")

    dsn = "postgres://%s:%s@127.0.0.1:5432/%s?sslmode=disable" % (
        urllib.parse.quote(env.get("POSTGRES_USER", "postgres")),
        urllib.parse.quote(env.get("POSTGRES_PASSWORD", "")),
        urllib.parse.quote(env.get("POSTGRES_DB", "rapier")),
    )

    def q(s):
        return "'" + s.replace("'", "'\\''") + "'"

    with open(out, "w", encoding="utf-8") as f:
        f.write("RAPIER_PG_DSN=%s\n" % q(dsn))
        f.write("RAPIER_SKILL_DIR=%s\n" % q(os.path.join(root, "skills")))
        f.write("RAPIER_KNOWLEDGE_DIR=%s\n" % q(os.path.join(root, "knowledge")))
        # 本地目标放行只有一个全局开关 RAPIER_ALLOW_LOCAL（同时驱动 agent 工具
        # 与服务端出站）。新开关优先；存量 .env 若只设了旧的两个别名，则取其或值
        # 写入新开关，保证升级平滑。生成的 rapier.env 里只出现这一个开关。
        allow_local = env.get("RAPIER_ALLOW_LOCAL")
        if not allow_local:
            legacy = [env.get(k, "") for k in ("RAPIER_EGRESS_ALLOW_LOCAL", "RAPIER_ALLOW_LOCAL_TARGETS")]
            allow_local = "1" if any(v.strip().lower() in ("1", "true") for v in legacy) else ""
        if allow_local:
            f.write("RAPIER_ALLOW_LOCAL=%s\n" % q(allow_local))
        # LLM 超时护栏：.env 显式设置时才注入，没设则服务用代码默认值。
        # 之前这两个键在 .env.example 里有、build-envfile 却没白名单注入，
        # 导致 .env 里改了对服务不生效（SSE 空闲超时一直是默认 180s）。
        for k in ("RAPIER_LLM_IDLE_TIMEOUT", "RAPIER_LLM_CALL_TIMEOUT"):
            v = env.get(k, "").strip()
            if v:
                f.write("%s=%s\n" % (k, q(v)))
    os.chmod(out, 0o600)


if __name__ == "__main__":
    main()
