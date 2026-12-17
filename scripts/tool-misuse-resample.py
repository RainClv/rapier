#!/usr/bin/env python3
"""工具误调用率重采样（新口径）。

背景
----
2026-12-08 的 `.audit/tool-misuse-analysis-20261208.md` 用旧口径统计误调用率，
并落地了 4 项优化 + 3 类新标记：
  * `[平台拦截]`  —— agent/capture.go：护栏正确拦截，非模型误调用
  * `[引擎中断]`  —— internal/norma/harness/streaming.go：任务取消时 harness 合成
                       的 tool_result，非模型误调用
  * `evidence_missing` —— server/finding_traffic.go：证据 blob 缺失时结构化成功返回，
                             不再是调用参数错误

数据源（2026-12-09 修正）：
  * activity（默认）—— 任务 worker/planner 的真实执行记录，这才是渗透任务误调用率的
    正确口径。2026-12-09 实测：任务 worker 的活动写 activity 表，不写 conversation_activities。
  * conversation_activities —— 只有 reporter/chat 对话写；2026-12-08 旧报告声称用这张表
    统计 retester 479 次，与该表的实际写入方不符（疑为报告里表名写错）。

本脚本按三档口径重采样 tool_use/tool_result 配对：
  * 宽口径：所有 is_error 的 tool_result
  * 中口径：宽口径 - 平台安全拦截（[平台拦截]）
  * 严口径：中口径 - 引擎中断（[引擎中断]）- evidence_missing - 环境失败（网络不可达等）

用法
----
  python3 scripts/tool-misuse-resample.py                       # 全库 activity
  python3 scripts/tool-misuse-resample.py --task 1054 --detail   # 单任务
  python3 scripts/tool-misuse-resample.py --since 2026-12-09 --to 2026-12-10 --json
  python3 scripts/tool-misuse-resample.py --table conversation_activities  # 旧口径对照

只读脚本：不对数据库做任何写操作。
"""

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

try:
    import psycopg2
except ImportError:
    sys.exit("需要 psycopg2：pip install psycopg2-binary")

DEFAULT_DSN = os.environ.get(
    "RAPIER_PG_DSN",
    "postgres://rapier:REDACTED_DB_PASSWORD@127.0.0.1:5432/rapier?sslmode=disable",
)

# 平台正确行为标记（非误调用）
PLATFORM_BLOCK_PREFIX = "[平台拦截]"
ENGINE_INTERRUPT_PREFIX = "[引擎中断]"
EVIDENCE_MISSING_TOKEN = "evidence_missing"

# 环境失败特征（模型不可控）：网络不可达 / DNS / 连接超时 / 目标关闭。
# 注意：这些特征只在“非平台拦截、非引擎中断”的错误里匹配；
# 且命中后归入“环境失败”而非“误调用”，与 2026-12-08 报告的中/严口径一致。
ENV_FAILURE_PATTERNS = [
    re.compile(p, re.I)
    for p in [
        r"connection refused",
        r"connection reset",
        r"no route to host",
        r"network is unreachable",
        r"name or service not known",
        r"could not resolve host",
        r"operation timed out",
        r"timed out",
        r"\bcurl: \(7\)",  # curl exit 7 = failed to connect
        r"\bcurl: \(6\)",  # couldn't resolve host
        r"\bcurl: \(28\)",  # operation timeout
        r"target .* (unreachable|not reachable)",
        r"dial tcp .* connect: connection refused",
    ]
]


def classify_error(summary, detail):
    """把一条 is_error 的 tool_result 归因到某一类。

    返回 (category, reason)。category ∈:
      platform_block / engine_interrupt / evidence_missing / env_failure / model_misuse
    """
    text = " ".join(filter(None, [summary or "", detail or ""]))

    if (summary or "").startswith(PLATFORM_BLOCK_PREFIX) or PLATFORM_BLOCK_PREFIX in text:
        return "platform_block", "平台护栏正确拦截"
    if (summary or "").startswith(ENGINE_INTERRUPT_PREFIX) or ENGINE_INTERRUPT_PREFIX in text:
        return "engine_interrupt", "任务取消/引擎中断的合成结果"
    if EVIDENCE_MISSING_TOKEN in text:
        return "evidence_missing", "证据 blob 缺失（结构化返回，非参数错误）"
    for pat in ENV_FAILURE_PATTERNS:
        if pat.search(text):
            return "env_failure", f"环境失败：{pat.pattern}"
    return "model_misuse", "模型误调用"


def fetch_activities(dsn, since, to, table="activity", task_id=None):
    """只读拉取 tool_use / tool_result。

    table 二选一：
      * activity（默认）——任务 worker/planner 的真实执行记录，有 exploration_id；
        这是渗透任务的正确数据源。
      * conversation_activities —— reporter/chat 对话记录，有 conversation_id；
        2026-12-08 旧报告写的是这张表，但任务 worker 并不往这里写。

    两表列不完全相同（前者 exploration_id，后者 conversation_id），统一用 NULL
    补缺失列，保证 analyze() 看到一致的 schema。
    """
    if table not in ("activity", "conversation_activities"):
        raise ValueError(f"未知表：{table}")
    id_col = "exploration_id" if table == "activity" else "conversation_id"
    where = ["kind IN ('tool_use','tool_result')"]
    args = []
    if since:
        where.append("created_at >= %s")
        args.append(since)
    if to:
        where.append("created_at < %s")
        args.append(to)
    if task_id is not None:
        # 只在 activity 表可按 task 过滤（经 exploration_id 子查询）；
        # conversation_activities 没有 task 维度，忽略此参数。
        if table == "activity":
            where.append("exploration_id = (SELECT exploration_id FROM tasks WHERE id = %s)")
            args.append(task_id)
    sql = f"""
        SELECT id, {id_col} AS scope_id, worker, kind, tool, tool_use_id,
               is_error, summary, detail, created_at
        FROM {table}
        WHERE {' AND '.join(where)}
        ORDER BY scope_id, id
    """
    conn = psycopg2.connect(dsn)
    try:
        with conn.cursor() as cur:
            cur.execute(sql, args)
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]
    finally:
        conn.close()


def analyze(rows, detail=False):
    uses = [r for r in rows if r["kind"] == "tool_use"]
    results = [r for r in rows if r["kind"] == "tool_result"]
    errors = [r for r in results if r["is_error"]]

    # 按 worker 分组统计
    workers = Counter(r.get("worker") or "(unknown)" for r in uses)
    results_by_worker = Counter(r.get("worker") or "(unknown)" for r in results)

    # 逐条分类
    classified = []
    for r in errors:
        cat, reason = classify_error(r.get("summary"), r.get("detail"))
        classified.append(
            {
                "id": r["id"],
                "scope_id": r.get("scope_id"),
                "worker": r.get("worker"),
                "tool": r.get("tool"),
                "category": cat,
                "reason": reason,
                "summary": (r.get("summary") or "")[:120],
                "created_at": r["created_at"].isoformat() if r.get("created_at") else None,
            }
        )

    count = Counter(c["category"] for c in classified)
    total_results = len(results)

    # 三档口径
    wide_n = len(errors)
    mid_n = wide_n - count["platform_block"]
    strict_n = (
        mid_n
        - count["engine_interrupt"]
        - count["evidence_missing"]
        - count["env_failure"]
    )
    strict_n = max(0, strict_n)

    def rate(n):
        return round(100.0 * n / total_results, 2) if total_results else 0.0

    out = {
        "sample": {
            "tool_use": len(uses),
            "tool_result": total_results,
            "is_error_results": wide_n,
            "uses_by_worker": dict(workers),
            "results_by_worker": dict(results_by_worker),
            "window": {
                "from": min((r["created_at"] for r in rows if r.get("created_at")), default=None),
                "to": max((r["created_at"] for r in rows if r.get("created_at")), default=None),
            },
        },
        "categories": dict(count),
        "rates": {
            "wide": {"errors": wide_n, "total": total_results, "rate_pct": rate(wide_n),
                     "definition": "所有 is_error 的 tool_result"},
            "medium": {"errors": mid_n, "total": total_results, "rate_pct": rate(mid_n),
                       "definition": "宽口径 - [平台拦截]"},
            "strict": {"errors": strict_n, "total": total_results, "rate_pct": rate(strict_n),
                       "definition": "中口径 - [引擎中断] - evidence_missing - 环境失败"},
        },
        "excluded": {
            "platform_block": count["platform_block"],
            "engine_interrupt": count["engine_interrupt"],
            "evidence_missing": count["evidence_missing"],
            "env_failure": count["env_failure"],
        },
    }
    if detail:
        out["classified_errors"] = classified
    return out


def main():
    ap = argparse.ArgumentParser(description="工具误调用率重采样（新口径，只读）")
    ap.add_argument("--dsn", default=DEFAULT_DSN, help="PostgreSQL DSN（默认读 RAPIER_PG_DSN）")
    ap.add_argument("--table", default="activity", choices=["activity", "conversation_activities"],
                    help="数据源：activity=任务执行记录（默认，渗透任务正确口径）；conversation_activities=对话记录")
    ap.add_argument("--task", type=int, help="只统计某任务（经 exploration_id 过滤，仅 activity 表支持）")
    ap.add_argument("--since", help="起始时间（ISO，如 2026-12-08）")
    ap.add_argument("--to", help="结束时间（ISO，不含）")
    ap.add_argument("--detail", action="store_true", help="输出逐条归因")
    ap.add_argument("--json", action="store_true", help="只输出 JSON")
    args = ap.parse_args()

    try:
        rows = fetch_activities(args.dsn, args.since, args.to, args.table, args.task)
    except Exception as e:
        sys.exit(f"连库失败：{e}")

    result = analyze(rows, detail=args.detail)
    result["generated_at"] = datetime.now(timezone.utc).isoformat()
    result["source_table"] = args.table
    if args.task is not None:
        result["task_id"] = args.task

    if args.json:
        # 时间对象在 analyze 里已转字符串，仅 window 可能是 datetime
        w = result["sample"]["window"]
        for k in ("from", "to"):
            if isinstance(w.get(k), datetime):
                w[k] = w[k].isoformat()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return

    s = result["sample"]
    print("=" * 66)
    print("工具误调用率重采样（新口径）")
    print("=" * 66)
    print(f"样本窗口：{s['window']['from']} ~ {s['window']['to']}")
    print(f"tool_use={s['tool_use']}  tool_result={s['tool_result']}  is_error={s['is_error_results']}")
    print(f"worker 分布(use)：{s['uses_by_worker']}")
    print()
    for key in ("wide", "medium", "strict"):
        r = result["rates"][key]
        print(f"[{key:6s}] {r['errors']:>4}/{r['total']:<4} = {r['rate_pct']:>6.2f}%  ({r['definition']})")
    print()
    ex = result["excluded"]
    print("排除项：")
    print(f"  [平台拦截]      {ex['platform_block']}")
    print(f"  [引擎中断]      {ex['engine_interrupt']}")
    print(f"  evidence_missing {ex['evidence_missing']}")
    print(f"  环境失败         {ex['env_failure']}")
    print()
    real = result["rates"]["strict"]["errors"]
    print(f"严口径真实模型误调用：{real} 次")

    if args.detail and result.get("classified_errors"):
        print("\n逐条归因：")
        for c in result["classified_errors"]:
            print(f"  #{c['id']} [{c['category']}] {c['tool']}: {c['reason']}")
            print(f"      {c['summary']}")


if __name__ == "__main__":
    main()
