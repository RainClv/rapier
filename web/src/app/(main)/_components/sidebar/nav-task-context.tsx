"use client";

import Link from "next/link";

import { useSidebar } from "@/components/ui/sidebar";
import { statusMeta, type Tone } from "@/lib/status";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

/**
 * 侧栏「当前任务」上下文卡。
 *
 * 渗透是任务制工作：切到流量/漏洞页时，界面上必须能回答「这批数据属于哪个任务」。
 * 这里只读不写——不放暂停/继续按钮，避免在导航区误触改变引擎状态；
 * 整卡是一个链接，点进任务详情做操作。
 */

const TERMINAL = new Set(["done", "failed", "timeout"]);

const DOT: Record<Tone, string> = {
  neutral: "bg-muted-foreground/50",
  blue: "bg-blue-500",
  green: "bg-emerald-500",
  amber: "bg-amber-500",
  red: "bg-red-500",
  rose: "bg-rose-500",
  violet: "bg-violet-500",
  slate: "bg-slate-400",
};

const SEVERITIES = [
  ["critical", "严重", "rose"],
  ["high", "高危", "red"],
  ["medium", "中危", "amber"],
  ["low", "低危", "slate"],
] as const;

/** 侧栏 202px 内放不下「严重/高危/中危/低危」四组全称，压成单字；全称留给 title。 */
const SHORT_LABEL = { critical: "严重", high: "高", medium: "中", low: "低" } as const;

function relativeTime(unix?: number): string {
  if (!unix) return "";
  const diff = Math.floor(Date.now() / 1000) - unix;
  if (diff < 60) return "刚刚";
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return `${Math.floor(diff / 86400)} 天前`;
}

export function NavTaskContext({ task }: { readonly task: Task | null }) {
  const { state, isMobile } = useSidebar();
  // 图标态只有 3rem 宽，塞不下两行文字；展开后才有意义。
  if (state === "collapsed" && !isMobile) return null;

  if (!task) {
    return (
      <Link
        href="/function/tasks"
        className="flex items-center gap-2 rounded-lg border border-sidebar-border/70 border-dashed px-2.5 py-2 text-[12px] text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground"
      >
        <span className="size-1.5 shrink-0 rounded-full bg-muted-foreground/40" />
        没有进行中的任务
        <span className="ml-auto text-[12px] text-primary">任务 →</span>
      </Link>
    );
  }

  // engine_mode 比 status 细（探索中/停滞/空闲），但终态以 status 为准——
  // 任务已完成后引擎回到 idle，这时候显示「空闲」会让人以为还能继续跑。
  const meta =
    TERMINAL.has(task.status) || !task.engine_mode
      ? statusMeta("task", task.status)
      : statusMeta("engine", task.engine_mode);

  const findingCounts = task.findings;
  const active = SEVERITIES.filter(([key]) => (findingCounts?.[key] ?? 0) > 0);
  const title = task.name?.trim() || task.description?.trim() || "未命名任务";
  const goals = task.goals_total ?? 0;
  const lastSeen = relativeTime(task.last_activity_unix);

  return (
    <Link
      href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
      className="group/task block rounded-lg border border-sidebar-border/70 bg-sidebar-accent/40 px-2.5 py-2 transition-colors hover:border-primary/45 hover:bg-sidebar-accent/70"
      title={title}
    >
      <div className="flex items-center gap-1.5">
        <span
          className={cn(
            "size-1.5 shrink-0 rounded-full",
            DOT[meta.tone],
            meta.tone === "blue" && "shadow-[0_0_6px] shadow-blue-500/70",
          )}
        />
        <span className="truncate font-medium text-[12px] text-foreground/85">{meta.label}</span>
        {lastSeen && <span className="shrink-0 text-[12px] text-muted-foreground tabular-nums">· {lastSeen}</span>}
        {/* 目标进度放状态行：它属于「任务进度」，与漏洞计数不是同一维度；
            留在底行会把四档严重度挤到裁切。 */}
        {goals > 0 && (
          <span className="ml-auto shrink-0 text-[12px] text-muted-foreground tabular-nums">
            目标 {task.goals_met ?? 0}/{goals}
          </span>
        )}
      </div>

      <div className="mt-1 truncate font-medium text-[13px] text-foreground leading-snug">{title}</div>

      <div className="mt-1.5 flex items-center gap-1.5 overflow-hidden text-[12px] text-muted-foreground tabular-nums">
        {active.length > 0 ? (
          // 四档全称（严重/高危/中危/低危）在 202px 内放不下四组，标签压成单字，
          // 语义靠色点 + 悬停 title 补全。实测最坏情况（目标三位数 + 四档三位数）
          // 底行 169px / 202px，留 33px 余量。
          active.map(([key, label, tone]) => (
            <span key={key} className="flex shrink-0 items-center gap-1" title={`${label} ${findingCounts?.[key]}`}>
              <span
                className={cn("size-1.5 rounded-full ring-1 ring-black/10 ring-inset dark:ring-white/15", DOT[tone])}
              />
              <span>{SHORT_LABEL[key]}</span>
              <span className="font-medium text-foreground/80">{findingCounts?.[key]}</span>
            </span>
          ))
        ) : (
          <span>暂无漏洞</span>
        )}
      </div>
    </Link>
  );
}
