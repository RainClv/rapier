"use client";

import type { ReactNode } from "react";

import { AlertTriangleIcon, InboxIcon, Loader2Icon, RefreshCwIcon, SearchXIcon, WifiOffIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

/**
 * AsyncState —— 数据面板的五态契约。
 *
 * 设计上要解决的真实问题：全站十几个面板在 catch 里静默 setState([])，用户看到 0 或空白，
 * 分不清「确实没有数据」「筛选太严」「接口挂了」「读的是缓存」。这里把五种状态变成显式分支。
 *
 * 五态：
 * 1. loading        首屏骨架屏（与真实结构等高，不抖动）
 * 2. empty          初次为空：解释原因 + 下一步动作
 * 3. filteredEmpty  筛选后为空：明示已应用条件 + 一键清除
 * 4. stale          读到的是缓存/最近成功值：标注时间 + 重试
 * 5. error          请求失败：就近给出原因、请求上下文与重试
 */
export type AsyncStateKind = "loading" | "empty" | "filteredEmpty" | "stale" | "error";

export function AsyncState({
  kind,
  title,
  description,
  action,
  error,
  request,
  staleAt,
  className,
  compact = false,
}: {
  kind: AsyncStateKind;
  title?: ReactNode;
  description?: ReactNode;
  /** 主行动按钮（重试 / 清除筛选 / 配置代理…）。 */
  action?: ReactNode;
  /** kind=error：原始错误信息，等宽显示。 */
  error?: string;
  /** kind=error：请求上下文，如 `GET /api/findings`。 */
  request?: string;
  /** kind=stale：最近一次成功读取的时间描述，如「12s 前」。 */
  staleAt?: string;
  className?: string;
  /** 嵌在卡片里的小尺寸版本。 */
  compact?: boolean;
}) {
  if (kind === "loading") {
    return (
      <div className={cn("flex min-h-0 flex-1 flex-col gap-2 p-1", className)}>
        <Skeleton className="h-8 w-1/3" />
        <Skeleton className="h-8 w-full" />
        <Skeleton className="h-8 w-5/6" />
        <Skeleton className="h-8 w-full" />
      </div>
    );
  }

  const preset = statePreset(kind, { title, description, error, request, staleAt });

  return (
    <Empty
      className={cn(
        // 空态不再撑满整屏：给内容高度上限，避免「一大块空框」。
        compact ? "min-h-0 flex-none gap-2 py-6" : "min-h-0 flex-none gap-3 py-10",
        "mx-auto max-w-lg rounded-lg border border-dashed",
        className,
      )}
    >
      <EmptyHeader className="max-w-md">
        <EmptyMedia variant="icon" className={cn("mb-1", preset.mediaClass)}>
          {preset.icon}
        </EmptyMedia>
        <EmptyTitle className="text-sm">{preset.title}</EmptyTitle>
        {preset.description ? (
          <EmptyDescription className="text-xs leading-relaxed">{preset.description}</EmptyDescription>
        ) : null}
      </EmptyHeader>
      {request || error || staleAt ? (
        <div className="text-muted-foreground/80 w-full max-w-md space-y-1 text-left font-mono text-[12px] leading-relaxed">
          {staleAt ? <div>最近成功读取 · {staleAt}</div> : null}
          {request ? <div>{request}</div> : null}
          {error ? <div className="text-destructive/90 break-all">{error}</div> : null}
        </div>
      ) : null}
      {action ? <EmptyContent className="max-w-md flex-row justify-center gap-2">{action}</EmptyContent> : null}
    </Empty>
  );
}

function statePreset(
  kind: AsyncStateKind,
  input: { title?: ReactNode; description?: ReactNode; error?: string; request?: string; staleAt?: string },
): { icon: ReactNode; title: ReactNode; description: ReactNode; mediaClass?: string } {
  switch (kind) {
    case "filteredEmpty":
      return {
        icon: <SearchXIcon />,
        title: input.title ?? "当前筛选没有匹配结果",
        description: input.description ?? "条件比数据更严，清除筛选即可回到全量。",
      };
    case "stale":
      return {
        icon: <RefreshCwIcon />,
        title: input.title ?? "显示的是最近一次成功读取的数据",
        description: input.description ?? "本次刷新失败，界面保留上次结果并可重试，未提交的修改不会丢。",
        mediaClass: "text-tone-amber",
      };
    case "error":
      return {
        icon: <WifiOffIcon />,
        title: input.title ?? "数据加载失败",
        description: input.description ?? "这既不是空数据也不是筛选结果，是请求本身失败了。",
        mediaClass: "text-destructive",
      };
    case "empty":
    default:
      return {
        icon: <InboxIcon />,
        title: input.title ?? "暂无数据",
        description: input.description,
      };
  }
}

/** 数据面板的就地重试按钮，供 AsyncState 的 action 使用。 */
export function RetryButton({ onClick, busy }: { onClick: () => void; busy?: boolean }) {
  return (
    <Button size="sm" variant="outline" className="h-8 text-xs" onClick={onClick} disabled={busy}>
      {busy ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
      重试
    </Button>
  );
}

/** 轻量错误条：用于表格上方这类不宜整块替换的区域。 */
export function InlineError({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="border-destructive/30 bg-destructive/5 text-destructive flex items-center gap-2 rounded-md border px-3 py-1.5 text-xs">
      <AlertTriangleIcon className="size-3.5 shrink-0" />
      <span className="min-w-0 flex-1 truncate">{message}</span>
      {onRetry ? (
        <button type="button" className="shrink-0 underline underline-offset-2" onClick={onRetry}>
          重试
        </button>
      ) : null}
    </div>
  );
}
