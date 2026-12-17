"use client";

import * as React from "react";

import { usePathname } from "next/navigation";

import { api } from "@/lib/api";
import type { Task } from "@/lib/types";

export interface NavCounts {
  findings: number;
  findingsPending: number;
  assets: number;
  tasks: number;
  /** 当前绑定到引擎的任务（后端 /api/tasks 的 active），用于侧栏任务上下文卡。 */
  activeTask: Task | null;
}

const EMPTY_COUNTS: NavCounts = { findings: 0, findingsPending: 0, assets: 0, tasks: 0, activeTask: null };

/** 两次拉取的最小间隔：切页会触发刷新，但连续点导航不该把接口打爆。 */
const MIN_GAP_MS = 5_000;

/**
 * 侧栏数字角标 + 任务上下文卡的数据源（一次请求同时喂两处）。
 *
 * 60s 一轮；标签页不可见时跳过，避免后台常驻时反复打接口。
 * 路由变化时也刷一次——切页正是「我刚换了上下文」的时刻，这里刷新成本低、时机准；
 * 密集切页由 MIN_GAP_MS 兜住。
 * 只做「有数就显示」的弱一致展示，取不到时保留上一次的值而不是回落成 0——
 * 偶发失败时角标闪一下 0 比停留在旧值更让人困惑。
 */
export function useNavCounts(enabled = true): NavCounts {
  const [counts, setCounts] = React.useState<NavCounts>(EMPTY_COUNTS);
  const pathname = usePathname();
  const lastRun = React.useRef(0);
  const live = React.useRef(true);

  React.useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
    };
  }, []);

  const load = React.useCallback(async () => {
    if (typeof document !== "undefined" && document.visibilityState !== "visible") return;
    const now = Date.now();
    if (now - lastRun.current < MIN_GAP_MS) return;
    lastRun.current = now;

    const [stats, assets, tasks] = await Promise.allSettled([api.findingStats(), api.assets("", 1, 0), api.tasks()]);
    if (!live.current) return;
    setCounts((prev) => ({
      findings: stats.status === "fulfilled" ? (stats.value.total ?? 0) : prev.findings,
      findingsPending: stats.status === "fulfilled" ? (stats.value.pending ?? 0) : prev.findingsPending,
      assets: assets.status === "fulfilled" ? (assets.value.total ?? 0) : prev.assets,
      // 任务只数未完成的：已完成任务堆在角标里没有信息量。
      tasks: tasks.status === "fulfilled" ? tasks.value.tasks.filter((t) => t.status !== "done").length : prev.tasks,
      // active 为空串时 find 会返回 undefined，正好落到空态，不需要额外判断。
      activeTask:
        tasks.status === "fulfilled"
          ? (tasks.value.tasks.find((t) => t.id === tasks.value.active) ?? null)
          : prev.activeTask,
    }));
  }, []);

  React.useEffect(() => {
    if (!enabled) return;
    void load();
    const timer = setInterval(() => {
      if (!document.hidden) void load();
    }, 60_000);
    return () => clearInterval(timer);
  }, [enabled, load]);

  // 路由变化时补一次：切页正是「上下文已切换」的时刻。请求体里并不含 pathname，
  // 它只是触发信号，所以显式比一次——既避开 hook 依赖告警，也免掉首次挂载时的重复拉取。
  const lastPath = React.useRef(pathname);
  React.useEffect(() => {
    if (!enabled) return;
    if (lastPath.current === pathname) return;
    lastPath.current = pathname;
    void load();
  }, [enabled, pathname, load]);

  return counts;
}
