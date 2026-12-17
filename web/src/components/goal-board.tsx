"use client";

import * as React from "react";

import { Target } from "lucide-react";

import { api } from "@/lib/api";
import type { ConversationGoal } from "@/lib/types";
import { cn } from "@/lib/utils";

// GoalBoard 显示单入口会话当前推进目标的看板：目标文本 + 子任务状态树。
// 数据来自 GET /api/conversations/{id}/goal（服务端从 conversation_goals 聚合）。
// 3s 低频轮询；无目标时不渲染。回灌事件的任务状态变化由此自然可见。

const statusTone: Record<string, string> = {
  settled: "text-tone-green",
  done: "text-tone-green",
  met: "text-tone-green",
  running: "text-tone-blue",
  in_progress: "text-tone-blue",
  planning: "text-tone-blue",
  active: "text-tone-blue",
  failed: "text-tone-red",
  timeout: "text-tone-red",
  blocked: "text-tone-red",
  abandoned: "text-tone-red",
  paused: "text-tone-amber",
};

function dotClass(status: string): string {
  const tone = statusTone[status] ?? "text-muted-foreground";
  return cn("size-1.5 shrink-0 rounded-full bg-current", tone);
}

export function GoalBoard({ conversationId }: { conversationId: number }) {
  const [goal, setGoal] = React.useState<ConversationGoal | null>(null);
  const [expanded, setExpanded] = React.useState(true);

  React.useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    let failures = 0;
    const BASE_MS = 3000;
    const MAX_MS = 30000;
    const tick = async () => {
      // 后台标签页暂停：只挂一个短重查，不发请求。
      if (document.hidden) {
        if (live) timer = setTimeout(() => void tick(), BASE_MS);
        return;
      }
      try {
        const g = await api.conversationGoal(conversationId);
        if (!live) return;
        setGoal(g);
        failures = 0; // 成功即恢复快节奏
      } catch {
        // 后端持续失败时指数退避，避免每 3s 一次静默请求刷屏。
        failures = Math.min(failures + 1, 4);
      } finally {
        if (live) timer = setTimeout(() => void tick(), Math.min(BASE_MS * 2 ** failures, MAX_MS));
      }
    };
    void tick();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [conversationId]);

  if (!goal) return null;

  return (
    <div className="mx-4 mt-2 rounded-md border bg-muted/30 px-3 py-2 text-xs">
      <button type="button" className="flex w-full items-center gap-2 text-left" onClick={() => setExpanded((v) => !v)}>
        <Target className="text-primary size-3.5 shrink-0" />
        <span className="text-muted-foreground shrink-0 font-medium">当前目标</span>
        <span className="min-w-0 flex-1 truncate" title={goal.goal_text}>
          {goal.goal_text}
        </span>
        <span className={cn("shrink-0", statusTone[goal.status] ?? "text-muted-foreground")}>{goal.status}</span>
      </button>
      {expanded && goal.subtasks.length > 0 && (
        <div className="mt-1.5 space-y-1 border-l pl-3">
          {goal.subtasks.map((st) => (
            <div key={st.index} className="flex min-w-0 items-center gap-2">
              <span className={dotClass(st.status)} title={st.status} />
              <span className="min-w-0 flex-1 truncate" title={st.goal || st.description}>
                {st.description || st.goal}
              </span>
              {st.task_id > 0 && (
                <span className="text-muted-foreground shrink-0 font-mono text-[12px]">#{st.task_id}</span>
              )}
              <span className={cn("shrink-0 text-[12px]", statusTone[st.status] ?? "text-muted-foreground")}>
                {st.status}
              </span>
            </div>
          ))}
        </div>
      )}
      {goal.acceptance && expanded && (
        <p className="text-muted-foreground mt-1.5 truncate text-[12px]" title={goal.acceptance}>
          验收：{goal.acceptance}
        </p>
      )}
    </div>
  );
}
