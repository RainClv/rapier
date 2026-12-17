"use client";

// 任务活性：判断一个任务是在推进还是在空转（近 30 分钟工具调用 vs 写回）。
// 这是任务诊断，跟治理链无关——所以放在任务详情，而不是治理中心。

import * as React from "react";

import { ActivityIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { TaskLiveness } from "@/lib/types";

export function TaskLivenessPanel({ taskId, compact = false }: { taskId: string; compact?: boolean }) {
  const [data, setData] = React.useState<TaskLiveness | null>(null);
  const [loading, setLoading] = React.useState(false);

  const load = React.useCallback(async () => {
    if (!taskId.trim()) return;
    setLoading(true);
    try {
      setData(await api.governanceLiveness(taskId.trim()));
    } catch (e) {
      toast.error(`活性分析失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const spinning = data?.spinning ?? false;

  return (
    <div className={compact ? "flex flex-col gap-2" : "flex flex-col gap-3"}>
      <div className="flex items-center gap-2">
        <ActivityIcon className="text-muted-foreground size-3.5" />
        <span className="text-xs font-medium">任务活性</span>
        {data && (
          <Badge
            variant="outline"
            className={
              spinning
                ? "border-amber-500/50 text-[12px] text-amber-600"
                : "border-emerald-500/50 text-[12px] text-emerald-600"
            }
          >
            {spinning ? "疑在空转" : "活跃"}
          </Badge>
        )}
        <Button variant="ghost" size="sm" className="ml-auto h-6 px-1.5" onClick={() => void load()} disabled={loading}>
          <RefreshCwIcon className={loading ? "size-3 animate-spin" : "size-3"} />
        </Button>
      </div>

      {data ? (
        <div className="text-muted-foreground flex flex-col gap-1 text-[12px]">
          <span>
            近 30 分钟 {data.tool_calls_recent} 次工具调用 / {data.writebacks_recent} 次写回 · 空转率{" "}
            {(data.idle_ratio * 100).toFixed(0)}%
          </span>
          <span>
            最近写回：
            {data.last_writeback_at
              ? new Date(data.last_writeback_at).toLocaleString("zh-CN", { hour12: false })
              : "无记录"}
          </span>
          {data.note && <span className="text-amber-600">{data.note}</span>}
        </div>
      ) : (
        <p className="text-muted-foreground text-[12px]">{loading ? "分析中…" : "暂无活性数据"}</p>
      )}
    </div>
  );
}

export default TaskLivenessPanel;
