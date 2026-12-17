"use client";

import * as React from "react";

import { AlertCircleIcon, ChevronDownIcon, ChevronRightIcon, GlobeIcon, RadarIcon, SendIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { PostexEntry } from "@/lib/types";

// 入口画像：攻击链的链首。
//
// 数据来自记录代理实测（与 planner 注入的端点面同源），不是模型猜的。
// 「从该入口发起测试」只写一条 hint 锚在入口上，不直接执行任何请求——
// 与清理按钮同纪律：平台给建议，不代替操作者发请求。

const METHOD_TONE: Record<string, string> = {
  GET: "bg-sky-500/10 text-sky-600 dark:text-sky-400",
  POST: "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
  PUT: "bg-amber-500/10 text-amber-600 dark:text-amber-400",
  PATCH: "bg-amber-500/10 text-amber-600 dark:text-amber-400",
  DELETE: "bg-red-500/10 text-red-600 dark:text-red-400",
};

function methodTone(m: string): string {
  return METHOD_TONE[m.toUpperCase()] ?? "bg-muted text-muted-foreground";
}

export function PostexEntries({ taskId, defaultCollapsed = false }: { taskId: string; defaultCollapsed?: boolean }) {
  const [entries, setEntries] = React.useState<PostexEntry[]>([]);
  const [note, setNote] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [expanded, setExpanded] = React.useState<string>("");
  const [hinting, setHinting] = React.useState<string>("");
  // 任务后渗透页默认折叠：入口是攻击链的背景面，不该挤占会话/工件这些推进信号的首屏。
  const [collapsed, setCollapsed] = React.useState(defaultCollapsed);

  const load = React.useCallback(async () => {
    try {
      const r = await api.postexEntries(taskId);
      // 后端空结果可能序列化成 null，统一兜成空数组。
      setEntries(r.items ?? []);
      setNote(r.note ?? "");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "加载入口失败");
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  // 从入口发起测试：写 hint 交给 planner 下一轮优先派，不在前端发请求。
  const hintFromEntry = async (e: PostexEntry) => {
    const key = `${e.method} ${e.template}`;
    setHinting(key);
    try {
      await api.postexHintFromEntry(taskId, {
        method: e.method,
        template: e.template,
        params: e.params,
        phases: e.probe_phases,
        asset_id: e.asset_id,
      });
      toast.success("已写入提示，规划器下一轮会优先考虑该入口");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "写入提示失败");
    } finally {
      setHinting("");
    }
  };

  const surfaceCount = entries.filter((e) => e.has_surface).length;

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          <button
            type="button"
            className="hover:text-primary flex flex-wrap items-center gap-2 text-left"
            onClick={() => setCollapsed(!collapsed)}
            aria-expanded={!collapsed}
          >
            {collapsed ? <ChevronRightIcon className="size-4" /> : <ChevronDownIcon className="size-4" />}
            <GlobeIcon className="size-4" />
            入口画像
            <Badge variant="outline">{entries.length} 个端点</Badge>
            {surfaceCount > 0 && (
              <Badge variant="secondary" className="gap-1">
                <RadarIcon className="size-3" />
                {surfaceCount} 个可打
              </Badge>
            )}
          </button>
        </CardTitle>
        <CardDescription className="text-xs">
          记录代理实测到的端点面，是攻击链的起点。
          {collapsed ? "点标题展开端点列表。" : note || "未出现的端点不代表不存在。"}
        </CardDescription>
      </CardHeader>
      <CardContent className="p-0">
        {collapsed ? null : entries.length === 0 ? (
          <p className="text-muted-foreground p-4 text-xs">
            {loading ? "加载中…" : "尚未观测到端点。先让代理对目标发起请求，记录代理会把端点面写进这里。"}
          </p>
        ) : (
          <div className="max-h-[22rem] overflow-auto">
            {entries.map((e) => {
              const key = `${e.method} ${e.template}`;
              const open = expanded === key;
              return (
                <div key={key} className="border-b last:border-0">
                  <button
                    type="button"
                    className="hover:bg-muted/40 flex w-full items-center gap-2 px-3 py-2 text-left text-xs transition-colors"
                    onClick={() => setExpanded(open ? "" : key)}
                  >
                    <span
                      className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[12px] font-medium ${methodTone(e.method)}`}
                    >
                      {e.method}
                    </span>
                    <span className="min-w-0 flex-1 truncate font-mono" title={e.template}>
                      {e.template}
                    </span>
                    {e.has_surface && (
                      <Badge variant="outline" className="shrink-0 text-[12px]">
                        可打
                      </Badge>
                    )}
                    <span className="text-muted-foreground shrink-0 text-[12px] tabular-nums">{e.hits} 次</span>
                    <span className="text-muted-foreground shrink-0 text-[12px]">{open ? "收起" : "展开"}</span>
                  </button>
                  {open && (
                    <div className="bg-muted/20 space-y-2 px-3 pt-1 pb-3 text-xs">
                      <div className="grid gap-1 sm:grid-cols-2">
                        <div>
                          <span className="text-muted-foreground">请求 Content-Type：</span>
                          <span className="font-mono">{e.req_ct || "—"}</span>
                        </div>
                        <div>
                          <span className="text-muted-foreground">响应 Content-Type：</span>
                          <span className="font-mono">{e.resp_ct || "—"}</span>
                        </div>
                      </div>
                      {e.params.length > 0 && (
                        <div>
                          <span className="text-muted-foreground">参数：</span>
                          {e.params.map((p) => (
                            <code key={p} className="bg-muted mr-1 rounded px-1 py-0.5 font-mono text-[12px]">
                              {p}
                            </code>
                          ))}
                        </div>
                      )}
                      {e.probe_phases.length > 0 ? (
                        <div className="flex flex-wrap items-center gap-1">
                          <span className="text-muted-foreground">可打手法：</span>
                          {e.probe_phases.map((p) => (
                            <Badge key={p} variant="secondary" className="text-[12px]">
                              {p}
                            </Badge>
                          ))}
                        </div>
                      ) : (
                        <p className="text-muted-foreground flex items-center gap-1">
                          <AlertCircleIcon className="size-3" />
                          当前判据下没有匹配到可打手法——这不等于该入口安全，需自行验证。
                        </p>
                      )}
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 text-xs"
                        disabled={hinting === key}
                        onClick={() => void hintFromEntry(e)}
                      >
                        <SendIcon className="size-3" />
                        {hinting === key ? "写入中…" : "从该入口发起测试（写提示，不直接执行）"}
                      </Button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
