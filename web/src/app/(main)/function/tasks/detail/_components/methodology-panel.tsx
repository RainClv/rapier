"use client";

// 手法覆盖度（方法学 Checklist）：某个任务"该测哪些手法、还差哪些没测"。
// 它是任务完成度的度量，不是全局数据浏览——所以嵌在任务详情里，不占侧栏入口。
//
// 三档状态里"试过未结"最该被看见：派过意图却没结论，说明测法不对，不是没试过。

import * as React from "react";

import { CheckSquareIcon, Loader2Icon, SendIcon, ShieldIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";

type ChecklistItem = {
  id: string;
  label: string;
  group: string;
  weight: number;
  facts: number;
  intents: number;
  status: string;
};
type ChecklistView = {
  items: ChecklistItem[];
  total: number;
  covered: number;
  attempted: number;
  uncovered: number;
  high_value_gaps: string[];
  high_value_note: string;
};

const statusStyle: Record<string, string> = {
  covered: "text-emerald-600 dark:text-emerald-400",
  attempted: "text-amber-600 dark:text-amber-400",
  uncovered: "text-slate-500",
};
const statusLabel: Record<string, string> = { covered: "已覆盖", attempted: "试过未结", uncovered: "未覆盖" };

export function MethodologyPanel({ taskId }: { taskId: string }) {
  const [chasing, setChasing] = React.useState<string | null>(null);
  const [chasingAll, setChasingAll] = React.useState(false);
  const [checklist, setChecklist] = React.useState<ChecklistView | null>(null);
  const [scope, setScope] = React.useState<Record<string, unknown> | null>(null);
  const [checklistError, setChecklistError] = React.useState("");
  const [scopeError, setScopeError] = React.useState("");
  const [chaseMsg, setChaseMsg] = React.useState<{ ok: boolean; text: string } | null>(null);

  React.useEffect(() => {
    if (!taskId) return;
    let alive = true;
    const load = () => {
      api
        .taskChecklist(taskId)
        .then((c) => {
          if (!alive) return;
          setChecklist(c);
          setChecklistError("");
        })
        .catch((e: unknown) => {
          if (!alive) return;
          setChecklistError(e instanceof Error ? e.message : "方法学清单加载失败");
        });
      api
        .taskScopeView(taskId)
        .then((s) => {
          if (!alive) return;
          setScope(s);
          setScopeError("");
        })
        .catch((e: unknown) => {
          if (!alive) return;
          setScopeError(e instanceof Error ? e.message : "Scope 视图加载失败");
        });
    };
    load();
    const timer = setInterval(() => {
      if (!document.hidden) void load();
    }, 15000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [taskId]);

  const grouped = React.useMemo(() => {
    const g: Record<string, ChecklistItem[]> = {};
    for (const it of checklist?.items ?? []) {
      (g[it.group] ||= []).push(it);
    }
    return g;
  }, [checklist]);

  const chase = async (phaseID: string) => {
    if (!taskId || chasing) return;
    const label = checklist?.items.find((x) => x.id === phaseID)?.label ?? phaseID;
    setChasing(phaseID);
    setChaseMsg(null);

    try {
      const r = await api.taskChecklistChase(taskId, phaseID);
      setChaseMsg({
        ok: true,
        text: r.created
          ? `已催办「${label}」${r.status === "attempted" ? "（换测点重催）" : ""}，planner 下一轮会读到。`
          : `该缺口已有催办在队列里，未重复写入。`,
      });
      // 催办后 briefly 刷新一次让 attempts 计数对齐（15s 轮询太慢）。
      api
        .taskChecklist(taskId)
        .then(setChecklist)
        .catch(() => {});
    } catch (e: unknown) {
      setChaseMsg({ ok: false, text: e instanceof Error ? e.message : "催办失败" });
    } finally {
      setChasing(null);
    }
  };

  const chaseAll = async () => {
    if (!taskId || chasingAll) return;
    setChasingAll(true);
    setChaseMsg(null);
    try {
      const r = await api.taskChecklistChaseHighValue(taskId);
      setChaseMsg({ ok: true, text: r.note });
      api
        .taskChecklist(taskId)
        .then(setChecklist)
        .catch(() => {});
    } catch (e: unknown) {
      setChaseMsg({ ok: false, text: e instanceof Error ? e.message : "批量催办失败" });
    } finally {
      setChasingAll(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      {checklistError ? (
        <Card>
          <CardContent className="text-destructive py-3 text-sm">方法学清单加载失败：{checklistError}</CardContent>
        </Card>
      ) : null}
      {chaseMsg ? (
        <Card>
          <CardContent
            className={`py-3 text-sm${chaseMsg.ok ? "text-emerald-600 dark:text-emerald-400" : "text-destructive"}`}
          >
            {chaseMsg.text}
          </CardContent>
        </Card>
      ) : null}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <CheckSquareIcon className="size-4" />
            覆盖进度
          </CardTitle>
          <CardDescription>
            {checklist ? (
              <>
                共 {checklist.total} 项手法 · 已覆盖 {checklist.covered} · 试过未结 {checklist.attempted} · 未覆盖{" "}
                {checklist.uncovered}
              </>
            ) : (
              "正在加载覆盖进度…"
            )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="bg-muted h-2 w-full overflow-hidden rounded-full">
            <div
              className="h-full bg-emerald-500 transition-all"
              style={{
                width: `${checklist?.total ? Math.round((checklist.covered / checklist.total) * 100) : 0}%`,
              }}
            />
          </div>
        </CardContent>
      </Card>

      {checklist && checklist.high_value_gaps.length > 0 ? (
        <Card className="border-amber-500/50">
          <CardContent className="flex flex-wrap items-center justify-between gap-3 py-3">
            <div className="text-sm">
              <span className="font-medium text-amber-600 dark:text-amber-400">高价值缺口</span>
              <span className="text-muted-foreground ml-2">{checklist.high_value_note}</span>
            </div>
            <button
              type="button"
              disabled={chasingAll || chasing !== null}
              onClick={() => void chaseAll()}
              className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/50 px-3 py-1.5 text-xs text-amber-600 hover:bg-amber-500/10 disabled:opacity-40"
            >
              {chasingAll ? <Loader2Icon className="size-3.5 animate-spin" /> : <SendIcon className="size-3.5" />}
              一键催办全部（{checklist.high_value_gaps.length}）
            </button>
          </CardContent>
        </Card>
      ) : null}

      {!checklist && !checklistError ? (
        <Card>
          <CardContent className="text-muted-foreground py-10 text-center text-sm">正在加载方法学清单…</CardContent>
        </Card>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {Object.entries(grouped).map(([group, items]) => (
            <Card key={group}>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">{group}</CardTitle>
              </CardHeader>
              <CardContent className="flex flex-col gap-1">
                {items.map((it) => (
                  <div
                    key={it.id}
                    className="hover:bg-muted/50 flex items-center justify-between rounded px-2 py-1 text-xs"
                  >
                    <span className="flex items-center gap-1.5 truncate" title={it.id}>
                      {it.weight >= 3 ? (
                        <span className="size-1.5 shrink-0 rounded-full bg-amber-500" title="高价值" />
                      ) : null}
                      {it.label}
                    </span>
                    <span className="flex items-center gap-2">
                      <span className="text-muted-foreground font-mono text-[12px]">
                        f{it.facts} i{it.intents}
                      </span>
                      <Badge variant="outline" className={statusStyle[it.status]}>
                        {statusLabel[it.status] ?? it.status}
                      </Badge>
                      {it.status !== "covered" ? (
                        <button
                          type="button"
                          disabled={chasing !== null}
                          title={
                            it.status === "attempted"
                              ? "派过意图仍无结论——催 planner 换测点重测"
                              : "催 planner 下一轮补测此手法"
                          }
                          onClick={() => void chase(it.id)}
                          className="text-muted-foreground hover:bg-muted hover:text-foreground inline-flex size-5 items-center justify-center rounded disabled:opacity-40"
                        >
                          {chasing === it.id ? (
                            <Loader2Icon className="size-3 animate-spin" />
                          ) : (
                            <SendIcon className="size-3" />
                          )}
                        </button>
                      ) : null}
                    </span>
                  </div>
                ))}
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldIcon className="size-4" />
            当前 Scope
          </CardTitle>
          <CardDescription>把执行档位/阶段/授权窗口/范围规则反向暴露，一眼看清"能做什么、哪些发现越界"</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-x-8 gap-y-2 text-sm">
          {scopeError ? (
            <p className="text-destructive w-full">Scope 加载失败：{scopeError}</p>
          ) : !scope ? (
            <span className="text-muted-foreground">正在加载 Scope…</span>
          ) : (
            <>
              <span>
                执行档位 <strong className="font-mono">{String(scope.exec_mode ?? "—")}</strong>
              </span>
              <span>
                阶段 <strong className="font-mono">{String(scope.workflow_phase ?? "—")}</strong>
              </span>
              <span>
                授权起{" "}
                <strong className="font-mono">
                  {scope.authz_window_start
                    ? new Date(Number(scope.authz_window_start) * 1000).toLocaleDateString()
                    : "不限"}
                </strong>
              </span>
              <span>
                授权止{" "}
                <strong className="font-mono">
                  {scope.authz_window_end
                    ? new Date(Number(scope.authz_window_end) * 1000).toLocaleDateString()
                    : "不限"}
                </strong>
              </span>
              <span>
                范围项{" "}
                <strong className="font-mono">
                  {Array.isArray(scope.scope) ? (scope.scope as unknown[]).length : 0}
                </strong>
              </span>
              {scope.note ? <p className="text-muted-foreground w-full text-xs">{String(scope.note)}</p> : null}
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export default MethodologyPanel;
