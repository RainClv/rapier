"use client";

import * as React from "react";

import { CheckIcon, DownloadIcon, SendIcon, ShieldCheckIcon, SquareIcon, TerminalIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { fmtStampSec } from "@/lib/time";
import type { C2Beacon, C2Result, C2ResultBody, C2Task } from "@/lib/types";

// 后渗透会话操作台（补「操作面」缺口）。
//
// 复用平台自建 C2 的 beacon/task/result 账本：选中会话 → 下发命令 → 看回传正文。
// 关键纪律：**待审批（pending）的会话不能下发命令**——审批是人工决策点，
// 不是 UI 装饰。后端 beat 也只让 active 会话领任务，这里是前端的一道对称约束。

function stateVariant(s: string): "default" | "secondary" | "destructive" | "outline" {
  if (s === "active") return "default";
  if (s === "pending") return "outline";
  if (s === "rejected" || s === "killed") return "destructive";
  return "secondary";
}

const stateLabel: Record<string, string> = {
  pending: "待审批",
  active: "在线",
  dead: "离线",
  killed: "已终止",
  rejected: "已拒绝",
};

function fmtTime(iso: string | null): string {
  if (!iso) return "—";
  return fmtStampSec(iso);
}

export function PostexConsole() {
  const [beacons, setBeacons] = React.useState<C2Beacon[]>([]);
  const [selected, setSelected] = React.useState<string>("");
  const [tasks, setTasks] = React.useState<C2Task[]>([]);
  const [results, setResults] = React.useState<C2Result[]>([]);
  const [cmd, setCmd] = React.useState("");
  const [busy, setBusy] = React.useState<string>("");
  const [openBody, setOpenBody] = React.useState<number | null>(null);
  const [bodies, setBodies] = React.useState<Record<number, C2ResultBody>>({});
  const [loading, setLoading] = React.useState(true);
  const [killTarget, setKillTarget] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    try {
      const b = await api.c2Beacons();
      const list = b.items ?? [];
      setBeacons(list);
      // 选中项失效时清掉（例如被 kill）
      if (selected && !list.some((x) => x.beacon_id === selected)) setSelected("");
      if (selected) {
        const [ts, rs] = await Promise.all([api.c2Tasks(selected), api.c2Results(selected)]);
        setTasks(ts.items ?? []);
        setResults(rs.items ?? []);
      } else {
        setTasks([]);
        setResults([]);
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "加载会话失败");
    } finally {
      setLoading(false);
    }
  }, [selected]);

  React.useEffect(() => {
    void load();
    const t = window.setInterval(() => {
      if (!document.hidden) void load();
    }, 8000);
    return () => window.clearInterval(t);
  }, [load]);

  const current = beacons.find((b) => b.beacon_id === selected) ?? null;
  const canDispatch = current?.state === "active";
  const resultByTask = React.useMemo(() => {
    const m = new Map<number, C2Result>();
    for (const r of results) m.set(r.c2_task_id, r);
    return m;
  }, [results]);

  const approve = async (id: string, accept: boolean) => {
    setBusy(id);
    try {
      if (accept) await api.c2ApproveBeacon(id);
      else await api.c2RejectBeacon(id);
      toast.success(accept ? "会话已批准上线" : "会话已拒绝（终态，密钥已作废）");
      void load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "审批失败");
    } finally {
      setBusy("");
    }
  };

  const kill = async (id: string) => {
    setBusy(id);
    try {
      await api.c2KillBeacon(id);
      toast.success("会话已终止");
      void load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "操作失败");
    } finally {
      setBusy("");
    }
  };

  const dispatch = async () => {
    if (!selected || !cmd.trim()) return;
    setBusy("dispatch");
    try {
      await api.c2EnqueueTask({ beacon_id: selected, cmd: cmd.trim() });
      setCmd("");
      toast.success("命令已下发");
      void load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "下发失败");
    } finally {
      setBusy("");
    }
  };

  const toggleBody = async (r: C2Result) => {
    if (openBody === r.id) {
      setOpenBody(null);
      return;
    }
    setOpenBody(r.id);
    if (bodies[r.id]) return;
    try {
      const body = await api.c2ResultBody(r.id);
      setBodies((prev) => ({ ...prev, [r.id]: body }));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "读取回显失败");
    }
  };

  const downloadBody = (r: C2Result) => {
    const body = bodies[r.id];
    if (!body) return;
    const blob = new Blob([body.body], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `c2-result-${r.id}.txt`;
    a.click();
    URL.revokeObjectURL(a.href);
  };

  const pendingCount = beacons.filter((b) => b.state === "pending").length;

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,320px)_minmax(0,1fr)]">
      {/* 会话列表 */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            <TerminalIcon className="size-4" /> 会话（{beacons.length}）
            {pendingCount > 0 && (
              <Badge variant="outline" className="text-amber-600 dark:text-amber-400">
                {pendingCount} 待审批
              </Badge>
            )}
          </CardTitle>
          <CardDescription className="text-xs">
            implant 回连后先落「待审批」，人工批准才能下发命令；拒绝是终态。
          </CardDescription>
        </CardHeader>
        <CardContent className="p-0">
          <div className="max-h-[30rem] overflow-auto">
            {beacons.length === 0 && (
              <p className="text-muted-foreground p-4 text-xs">
                {loading ? "加载中…" : "暂无会话。用构建好的 implant 连接监听器后会出现在这里。"}
              </p>
            )}
            {beacons.map((b) => (
              <div
                key={b.beacon_id}
                className={`flex flex-wrap items-center gap-2 border-b px-3 py-2 text-xs last:border-0 ${
                  selected === b.beacon_id ? "bg-muted/60" : ""
                }`}
              >
                <button
                  type="button"
                  className="flex min-w-0 flex-1 flex-col items-start gap-0.5 text-left"
                  onClick={() => setSelected(b.beacon_id === selected ? "" : b.beacon_id)}
                >
                  <span className="flex items-center gap-1.5">
                    <Badge variant={stateVariant(b.state)} className="shrink-0">
                      {stateLabel[b.state] ?? b.state}
                    </Badge>
                    <span className="truncate font-mono font-medium">{b.beacon_id}</span>
                  </span>
                  <span className="text-muted-foreground truncate">
                    {b.username || "—"}@{b.hostname || "—"} · {b.os}/{b.arch} · {b.privilege || "unknown"}
                  </span>
                  <span className="text-muted-foreground text-[12px]">心跳 {fmtTime(b.last_checkin)}</span>
                </button>
                <div className="flex shrink-0 gap-1">
                  {b.state === "pending" && (
                    <>
                      <Button
                        size="sm"
                        className="h-7 px-2"
                        disabled={busy === b.beacon_id}
                        title="批准上线（之后才能下发命令）"
                        onClick={() => void approve(b.beacon_id, true)}
                      >
                        <CheckIcon className="size-3" />
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        className="text-destructive h-7 px-2"
                        disabled={busy === b.beacon_id}
                        title="拒绝（终态，密钥作废）"
                        onClick={() => void approve(b.beacon_id, false)}
                      >
                        <XIcon className="size-3" />
                      </Button>
                    </>
                  )}
                  {b.state !== "rejected" && b.state !== "killed" && (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="text-destructive h-7 px-2"
                      disabled={busy === b.beacon_id}
                      title="终止会话"
                      onClick={() => setKillTarget(b.beacon_id)}
                    >
                      <SquareIcon className="size-3" />
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* 命令控制台 */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <SendIcon className="size-4" /> 命令控制台
          </CardTitle>
          <CardDescription className="text-xs">
            {current ? (
              <>
                当前：<span className="font-mono">{current.beacon_id}</span>（
                {stateLabel[current.state] ?? current.state}）{!canDispatch && " —— 只有在线会话能下发命令"}
              </>
            ) : (
              "未选择会话 —— 先在左侧点击一条"
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex gap-2">
            <Input
              value={cmd}
              onChange={(e) => setCmd(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void dispatch();
                }
              }}
              placeholder={canDispatch ? "id / whoami / uname -a" : "先选择一条在线会话"}
              disabled={!canDispatch}
              className="font-mono text-xs"
            />
            <Button onClick={() => void dispatch()} disabled={!canDispatch || !cmd.trim() || busy === "dispatch"}>
              <SendIcon className="size-4" /> {busy === "dispatch" ? "下发中…" : "下发"}
            </Button>
          </div>

          <div className="max-h-[26rem] space-y-2 overflow-auto">
            {tasks.length === 0 && (
              <p className="text-muted-foreground text-xs">{selected ? "该会话暂无命令记录" : "暂无命令记录"}</p>
            )}
            {[...tasks].reverse().map((t) => {
              const r = resultByTask.get(t.id);
              return (
                <div key={t.id} className="bg-muted/20 rounded border p-2 text-xs">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="outline" className="font-mono">
                      #{t.id}
                    </Badge>
                    <Badge
                      variant={t.state === "done" ? "default" : t.state === "failed" ? "destructive" : "secondary"}
                    >
                      {t.state}
                    </Badge>
                    <code className="min-w-0 flex-1 truncate font-mono">{t.cmd}</code>
                    <span className="text-muted-foreground text-[12px]">{fmtTime(t.created_at)}</span>
                  </div>
                  {r && (
                    <div className="mt-1 flex flex-wrap items-center gap-2">
                      <span
                        className={`flex items-center gap-1 text-[12px] ${
                          r.hash_verified ? "text-emerald-600 dark:text-emerald-400" : "text-destructive"
                        }`}
                      >
                        <ShieldCheckIcon className="size-3" />
                        {r.hash_verified ? "哈希已校验" : "哈希不符"}
                      </span>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-6 px-2 text-[12px]"
                        onClick={() => void toggleBody(r)}
                      >
                        {openBody === r.id ? "收起回显" : "查看回显"}
                      </Button>
                    </div>
                  )}
                  {openBody === r?.id && (
                    <div className="bg-background mt-2 rounded border p-2">
                      {bodies[r.id] ? (
                        <>
                          <pre className="max-h-48 overflow-auto font-mono text-[12px] break-all whitespace-pre-wrap">
                            {bodies[r.id].body || "（空回显）"}
                            {bodies[r.id].truncated && "\n\n… 正文已截断，仅显示前 256KB"}
                          </pre>
                          <div className="mt-1 flex justify-end">
                            <Button variant="ghost" size="sm" className="h-6 px-2" onClick={() => downloadBody(r)}>
                              <DownloadIcon className="size-3" /> 下载全文
                            </Button>
                          </div>
                        </>
                      ) : (
                        <p className="text-muted-foreground text-[12px]">加载回显…</p>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </CardContent>
      </Card>
      <ConfirmDialog
        open={killTarget !== null}
        onOpenChange={(open) => {
          if (!open) setKillTarget(null);
        }}
        title="终止会话"
        description={`终止会话「${killTarget ?? ""}」？不可撤销。`}
        confirmLabel="终止"
        busy={busy === killTarget}
        onConfirm={async () => {
          if (killTarget) await kill(killTarget);
        }}
      />
    </div>
  );
}
