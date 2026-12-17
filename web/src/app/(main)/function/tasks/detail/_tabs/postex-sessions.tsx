"use client";

import * as React from "react";

import { FileTextIcon, MonitorCogIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { fmtStampSec } from "@/lib/time";
import type { PostexArtifact, PostexSession } from "@/lib/types";

// 后渗透会话与命令回显（账本视图）。
//
// 供给链与 agent 写入侧严格对称：
//   postex_session_register → postex_sessions
//   postex_cmd_record       → postex_artifacts(kind=command_output)
// 命令可由 worker 实际发出并收证，或经 C2 控制台下发后自动收证。这里只做只读展示，
// 下发命令与 beacon 审批集中在 /function/c2。
// 模型自述一律 unverified，只有工件（命令回显正文 + 哈希）才是机器可核验凭据。

const stateLabel: Record<string, string> = {
  active: "在线",
  idle: "空闲",
  dead: "失联",
  revoked: "已撤销",
  expired: "已过期",
};

const stateVariant: Record<string, "default" | "secondary" | "destructive" | "outline"> = {
  active: "default",
  idle: "secondary",
  dead: "outline",
  revoked: "destructive",
  expired: "destructive",
};

const kindLabel: Record<string, string> = {
  command_output: "命令回显",
  checkin: "上线心跳",
  credential_derivation: "凭据推导",
  exfil_receipt: "外带回执",
  channel_open: "通道开启",
  channel_closed: "通道关闭",
  evasion_verdict: "对抗判定",
};

function fmtTime(iso: string | null): string {
  if (!iso) return "—";
  return fmtStampSec(iso);
}

export function PostexSessions({ taskId }: { taskId: string }) {
  const [sessions, setSessions] = React.useState<PostexSession[]>([]);
  const [artifacts, setArtifacts] = React.useState<PostexArtifact[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [openId, setOpenId] = React.useState<number | null>(null);
  const [bodies, setBodies] = React.useState<Record<number, { body: string; truncated: boolean }>>({});

  React.useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const [s, a] = await Promise.all([api.postexSessions(taskId), api.postexArtifacts(taskId)]);
        if (cancelled) return;
        setSessions(s.items ?? []);
        setArtifacts(a.items ?? []);
      } catch {
        /* keep last good data */
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void load();
    const timer = setInterval(() => {
      if (!document.hidden) void load();
    }, 10000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [taskId]);

  const toggle = async (a: PostexArtifact) => {
    if (openId === a.id) {
      setOpenId(null);
      return;
    }
    setOpenId(a.id);
    if (bodies[a.id]) return;
    try {
      const r = await api.postexArtifactBody(taskId, a.id);
      setBodies((prev) => ({ ...prev, [a.id]: { body: r.body, truncated: r.truncated } }));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "读取工件正文失败");
    }
  };

  if (loading) {
    return (
      <Card>
        <CardContent className="text-muted-foreground py-6 text-center text-sm">加载后渗透会话…</CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="flex items-center gap-2 text-base">
          <MonitorCogIcon className="size-4" />
          会话与命令回显
        </CardTitle>
        <CardDescription className="text-xs">
          命令回显经 postex_cmd_record 收证，或由 C2 控制台下发后自动收证。
          模型自述不算证据，只有工件正文与哈希可机器核验。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {/* 会话账本 */}
        <div>
          <p className="text-muted-foreground mb-2 text-xs font-medium">主机会话（{sessions.length}）</p>
          {sessions.length === 0 ? (
            <p className="text-muted-foreground text-xs">
              暂无登记的会话。拿下主机后由 worker 通过 postex_session_register 登记。
            </p>
          ) : (
            <div className="grid gap-2 sm:grid-cols-2">
              {sessions.map((s) => (
                <div key={s.id} className="rounded-md border px-3 py-2 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-medium">{s.host}</span>
                    <Badge variant={stateVariant[s.state] ?? "secondary"} className="shrink-0 text-[12px]">
                      {stateLabel[s.state] ?? s.state}
                    </Badge>
                  </div>
                  <div className="text-muted-foreground mt-1 flex flex-wrap gap-x-3 font-mono text-[12px]">
                    <span>权限 {s.privilege}</span>
                    {s.user_name && <span>用户 {s.user_name}</span>}
                    <span>最近 {fmtTime(s.last_checkin)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* 命令回显工件 */}
        <div>
          <p className="text-muted-foreground mb-2 flex items-center gap-1 text-xs font-medium">
            <ShieldCheckIcon className="size-3" />
            回显工件（{artifacts.length}）
          </p>
          {artifacts.length === 0 ? (
            <p className="text-muted-foreground text-xs">
              暂无工件。命令回显经 postex_cmd_record 收证后在这里出现，点开可看正文。
            </p>
          ) : (
            <div className="space-y-2">
              {artifacts.map((a) => (
                <div key={a.id} className="rounded-md border px-3 py-2 text-xs">
                  <button
                    type="button"
                    className="flex w-full flex-wrap items-center gap-2 text-left"
                    onClick={() => void toggle(a)}
                  >
                    <Badge variant="outline" className="shrink-0">
                      {kindLabel[a.kind] ?? a.kind}
                    </Badge>
                    <span className="text-muted-foreground font-mono">#{a.id}</span>
                    <span className="text-muted-foreground ml-auto">{fmtTime(a.created_at)}</span>
                    <span className="text-muted-foreground shrink-0">{openId === a.id ? "收起" : "查看"}</span>
                  </button>
                  <div className="text-muted-foreground mt-1 flex flex-wrap gap-x-4 font-mono text-[12px]">
                    {a.command_sha256 && <span>cmd={a.command_sha256.slice(0, 16)}…</span>}
                    {a.output_sha256 && <span>out={a.output_sha256.slice(0, 16)}…</span>}
                  </div>
                  {openId === a.id && (
                    <div className="bg-background mt-2 rounded border p-2">
                      {bodies[a.id] ? (
                        <pre className="max-h-48 overflow-auto font-mono text-[12px] break-all whitespace-pre-wrap">
                          {bodies[a.id].body || "（空回显）"}
                          {bodies[a.id].truncated && "\n\n… 正文已截断"}
                        </pre>
                      ) : (
                        <p className="text-muted-foreground flex items-center gap-1 text-[12px]">
                          <FileTextIcon className="size-3 animate-pulse" /> 加载正文…
                        </p>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
