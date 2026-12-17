"use client";

import * as React from "react";

import { FileTextIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { fmtStampSec } from "@/lib/time";
import type { PostexArtifact } from "@/lib/types";

// 漏洞详情的「后渗透工件」区：列出通过 finding_postex_bindings 绑定到本 finding 的
// 命令回显工件，点开看正文。这些工件才是把 finding 从 unverified 升到 verified 的
// 机器可核验证据——模型自述不算。
//
// 契约：api.postexArtifacts(taskId, findingId) 只返回绑定工件（后端按 finding 过滤）。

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

export function FindingPostexArtifacts({ taskId, findingId }: { taskId: string; findingId: string }) {
  const [items, setItems] = React.useState<PostexArtifact[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [openId, setOpenId] = React.useState<number | null>(null);
  const [bodies, setBodies] = React.useState<Record<number, { body: string; truncated: boolean }>>({});

  React.useEffect(() => {
    let cancelled = false;
    const fid = Number(findingId);
    if (!taskId || !fid) {
      setLoading(false);
      return;
    }
    api
      .postexArtifacts(taskId, fid)
      .then((r) => {
        if (!cancelled) setItems(r.items ?? []);
      })
      .catch(() => {
        if (!cancelled) setItems([]);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [taskId, findingId]);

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
    return <p className="text-muted-foreground p-2 text-xs">加载后渗透工件…</p>;
  }

  if (items.length === 0) {
    return (
      <p className="text-muted-foreground mb-2 text-xs">
        本 finding 尚未绑定后渗透工件。只有平台采集的命令回显 / 凭据推导 / 外带回执经绑定后，
        验证等级才会从「未证实」升到「已证实」；模型自述不算证据。
      </p>
    );
  }

  return (
    <div className="space-y-2">
      <p className="text-muted-foreground mb-2 flex items-center gap-1 text-xs">
        <ShieldCheckIcon className="size-3" />
        {items.length} 个工件经绑定支撑本 finding 的验证等级；点开看回显正文。
      </p>
      {items.map((a) => (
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
            <div className="mt-2 rounded border bg-background p-2">
              {bodies[a.id] ? (
                <>
                  <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all font-mono text-[12px]">
                    {bodies[a.id].body || "（空回显）"}
                    {bodies[a.id].truncated && "\n\n… 正文已截断"}
                  </pre>
                </>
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
  );
}
