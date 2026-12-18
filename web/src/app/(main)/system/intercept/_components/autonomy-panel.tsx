"use client";

// 自治档位：一行分段控件。安全控制面不一定要占满一屏——三档并排、
// 当前档高亮、下面一行说明当前档的行为，够用。切换仍需二次确认。

import * as React from "react";

import { Bot, Gauge, Hand, Loader2, ShieldCheck } from "lucide-react";
import { toast } from "sonner";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

type Level = "manual" | "smart" | "autonomous";

const LEVELS: {
  value: Level;
  label: string;
  icon: typeof Hand;
  summary: string;
  detail: string;
}[] = [
  {
    value: "manual",
    label: "全手动",
    icon: Hand,
    summary: "高风险动作逐个确认",
    detail: "命中高风险工具面（后渗透、外带、shell 等）就停下来等审批。最慢，适合逐步盯住每个动作。",
  },
  {
    value: "smart",
    label: "智能",
    icon: Gauge,
    summary: "只有删除/破坏类才问",
    detail:
      "仅不可逆的删除、清空、覆盖、重置等破坏操作转人工；探测、读取、常规利用自动放行。同一任务连续放行 20 次回问一次。",
  },
  {
    value: "autonomous",
    label: "全自动",
    icon: Bot,
    summary: "授权范围内连删除也不问",
    detail: "删除/破坏类也自动放行，不打断执行流。仍保留抗疲劳回问；模型判 deny 时保持拦截。",
  },
];

export function AutonomyPanel() {
  const [level, setLevel] = React.useState<Level | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState<Level | null>(null);
  const [confirmTarget, setConfirmTarget] = React.useState<Level | null>(null);

  React.useEffect(() => {
    let live = true;
    api
      .governanceAutonomy()
      .then((r) => live && setLevel(r.autonomy))
      .catch((e) => toast.error(`读取自治档位失败：${(e as Error).message}`))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, []);

  async function choose(next: Level) {
    if (next === level || saving) return;
    setConfirmTarget(null);
    setSaving(next);
    try {
      const r = await api.setGovernanceAutonomy(next);
      setLevel(r.autonomy as Level);
      toast.success(`已切换为「${LEVELS.find((l) => l.value === next)?.label ?? next}」`);
    } catch (e) {
      toast.error(`切换失败：${(e as Error).message}`);
    } finally {
      setSaving(null);
    }
  }

  const current = level ? LEVELS.find((l) => l.value === level) : null;
  const pending = confirmTarget ? LEVELS.find((l) => l.value === confirmTarget) : null;

  return (
    <>
      <Card>
        <CardContent className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex min-w-0 items-center gap-2.5">
            <ShieldCheck className="text-primary size-4 shrink-0" />
            <div className="min-w-0">
              <p className="text-sm font-medium">自治档位</p>
              <p className="text-muted-foreground truncate text-[12px]">
                {loading ? "读取中…" : current ? `${current.summary}——${current.detail}` : "决定哪些动作需要人工审批"}
              </p>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1 rounded-lg border p-0.5">
            {LEVELS.map((item) => {
              const active = level === item.value;
              const Icon = item.icon;
              return (
                <Button
                  key={item.value}
                  size="sm"
                  variant={active ? "default" : "ghost"}
                  className="h-7 gap-1.5 px-2.5 text-xs"
                  disabled={saving !== null || loading}
                  onClick={() => (active ? undefined : setConfirmTarget(item.value))}
                  aria-pressed={active}
                >
                  {saving === item.value ? (
                    <Loader2 className="size-3.5 animate-spin" />
                  ) : (
                    <Icon className="size-3.5" />
                  )}
                  {item.label}
                </Button>
              );
            })}
          </div>
        </CardContent>
      </Card>

      <ConfirmDialog
        open={confirmTarget !== null}
        onOpenChange={(open) => !open && setConfirmTarget(null)}
        title={`切换到「${pending?.label ?? ""}」档？`}
        description={
          pending ? `${pending.detail} 切换立即生效并写入治理链，在跑任务的后续裁决按新档位执行。` : undefined
        }
        confirmLabel="切换"
        danger={confirmTarget === "autonomous"}
        busy={saving !== null}
        onConfirm={() => {
          if (confirmTarget) return choose(confirmTarget);
        }}
      />
    </>
  );
}

export default AutonomyPanel;
