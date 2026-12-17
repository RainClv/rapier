"use client";

import * as React from "react";

import { AlertTriangle, Bot, Gauge, Hand, Loader2, ShieldCheck } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
    detail: "命中高风险工具面（后渗透、外带、shell 等）就停下来等审批。最慢，适合需要逐步盯住每个动作的场合。",
  },
  {
    value: "smart",
    label: "智能（默认）",
    icon: Gauge,
    summary: "只有删除/破坏类才问",
    detail:
      "仅不可逆的删除、清空、覆盖、重置等破坏操作转人工；探测、读取、常规利用全部自动放行。连续放行到阈值后回问一次，防审批疲劳。",
  },
  {
    value: "autonomous",
    label: "全自动",
    icon: Bot,
    summary: "授权范围内连删除也不问",
    detail:
      "删除/破坏类也自动放行，不打断执行流。连续放行过多时仍会强制回问一次；越界或触发全局护栏时由 Kill Switch 兜住。",
  },
];

/**
 * 自治档位面板：控制 agent 高风险动作是否需要人工审批。
 * 它作用在拦截裁决上（server/intercept.go 的 applyAutonomyVerdict），所以放在拦截规则页。
 */
export function AutonomyPanel() {
  const [level, setLevel] = React.useState<Level | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState<Level | null>(null);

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
    setSaving(next);
    try {
      const r = await api.setGovernanceAutonomy(next);
      setLevel(r.autonomy as Level);
      toast.success("自治档位已切换");
    } catch (e) {
      toast.error(`切换失败：${(e as Error).message}`);
    } finally {
      setSaving(null);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <ShieldCheck className="text-primary size-4" />
            自治档位
            {level && <span className="text-muted-foreground ml-auto font-mono text-[12px] font-normal">{level}</span>}
          </CardTitle>
          <CardDescription className="text-[12px]">
            决定哪些动作需要人工审批：智能档只对删除/破坏类转人工，探测与读取自动放行。改完立即生效，并写入治理链。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="text-muted-foreground flex items-center gap-2 py-6 text-xs">
              <Loader2 className="size-3.5 animate-spin" />
              读取中…
            </div>
          ) : (
            <div className="grid gap-3 sm:grid-cols-3">
              {LEVELS.map((item) => {
                const active = level === item.value;
                const Icon = item.icon;
                return (
                  <button
                    key={item.value}
                    type="button"
                    onClick={() => void choose(item.value)}
                    disabled={saving !== null}
                    className={cn(
                      "flex flex-col items-start gap-2 rounded-lg border p-3 text-left transition-colors",
                      active
                        ? "border-primary/60 bg-primary/5"
                        : "border-border hover:border-primary/40 hover:bg-accent/40",
                      saving !== null && !active && "opacity-60",
                    )}
                  >
                    <span className="flex w-full items-center gap-2">
                      <span
                        className={cn(
                          "flex size-7 items-center justify-center rounded-md",
                          active ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground",
                        )}
                      >
                        {saving === item.value ? (
                          <Loader2 className="size-3.5 animate-spin" />
                        ) : (
                          <Icon className="size-3.5" />
                        )}
                      </span>
                      <span className="text-sm font-medium">{item.label}</span>
                      {active && (
                        <span className="bg-primary/15 text-primary ml-auto rounded px-1.5 py-0.5 text-[12px] font-medium">
                          当前
                        </span>
                      )}
                    </span>
                    <span className="text-muted-foreground text-[12px] leading-relaxed">{item.summary}</span>
                  </button>
                );
              })}
            </div>
          )}
          {level && (
            <p className="text-muted-foreground mt-3 text-[12px] leading-relaxed">
              {LEVELS.find((l) => l.value === level)?.detail}
            </p>
          )}
        </CardContent>
      </Card>

      <Card className="border-amber-500/30 bg-amber-500/5">
        <CardContent className="flex items-start gap-2 p-3">
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-amber-500" />
          <p className="text-muted-foreground text-[12px] leading-relaxed">
            档位只决定「要不要问」，不扩大授权范围。越界目标、超时、预算耗尽仍由既有护栏拦截；全自动档下请确认 Kill
            Switch 可用。
          </p>
        </CardContent>
      </Card>
    </div>
  );
}

export default AutonomyPanel;
