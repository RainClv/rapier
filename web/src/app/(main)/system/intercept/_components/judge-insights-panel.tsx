"use client";

// 兜底决策诊断：默认只占一条卡片高度——四个健康指标 + 一条裁决流向条。
// 判据编号分布、自治改写、待审批这些细节收进「详情」折叠区，点开才看。
// 页面上大部分时候只需要知道「链路健不健康」，不需要把 12 个数字全摊开。

import * as React from "react";

import { ActivityIcon, ChevronDownIcon, RefreshCwIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import type { JudgeInsights, JudgeLatencyStats } from "@/lib/types";
import { cn } from "@/lib/utils";

function pct(n: number, d: number): number {
  if (d <= 0) return 0;
  return Math.round((n / d) * 100);
}

function codeTone(code: string): string {
  if (code.startsWith("D")) return "text-tone-red border-tone-red/40 bg-tone-red/10";
  if (code.startsWith("A")) return "text-tone-green border-tone-green/40 bg-tone-green/10";
  if (code === "SCOPE") return "text-tone-amber border-tone-amber/40 bg-tone-amber/10";
  return "text-tone-slate border-tone-slate/40 bg-tone-slate/10";
}

// 一格健康指标：点 + 标签 + 数值，一行排完。
function Metric({
  tone,
  label,
  value,
  title,
}: {
  tone: "green" | "amber" | "red" | "slate";
  label: string;
  value: string;
  title?: string;
}) {
  const dot = {
    green: "bg-tone-green",
    amber: "bg-tone-amber",
    red: "bg-tone-red",
    slate: "bg-tone-slate",
  }[tone];
  return (
    <span className="inline-flex items-center gap-1.5 text-[12px]" title={title}>
      <span className={cn("size-1.5 shrink-0 rounded-full", dot)} />
      <span className="text-muted-foreground">{label}</span>
      <span className="font-medium tabular-nums">{value}</span>
    </span>
  );
}

export function JudgeInsightsPanel({
  data,
  loading,
  onRefresh,
}: {
  data: { insights: JudgeInsights; latency: JudgeLatencyStats } | null;
  loading?: boolean;
  onRefresh: () => void;
}) {
  if (!data) {
    return (
      <Card>
        <CardContent className="text-muted-foreground flex items-center justify-between p-3 text-xs">
          <span>诊断数据尚未加载</span>
          <Button variant="ghost" size="sm" className="h-6 text-xs" onClick={onRefresh} disabled={loading}>
            <RefreshCwIcon className={cn("size-3", loading && "animate-spin")} />
            刷新
          </Button>
        </CardContent>
      </Card>
    );
  }

  const { insights, latency } = data;
  const modelTotal = insights.by_source["model"] ?? 0;
  const ruleTotal = insights.by_source["rule"] ?? 0;
  const ruleOnly = Math.max(0, ruleTotal - insights.readonly_fastpath);
  const failRate = latency.calls > 0 ? (latency.error_calls / latency.calls) * 100 : 0;
  const cacheRate = latency.calls > 0 ? (latency.cache_hit_calls / latency.calls) * 100 : 0;
  const injectRate = insights.trace_total > 0 ? (insights.trace_with_steps / insights.trace_total) * 100 : 0;

  const failTone: "green" | "amber" | "red" = failRate > 25 ? "red" : failRate > 10 ? "amber" : "green";
  const cacheTone: "green" | "red" = latency.calls > 0 && cacheRate === 0 ? "red" : "green";
  const injectTone: "green" | "amber" = injectRate >= 90 ? "green" : "amber";

  const segs = [
    { key: "fastpath", n: insights.readonly_fastpath, cls: "bg-tone-green", label: "只读快路径" },
    { key: "rule", n: ruleOnly, cls: "bg-tone-blue", label: "规则命中" },
    { key: "model", n: modelTotal, cls: "bg-tone-violet", label: "模型裁决" },
    { key: "failed", n: insights.model_failures, cls: "bg-tone-red", label: "模型失败" },
  ].filter((s) => s.n > 0);

  const codes = Object.entries(insights.rule_codes).sort((a, b) => b[1] - a[1]);
  const hasAutonomy =
    insights.autonomy_upgraded > 0 || insights.autonomy_downgraded > 0 || insights.autonomy_fatigue > 0;

  return (
    <Card>
      <CardContent className="p-3">
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
            <span className="flex items-center gap-1.5 text-sm font-medium">
              <ActivityIcon className="text-primary size-4" />
              诊断
              <span className="text-muted-foreground font-mono text-[12px] font-normal">近 {insights.days} 天</span>
            </span>
            <Metric
              tone={failTone}
              label="失败率"
              value={latency.calls > 0 ? `${Math.round(failRate)}%` : "—"}
              title={`${latency.error_calls}/${latency.calls} 次失败（超时 / 过载 / 解析失败）`}
            />
            <Metric
              tone={latency.calls === 0 ? "slate" : latency.avg_latency_ms > 8000 ? "amber" : "green"}
              label="均延"
              value={latency.ok_calls > 0 ? `${(latency.avg_latency_ms / 1000).toFixed(1)}s` : "—"}
              title={`P50 ${latency.p50_latency_ms}ms · P95 ${latency.p95_latency_ms}ms`}
            />
            <Metric
              tone={cacheTone}
              label="缓存命中"
              value={latency.calls > 0 ? `${Math.round(cacheRate)}%` : "—"}
              title={
                latency.calls > 0 && cacheRate === 0
                  ? "恒为 0 = 网关未转发 cache_control，静态提示词每调全量重发"
                  : `${latency.cache_hit_calls}/${latency.calls} 次命中`
              }
            />
            <Metric
              tone={injectTone}
              label="轮廓注入"
              value={insights.trace_total > 0 ? `${Math.round(injectRate)}%` : "—"}
              title={`${insights.trace_with_steps}/${insights.trace_total} 条模型裁决带前序步骤`}
            />
          </div>
          <Button
            variant="ghost"
            size="sm"
            className="h-6 shrink-0 px-1.5 text-xs"
            onClick={onRefresh}
            disabled={loading}
          >
            <RefreshCwIcon className={cn("size-3", loading && "animate-spin")} />
            刷新
          </Button>
        </div>

        {/* 裁决流向：一条比例条 + 图例 */}
        <div className="mt-2.5 space-y-1.5">
          <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-muted">
            {segs.map((s) => (
              <div
                key={s.key}
                title={`${s.label} ${s.n}（${pct(s.n, insights.total)}%）`}
                className={cn("h-full", s.cls)}
                style={{ width: `${(s.n / insights.total) * 100}%` }}
              />
            ))}
          </div>
          <div className="text-muted-foreground flex flex-wrap gap-x-3 gap-y-0.5 text-[12px]">
            {segs.map((s) => (
              <span key={s.key} className="flex items-center gap-1">
                <span className={cn("size-1.5 rounded-sm", s.cls)} />
                {s.label} {s.n}
              </span>
            ))}
            <span className="ml-auto">总 {insights.total}</span>
          </div>
        </div>

        {/* 细节折叠 */}
        <Collapsible>
          <CollapsibleTrigger className="text-muted-foreground hover:text-foreground group mt-2 flex items-center gap-1 text-[12px]">
            <ChevronDownIcon className="size-3 transition-transform group-data-[state=open]:rotate-180" />
            判据分布与档位改写
          </CollapsibleTrigger>
          <CollapsibleContent className="mt-2 space-y-2 border-t pt-2">
            {codes.length > 0 ? (
              <div className="flex flex-wrap gap-1">
                {codes.map(([code, n]) => (
                  <span
                    key={code}
                    title={`${n} 条裁决引用`}
                    className={cn(
                      "inline-flex items-center gap-0.5 rounded-full border px-1.5 py-0 text-[12px] font-medium tabular-nums",
                      codeTone(code),
                    )}
                  >
                    {code}
                    <span className="opacity-70">×{n}</span>
                  </span>
                ))}
              </div>
            ) : (
              <p className="text-muted-foreground text-[12px]">窗口内没有可解析的模型裁决</p>
            )}
            <p className="text-muted-foreground text-[12px]">
              {hasAutonomy
                ? `自治档位改写：升级 ${insights.autonomy_upgraded} · 降级 ${insights.autonomy_downgraded} · 抗疲劳回问 ${insights.autonomy_fatigue}`
                : "自治档位改写：无"}
              {insights.pending_now > 0 ? ` · 待审批 ${insights.pending_now} 条` : " · 当前无待审批"}
            </p>
          </CollapsibleContent>
        </Collapsible>
      </CardContent>
    </Card>
  );
}

export default JudgeInsightsPanel;
