"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  ArrowUpRightIcon,
  BugIcon,
  ClockIcon,
  NetworkIcon,
  ShieldCheckIcon,
  TargetIcon,
  ZapIcon,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { InlineError } from "@/components/async-state";
import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import {
  ALL_TOKENS,
  buildDailySeries,
  buildTokenBuckets,
  suggestTokenRange,
  summarizeSeries,
  TOKEN_RANGES,
  type TokenRangeKey,
  tokenTabNames,
  UNKNOWN_PROFILE,
} from "@/lib/dashboard-tokens";
import type {
  Activity,
  Agent,
  Finding,
  InterceptPending,
  LLMProfile,
  MCPServer,
  Settings,
  SkillItem,
  Stats,
  Task,
  Tool,
  TrafficExchange,
  UsageStats,
} from "@/lib/types";
import { cn } from "@/lib/utils";

// ── chart constants ───────────────────────────────────────────────────────────

const dailyTrendConfig = {
  // input_tokens 已含 cache_read_tokens 子集；柱状图用「未命中输入」避免重复堆叠。
  // 三段色走 tone token（DESIGN-SPEC §四 语义色 / PHASE03「清零亮色硬编码」）：
  // 输入=Info 蓝、输出=Agent 紫、缓存读=Success 绿。亮暗各自动匹配对比度。
  input: { label: "输入(未命中)", color: "var(--tone-blue)" },
  output: { label: "输出", color: "var(--tone-violet)" },
  cacheRead: { label: "缓存读", color: "var(--tone-green)" },
} satisfies ChartConfig;

// ── helpers ──────────────────────────────────────────────────────────────────

function fmtRel(ts?: string | number): string {
  if (!ts) return "—";
  const ms = Date.now() - (typeof ts === "number" ? ts * 1000 : Date.parse(ts as string));
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s 前`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m 前`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h 前`;
  return `${Math.floor(h / 24)}d 前`;
}

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

const ASSET_TYPE_LABELS: Record<string, string> = {
  root_domain: "根域名",
  ip: "IP",
  subdomain: "子域名",
  app: "应用",
  service: "服务",
  endpoint: "端点",
};

const ASSET_COLORS: Record<string, string> = {
  root_domain: "bg-blue-500",
  ip: "bg-indigo-400",
  subdomain: "bg-violet-500",
  app: "bg-orange-400",
  service: "bg-cyan-500",
  endpoint: "bg-emerald-500",
};

function statusColor(code: number): string {
  if (code < 300) return "text-tone-green";
  if (code < 400) return "text-tone-blue";
  if (code < 500) return "text-tone-amber";
  return "text-tone-red";
}

function statusBg(code: number): string {
  if (code < 300) return "bg-emerald-500";
  if (code < 400) return "bg-blue-400";
  if (code < 500) return "bg-amber-400";
  return "bg-red-400";
}

// ── sub-components ────────────────────────────────────────────────────────────

function LiveDot({ className }: { className?: string }) {
  return <span className={cn("inline-block size-1.5 shrink-0 animate-pulse rounded-full bg-blue-400", className)} />;
}

function SectionTitle({
  icon: Icon,
  children,
  sub,
}: {
  icon: React.ElementType;
  children: React.ReactNode;
  sub?: React.ReactNode;
}) {
  return (
    <div className="mb-3 flex items-center justify-between">
      <div className="flex items-center gap-1.5 font-semibold text-xs">
        <Icon className="size-3.5 text-muted-foreground" />
        {children}
      </div>
      {sub && <span className="text-[12px] text-muted-foreground">{sub}</span>}
    </div>
  );
}

// ── page ─────────────────────────────────────────────────────────────────────

export default function DashboardPage() {
  // data state
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [settings, setSettings] = React.useState<Settings | null>(null);
  const [pending, setPending] = React.useState<InterceptPending[]>([]);
  const [activity, setActivity] = React.useState<Activity[]>([]);
  const [usageStats, setUsageStats] = React.useState<UsageStats | null>(null);
  const [assetCounts, setAssetCounts] = React.useState<Record<string, number>>({});
  const [traffic, setTraffic] = React.useState<TrafficExchange[]>([]);
  const [_agents, setAgents] = React.useState<Agent[]>([]);
  const [_mcpServers, setMcpServers] = React.useState<MCPServer[]>([]);
  const [_skills, setSkills] = React.useState<SkillItem[]>([]);
  const [tools, setTools] = React.useState<Tool[]>([]);
  const [llmProfiles, setLLMProfiles] = React.useState<LLMProfile[]>([]);
  const [dataError, setDataError] = React.useState(false);

  // The task list is the most expensive dashboard source. Poll it independently
  // so a large history cannot hold back every other dashboard panel.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    let signature = "";
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const tr = await api.tasks();
        if (!alive) return;
        const nextSignature = JSON.stringify(tr.tasks);
        if (nextSignature !== signature) {
          signature = nextSignature;
          setTasks(tr.tasks);
        }
      } catch {
        setDataError(true);
      } finally {
        loading = false;
      }
    };
    void load();
    const t = setInterval(() => {
      if (!document.hidden) void load();
    }, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // The remaining fast sources stay batched so one poll causes a single render.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const [findings, stats, settings, pending, activity] = await Promise.all([
          api.findings(),
          api.stats(),
          api.settings(),
          api.interceptPending(),
          api.activity(undefined, { limit: 30 }),
        ]);
        if (!alive) return;
        setFindings(findings);
        setStats(stats);
        setSettings(settings);
        setPending(pending);
        setActivity(activity.items);
      } catch {
        setDataError(true);
      } finally {
        loading = false;
      }
    };
    void load();
    const timer = setInterval(() => {
      if (!document.hidden) void load();
    }, 5000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  // slow poll: traffic, assets, system-static (every 15s)
  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const [traf, counts, agentList, mcpList, skillList, toolList, profileList, usage] = await Promise.all([
          api.traffic(0, 50),
          api.assetCounts(),
          api.agents(),
          api.mcpServers(),
          api.skills(),
          api.tools(),
          api.llmProfiles(),
          api.usageStats(400),
        ]);
        if (!alive) return;
        setTraffic(traf.exchanges ?? []);
        setAssetCounts(counts ?? {});
        setAgents(agentList);
        setMcpServers(mcpList);
        setSkills(skillList);
        setTools(toolList);
        setLLMProfiles(profileList);
        setUsageStats(usage);
      } catch {
        setDataError(true);
      }
    };
    void load();
    const t = setInterval(() => {
      if (!document.hidden) void load();
    }, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // ── derived ───────────────────────────────────────────────────────────────

  const tasksByStatus = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const t of tasks) m[t.status] = (m[t.status] ?? 0) + 1;
    return m;
  }, [tasks]);

  const findingsBySev = React.useMemo(() => {
    const m = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      if (f.severity in m) m[f.severity as keyof typeof m]++;
    }
    return m;
  }, [findings]);

  const sortedTasks = React.useMemo(
    () =>
      [...tasks]
        .sort((a, b) => (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0))
        .slice(0, 5),
    [tasks],
  );

  const recentFindings = React.useMemo(
    () => [...findings].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 5),
    [findings],
  );

  // 相邻同类事件折叠成一条带 ×N，避免「LLM 额度耗尽」刷屏挤掉其它信号。
  const recentActivity = React.useMemo(() => {
    const sorted = [...activity].filter((a) => a.kind !== "usage").sort((a, b) => b.seq - a.seq);
    const merged: (Activity & { count: number })[] = [];
    for (const a of sorted) {
      const last = merged[merged.length - 1];
      if (last && last.kind === a.kind && last.summary === a.summary) {
        last.count += 1;
      } else {
        merged.push({ ...a, count: 1 });
      }
    }
    return merged.slice(0, 6);
  }, [activity]);

  const totalAssets = React.useMemo(() => Object.values(assetCounts).reduce((a, b) => a + b, 0), [assetCounts]);

  // asset type breakdown
  const assetByType = React.useMemo(() => {
    return Object.entries(assetCounts)
      .filter(([, n]) => n > 0)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 8);
  }, [assetCounts]);

  const assetMax = assetByType[0]?.[1] ?? 1;

  // traffic status code breakdown
  const trafficByCodes = React.useMemo(() => {
    const m: Record<number, number> = {};
    for (const e of traffic) {
      const bucket = Math.floor(e.status / 100) * 100;
      m[bucket] = (m[bucket] ?? 0) + 1;
    }
    return Object.entries(m)
      .sort(([a], [b]) => Number(a) - Number(b))
      .map(([code, n]) => ({ code: Number(code), n }));
  }, [traffic]);

  const trafficMax = Math.max(...trafficByCodes.map((x) => x.n), 1);
  const recentTraffic = [...traffic].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 3);

  // system
  const activeProfile = llmProfiles.find((p) => p.is_default);
  const _enabledTools = tools.filter((t) => t.enabled);
  const pendingCount = pending.length;

  // ── token stats per LLM profile ──────────────────────────────────────────
  // 统一使用 llm_usage 精确计量账本：profile 页签 + 时间范围决定展示切片。
  // 分栏按 profile 名（llm_usage 的存储口径），历史/已删除配置单独成栏。
  // 三视角：问题优先 RADAR / 作战节奏 OPS / 资源与模型 COST。切换只重排区块，不改数据源。
  const [dashView, setDashView] = React.useState<"radar" | "ops" | "cost">("radar");
  const [tokenTab, setTokenTab] = React.useState<string>(ALL_TOKENS);
  // 时间范围：当天 / 7天 / 30天 / 6月 / 一年；同时作用于汇总卡片与日图。
  const [tokenRange, setTokenRange] = React.useState<TokenRangeKey>("30d");
  const rangeTouched = React.useRef(false);
  // 数据首次到达时按最早日期自动贴合时间窗；用户手动选过之后不再干预。
  React.useEffect(() => {
    if (rangeTouched.current || !usageStats?.daily?.length) return;
    const suggested = suggestTokenRange(usageStats.daily);
    if (suggested) setTokenRange(suggested);
  }, [usageStats]);
  const selectTokenRange = (key: TokenRangeKey) => {
    rangeTouched.current = true;
    setTokenRange(key);
  };
  const tokenRangeHint = TOKEN_RANGES.find((r) => r.key === tokenRange)?.hint ?? "";

  // 全量分栏数据：仅用于判断哪些配置有数据、列出历史配置；不参与区间汇总。
  const tokenBuckets = React.useMemo(
    () => buildTokenBuckets({ usageByProfile: usageStats?.by_profile ?? [] }),
    [usageStats],
  );
  const tabNames = React.useMemo(() => tokenTabNames(llmProfiles, tokenBuckets), [llmProfiles, tokenBuckets]);

  // 汇总卡片与日图使用同一份「配置 + 时间范围」切片，避免点击后数字对不上。
  const dailyTokenData = React.useMemo(
    () =>
      buildDailySeries({
        daily: usageStats?.daily ?? [],
        tab: tokenTab,
        range: tokenRange,
      }),
    [usageStats, tokenTab, tokenRange],
  );
  const displayedTokens = React.useMemo(() => summarizeSeries(dailyTokenData), [dailyTokenData]);

  // activity kind label
  function kindLabel(a: Activity): string {
    if (a.kind === "tool_use") return a.tool ?? "tool_use";
    if (a.kind === "tool_result") return "tool_result";
    return a.kind;
  }

  function _workerColor(w: string): string {
    if (w === "planner") return "text-tone-violet";
    if (w === "mainagent") return "text-tone-cyan";
    return "text-tone-blue";
  }

  function workerBg(w: string): string {
    if (w === "planner") return "bg-violet-500/10 text-tone-violet border-violet-500/20";
    if (w === "mainagent") return "bg-cyan-500/10 text-tone-cyan border-cyan-500/20";
    return "bg-blue-500/10 text-tone-blue border-blue-500/20";
  }

  // ── render ────────────────────────────────────────────────────────────────

  return (
    <PageShell className="gap-3 pb-6">
      <PageHeader
        title="总览"
        scope="全局"
        description="系统全局状态 · 实时刷新"
        actions={
          <>
            <Badge
              variant="outline"
              className={cn(
                "gap-1 font-normal text-[12px]",
                stats?.llm_configured
                  ? "border-emerald-500/30 bg-emerald-500/10 text-tone-green"
                  : "border-red-500/30 bg-red-500/10 text-tone-red",
              )}
            >
              <ZapIcon className="size-3" /> LLM {stats?.llm_configured ? "已配置" : "未配置"}
            </Badge>
            <Badge
              variant="outline"
              className={cn(
                "gap-1 font-normal text-[12px]",
                settings?.traffic_capture
                  ? "border-violet-500/30 bg-violet-500/10 text-tone-violet"
                  : "text-muted-foreground",
              )}
            >
              <ActivityIcon className="size-3" /> 捕获 {settings?.traffic_capture ? "开" : "关"}
            </Badge>
            {activeProfile && (
              <Badge variant="outline" className="gap-1 font-mono font-normal text-[12px] text-muted-foreground">
                <ShieldCheckIcon className="size-3" /> {activeProfile.model}
              </Badge>
            )}
            {pendingCount > 0 ? (
              <Link href="/system/approvals">
                <Badge
                  variant="outline"
                  className="gap-1 border-amber-500/40 bg-amber-500/10 font-normal text-[12px] text-tone-amber hover:bg-amber-500/20"
                >
                  待审批 {pendingCount} <ArrowUpRightIcon className="size-3" />
                </Badge>
              </Link>
            ) : null}
            <Button size="sm" variant="outline" className="h-7 px-2 text-xs" asChild>
              <Link href="/function/tasks?new=1">
                <TargetIcon className="size-3" /> 新建任务
              </Link>
            </Button>
          </>
        }
      />

      <div className="flex flex-wrap items-center gap-1.5">
        {(
          [
            { key: "radar", label: "问题优先", en: "RADAR" },
            { key: "ops", label: "作战节奏", en: "OPS" },
            { key: "cost", label: "资源与模型", en: "COST" },
          ] as const
        ).map((v) => {
          const active = dashView === v.key;
          return (
            <button
              key={v.key}
              type="button"
              aria-pressed={active}
              onClick={() => setDashView(v.key)}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors",
                active
                  ? "border-primary/50 bg-primary/10 text-primary"
                  : "border-border bg-card text-muted-foreground hover:text-foreground",
              )}
            >
              {v.label}
              <span className="font-mono text-[12px] opacity-70">{v.en}</span>
            </button>
          );
        })}
        <span className="text-muted-foreground ml-auto text-[12px]">实时刷新 · 5s</span>
      </div>

      {dataError ? (
        <InlineError
          message="部分实时数据读取失败，下面显示最近一次成功结果；后台会自动重试。"
          onRetry={() => window.location.reload()}
        />
      ) : null}
      {/* ── Row 1: 5 stat cards（压扁：值 text-xl + 单行说明） ── */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        {/* 活跃任务 */}
        <Card className="gap-1 px-3 py-3">
          <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
            <TargetIcon className="size-3" /> 活跃任务
          </div>
          <div className="flex items-baseline gap-1.5">
            <span className="font-semibold text-xl tabular-nums">{tasksByStatus.running ?? 0}</span>
            <span className="text-muted-foreground text-[12px]">/ {tasks.length}</span>
          </div>
          <div className="flex flex-wrap gap-x-2 gap-y-0.5 text-[12px]">
            {(tasksByStatus.running ?? 0) > 0 && <span className="text-tone-blue">探索 {tasksByStatus.running}</span>}
            {(tasksByStatus.paused ?? 0) > 0 && <span className="text-tone-amber">暂停 {tasksByStatus.paused}</span>}
            {(tasksByStatus.done ?? 0) > 0 && <span className="text-tone-green">完成 {tasksByStatus.done}</span>}
            {tasks.length === 0 && <span className="text-muted-foreground">暂无任务</span>}
          </div>
        </Card>

        {/* 确认漏洞 */}
        <Card className="gap-1 px-3 py-3">
          <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
            <BugIcon className="size-3" /> 确认漏洞
          </div>
          <div className="font-semibold text-xl tabular-nums">{findings.length}</div>
          <div className="flex flex-wrap gap-x-2 text-[12px]">
            <span className="text-tone-red">严重 {findingsBySev.critical}</span>
            <span className="text-tone-red">高危 {findingsBySev.high}</span>
            <span className="text-tone-amber">中危 {findingsBySev.medium}</span>
            <span className="text-tone-slate">低危 {findingsBySev.low}</span>
          </div>
        </Card>

        {/* 资产节点 */}
        <Card className="gap-1 px-3 py-3">
          <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
            <NetworkIcon className="size-3" /> 资产节点
          </div>
          <div className="font-semibold text-xl tabular-nums">{totalAssets}</div>
          <div className="text-[12px] text-muted-foreground">{assetByType.length} 类资产</div>
        </Card>

        {/* 流量交互 */}
        <Card className="gap-1 px-3 py-3">
          <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
            <ActivityIcon className="size-3" /> 流量交互
          </div>
          <div className="font-semibold text-xl tabular-nums">{traffic.length}</div>
          <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
            {settings?.traffic_capture ? (
              <>
                <LiveDot />
                <span>录制中</span>
              </>
            ) : (
              <span>捕获未开启</span>
            )}
          </div>
          {traffic.length === 0 ? (
            <Link
              href="/function/traffic"
              className="relative mt-0.5 inline-flex items-center gap-0.5 text-[12px] text-muted-foreground after:absolute after:-inset-y-1 after:inset-x-0 after:content-[''] hover:text-foreground"
            >
              {settings?.traffic_capture ? "暂无流量，去流量页检查代理" : "开启捕获后在此查看"}{" "}
              <ArrowUpRightIcon className="size-3" />
            </Link>
          ) : null}
        </Card>

        {/* LLM 用量 */}
        <Card className="gap-1 px-3 py-3">
          <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
            <ZapIcon className="size-3" /> Token 用量
          </div>
          <div className="font-semibold text-xl tabular-nums">
            {fmtTokens(displayedTokens.input + displayedTokens.output) || "—"}
          </div>
          <div className="truncate text-[12px] text-muted-foreground">
            入 {fmtTokens(displayedTokens.input)} · 出 {fmtTokens(displayedTokens.output)}
          </div>
        </Card>
      </div>

      {/* ── Row 2: LLM Token 消耗（COST 视角） ── */}
      {dashView === "cost" && (
        <Card className="p-4">
          {/* Header */}
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-xs">
              <ZapIcon className="size-3.5 text-muted-foreground" />
              LLM Token 消耗
              <span className="font-normal text-[12px] text-muted-foreground">精确计量 · {tokenRangeHint}</span>
            </div>
            {/* Profile tabs */}
            <div className="flex flex-wrap items-center gap-1">
              <button
                type="button"
                onClick={() => setTokenTab(ALL_TOKENS)}
                className={cn(
                  "relative after:absolute after:-inset-y-1 after:inset-x-0 after:content-[''] rounded-md px-2.5 py-1 font-medium text-[12px] transition-colors",
                  tokenTab === ALL_TOKENS
                    ? "bg-foreground text-background"
                    : "bg-muted/30 text-muted-foreground hover:text-foreground",
                )}
              >
                全部
              </button>
              {tabNames.map((name) => {
                const profile = llmProfiles.find((p) => p.name === name);
                const hasData = tokenBuckets.has(name);
                const selected = tokenTab === name;
                return (
                  <button
                    type="button"
                    key={name}
                    onClick={() => setTokenTab(name)}
                    title={profile ? `${name}（当前配置）` : `${name}（历史用量：配置已删除或改名，单独统计）`}
                    className={cn(
                      "relative after:absolute after:-inset-y-1 after:inset-x-0 after:content-[''] flex items-center gap-1 rounded-md px-2.5 py-1 font-medium text-[12px] transition-colors",
                      selected
                        ? "bg-foreground text-background"
                        : "bg-muted/30 text-muted-foreground hover:text-foreground",
                      !hasData && "opacity-40",
                    )}
                  >
                    {name === UNKNOWN_PROFILE ? UNKNOWN_PROFILE : name}
                    {profile?.is_default && (
                      <span
                        className={cn(
                          "rounded px-1 py-0 text-[12px]",
                          selected ? "bg-background/20 text-background" : "bg-emerald-500/20 text-tone-green",
                        )}
                      >
                        激活
                      </span>
                    )}
                    {!profile && (
                      <span
                        className={cn(
                          "rounded px-1 py-0 text-[12px]",
                          selected ? "bg-background/20 text-background" : "bg-amber-500/20 text-tone-amber",
                        )}
                      >
                        历史
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Body: metrics left + bar chart right */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-[184px_1fr]">
            {/* Left: key metrics */}
            <div className="flex flex-col gap-3">
              {/* Total */}
              <div>
                <div className="text-[12px] text-muted-foreground">合计（输入+输出）</div>
                <div className="mt-0.5 flex items-baseline gap-1.5">
                  <span className="font-bold text-2xl tabular-nums tracking-tight">
                    {fmtTokens(displayedTokens.input + displayedTokens.output) || "—"}
                  </span>
                  <span className="text-[12px] text-muted-foreground">{displayedTokens.tasks} 任务日</span>
                </div>
              </div>

              {/* Per-type bars */}
              <div className="space-y-2.5">
                {(() => {
                  // input 已含缓存；拆成不重叠三段：未命中输入 + 缓存命中 + 输出 = 总量。
                  const total = displayedTokens.input + displayedTokens.output;
                  return [
                    {
                      label: "输入(未命中)",
                      value: Math.max(0, displayedTokens.input - displayedTokens.cacheRead),
                      barColor: dailyTrendConfig.input.color!,
                      text: "text-tone-blue",
                    },
                    {
                      label: "缓存命中",
                      value: displayedTokens.cacheRead,
                      barColor: dailyTrendConfig.cacheRead.color!,
                      text: "text-tone-green",
                    },
                    {
                      label: "输出",
                      value: displayedTokens.output,
                      barColor: dailyTrendConfig.output.color!,
                      text: "text-tone-violet",
                    },
                  ].map(({ label, value, barColor, text }) => {
                    const pct = total > 0 ? (value / total) * 100 : 0;
                    return (
                      <div key={label}>
                        <div className="mb-1 flex items-center justify-between text-[12px]">
                          <span className="text-muted-foreground">{label}</span>
                          <span className={cn("font-mono font-semibold tabular-nums", text)}>{fmtTokens(value)}</span>
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-muted">
                          <div
                            className="h-full rounded-full transition-all duration-500"
                            style={{ width: `${pct}%`, background: barColor }}
                          />
                        </div>
                      </div>
                    );
                  });
                })()}
              </div>

              {/* Cache hit rate */}
              {(() => {
                // input 已含缓存 → 命中率 = 缓存命中 / 总输入。
                const denominator = displayedTokens.input;
                const hitPct = denominator > 0 ? Math.round((displayedTokens.cacheRead / denominator) * 100) : 0;
                return (
                  <div className="flex items-center justify-between text-[12px]">
                    <span className="text-muted-foreground">缓存命中率</span>
                    <span
                      className={cn("font-semibold tabular-nums", hitPct > 50 ? "text-tone-green" : "text-tone-amber")}
                    >
                      {hitPct}%
                    </span>
                  </div>
                );
              })()}
            </div>

            {/* Right: daily bar chart */}
            <div className="flex min-h-0 flex-col">
              <div className="mb-2 flex items-center justify-between">
                <div className="flex gap-3 text-[12px] text-muted-foreground">
                  {(["input", "output", "cacheRead"] as const).map((k) => (
                    <span key={k} className="flex items-center gap-1">
                      <span
                        className="inline-block size-2 rounded-sm"
                        style={{ background: dailyTrendConfig[k].color }}
                      />
                      {dailyTrendConfig[k].label}
                    </span>
                  ))}
                </div>
                <div className="flex gap-0.5 rounded-md border bg-muted/30 p-0.5">
                  {TOKEN_RANGES.map(({ key, label }) => (
                    <button
                      type="button"
                      key={key}
                      onClick={() => selectTokenRange(key)}
                      className={cn(
                        "relative after:absolute after:-inset-y-1 after:inset-x-0 after:content-[''] rounded px-2.5 py-0.5 font-medium text-[12px] transition-colors",
                        tokenRange === key
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {dailyTokenData.length === 0 ? (
                <div
                  className="flex flex-1 items-center justify-center rounded-lg border bg-muted/10 text-muted-foreground text-xs"
                  style={{ minHeight: 160 }}
                >
                  暂无数据
                </div>
              ) : (
                <ChartContainer config={dailyTrendConfig} className="h-[160px] w-full">
                  <BarChart data={dailyTokenData} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} maxBarSize={40}>
                    <CartesianGrid vertical={false} />
                    <XAxis
                      dataKey="date"
                      tickLine={false}
                      axisLine={false}
                      tick={{ fontSize: 11 }}
                      tickMargin={6}
                      interval="preserveStartEnd"
                      minTickGap={24}
                      // 轴上保留 MM-DD 紧凑显示，tooltip 仍展示完整 YYYY-MM-DD。
                      tickFormatter={(v) => String(v).slice(5)}
                    />
                    <YAxis
                      tickFormatter={(v) => fmtTokens(Number(v))}
                      tickLine={false}
                      axisLine={false}
                      tick={{ fontSize: 11 }}
                      width={48}
                    />
                    <ChartTooltip
                      cursor={false}
                      content={
                        <ChartTooltipContent
                          indicator="line"
                          formatter={(value, name) => (
                            <div className="flex w-full items-center justify-between gap-4">
                              <span>
                                {(dailyTrendConfig as Record<string, { label: string }>)[String(name)]?.label ??
                                  String(name)}
                              </span>
                              <span className="font-mono font-semibold tabular-nums">{fmtTokens(Number(value))}</span>
                            </div>
                          )}
                        />
                      }
                    />
                    <Bar dataKey="input" stackId="1" fill="var(--color-input)" radius={[0, 0, 0, 0]} />
                    <Bar dataKey="output" stackId="1" fill="var(--color-output)" radius={[0, 0, 0, 0]} />
                    <Bar dataKey="cacheRead" stackId="1" fill="var(--color-cacheRead)" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ChartContainer>
              )}
            </div>
          </div>
        </Card>
      )}

      {/* ── Row 3: 活动流 | 漏洞 ── */}
      {dashView !== "cost" && (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          {/* 活动流 */}
          <Card className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-1.5 font-semibold text-xs">
                <ActivityIcon className="size-3.5 text-muted-foreground" />
                活动流
              </div>
              <div className="flex items-center gap-2">
                <span className="text-[12px] text-muted-foreground">
                  {activity.filter((a) => a.kind !== "usage").length} 条事件
                </span>
                <Link
                  href="/function/tasks"
                  className="relative flex items-center gap-0.5 text-[12px] text-muted-foreground after:absolute after:-inset-y-1 after:inset-x-0 after:content-[''] hover:text-foreground"
                >
                  查看任务 <ArrowUpRightIcon className="size-3" />
                </Link>
              </div>
            </div>

            <div className="divide-y">
              {recentActivity.length === 0 ? (
                <div className="cyber-empty py-4 text-center text-muted-foreground text-xs">暂无活动记录</div>
              ) : (
                recentActivity.map((a) => (
                  <div key={a.seq} className="flex gap-2 py-1.5">
                    <span
                      className={cn(
                        "shrink-0 self-start rounded border px-1.5 py-0.5 font-mono text-[12px]",
                        workerBg(a.worker),
                      )}
                    >
                      {a.worker}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="flex min-w-0 items-center gap-1 truncate font-medium text-[12px]">
                          {kindLabel(a)}
                          {a.count > 1 ? (
                            <span className="shrink-0 rounded bg-muted px-1 font-mono text-[12px] text-muted-foreground">
                              ×{a.count}
                            </span>
                          ) : null}
                        </span>
                        <span className="shrink-0 text-[12px] text-muted-foreground tabular-nums">{fmtRel(a.ts)}</span>
                      </div>
                      <div className="mt-0.5 truncate text-[12px] text-muted-foreground">{a.summary}</div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </Card>

          {/* 漏洞 */}
          <Card className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-1.5 font-semibold text-xs">
                <BugIcon className="size-3.5 text-muted-foreground" />
                漏洞
              </div>
              <Link
                href="/function/findings"
                className="relative flex items-center gap-0.5 text-[12px] text-muted-foreground after:absolute after:-inset-y-1 after:inset-x-0 after:content-[''] hover:text-foreground"
              >
                全部 <ArrowUpRightIcon className="size-3" />
              </Link>
            </div>

            <div className="divide-y">
              {recentFindings.length === 0 ? (
                <div className="cyber-empty py-4 text-center text-muted-foreground text-xs">暂无漏洞</div>
              ) : (
                recentFindings.map((f) => (
                  <div key={f.id} className="flex items-start gap-2 py-1.5">
                    <StatusBadge
                      domain="severity"
                      value={f.severity}
                      className="mt-0.5 shrink-0 px-1.5 py-0 text-[12px]"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="truncate font-semibold text-[12px]">{f.vulnclass}</span>
                        <span className="shrink-0 text-[12px] text-muted-foreground tabular-nums">{fmtRel(f.ts)}</span>
                      </div>
                      <div className="mt-0.5 line-clamp-2 text-[12px] text-muted-foreground leading-snug">
                        {f.summary}
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
      )}

      {/* ── Row 4: 任务表格 ── */}
      {dashView !== "cost" && (
        <Card className="overflow-hidden p-0">
          <div className="flex items-center justify-between border-b px-4 py-3">
            <div className="flex items-center gap-1.5 font-semibold text-xs">
              <ClockIcon className="size-3.5 text-muted-foreground" />
              任务
            </div>
            <div className="flex items-center gap-2">
              <span className="text-[12px] text-muted-foreground">{tasks.length} 个任务</span>
              <Link
                href="/function/tasks"
                className="relative flex items-center gap-0.5 text-[12px] text-muted-foreground after:absolute after:-inset-y-1 after:inset-x-0 after:content-[''] hover:text-foreground"
              >
                全部 <ArrowUpRightIcon className="size-3" />
              </Link>
            </div>
          </div>
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b">
                {["任务", "状态", "目标进度", "最近活动"].map((h) => (
                  <th
                    key={h}
                    className={cn(
                      "px-4 py-2 text-left font-semibold text-[12px] text-muted-foreground uppercase tracking-widest first:pl-4",
                      // 列宽固定，避免 w-full 把富余宽度平均摊成四段大空白
                      h === "状态" && "w-40",
                      h === "目标进度" && "w-52",
                      h === "最近活动" && "w-24",
                    )}
                  >
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {sortedTasks.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-6 text-center text-muted-foreground text-xs">
                    暂无任务
                  </td>
                </tr>
              ) : (
                sortedTasks.map((t) => {
                  const goalsPct = t.goals_total ? Math.round(((t.goals_met ?? 0) / t.goals_total) * 100) : null;
                  return (
                    <tr key={t.id} className="border-b transition-colors last:border-0 hover:bg-muted/30">
                      <td className="max-w-xs px-4 py-2">
                        <Link href={`/function/tasks/detail?id=${t.id}`} className="group flex items-baseline gap-2">
                          <span className="truncate font-medium group-hover:underline">{t.description}</span>
                          <span className="shrink-0 font-mono text-[12px] text-muted-foreground">{t.id}</span>
                        </Link>
                      </td>
                      <td className="px-4 py-2">
                        <div className="flex items-center gap-1.5">
                          <StatusBadge domain="task" value={t.status} dot className="px-1.5 py-0 text-[12px]" />
                          <StatusBadge
                            domain="engine"
                            value={t.engine_mode ?? "idle"}
                            className="px-1.5 py-0 text-[12px]"
                          />
                        </div>
                      </td>
                      <td className="px-4 py-2">
                        {goalsPct !== null ? (
                          <div className="flex items-center gap-2">
                            <Progress value={goalsPct} className="h-1 w-14" />
                            <span className="text-muted-foreground tabular-nums">
                              {t.goals_met ?? 0}/{t.goals_total}
                            </span>
                            {(t.in_flight ?? 0) > 0 && (
                              <span className="text-tone-blue tabular-nums">· {t.in_flight} 在途</span>
                            )}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td className="px-4 py-2 text-muted-foreground tabular-nums">
                        {fmtRel(t.last_activity_unix ?? t.created_unix)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </Card>
      )}

      {/* ── Row 5: 资产分布 | 流量状态码（OPS / COST 视角） ── */}
      {dashView !== "radar" && (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          {/* 资产分布 */}
          <Card className="p-4">
            <SectionTitle icon={NetworkIcon} sub={`${assetByType.length} 类 · 共 ${totalAssets} 节点`}>
              资产分布
            </SectionTitle>

            {assetByType.length === 0 ? (
              <div className="cyber-empty py-6 text-center text-muted-foreground text-xs">暂无资产数据</div>
            ) : (
              <div className="flex flex-col gap-2">
                {assetByType.slice(0, 6).map(([type, count]) => (
                  <div key={type} className="flex items-center gap-2 text-xs">
                    {/* w-8（32px）装不下「子域名」「根域名」三个字，会折成两行；w-11 留足 3 字宽。 */}
                    <span className="w-11 shrink-0 whitespace-nowrap text-right text-[12px] text-muted-foreground">
                      {ASSET_TYPE_LABELS[type] ?? type}
                    </span>
                    <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                      <div
                        className={cn("h-full rounded-full", ASSET_COLORS[type] ?? "bg-slate-400")}
                        style={{ width: `${(count / assetMax) * 100}%` }}
                      />
                    </div>
                    <span className="w-4 text-right tabular-nums">{count}</span>
                  </div>
                ))}
              </div>
            )}
          </Card>

          {/* 流量状态码 */}
          <Card className="p-4">
            <SectionTitle icon={ActivityIcon} sub={`${traffic.length} 次请求`}>
              流量状态码
            </SectionTitle>

            {/* bar chart */}
            {trafficByCodes.length === 0 ? (
              <div className="cyber-empty py-6 text-center text-muted-foreground text-xs">暂无流量数据</div>
            ) : (
              <>
                <div className="mb-3 flex items-end gap-2" style={{ height: 44 }}>
                  {trafficByCodes.map(({ code, n }) => (
                    <div key={code} className="flex flex-1 flex-col items-center gap-1">
                      <span className="text-[12px] text-muted-foreground tabular-nums">{n}</span>
                      <div
                        className={cn("min-h-1 w-full rounded-sm", statusBg(code), "opacity-80")}
                        style={{ height: Math.max(4, (n / trafficMax) * 30) }}
                      />
                      <span className={cn("font-mono text-[12px]", statusColor(code))}>{code}</span>
                    </div>
                  ))}
                </div>

                <div className="border-t pt-2.5">
                  <div className="mb-1.5 text-[12px] text-muted-foreground">最近请求</div>
                  <div className="flex flex-col gap-1.5">
                    {recentTraffic.map((e) => (
                      <div key={e.id} className="flex items-center gap-1.5 text-[12px]">
                        <span
                          className={cn(
                            "shrink-0 rounded border px-1 py-0 font-mono text-[12px]",
                            e.method === "GET"
                              ? "border-emerald-500/30 bg-emerald-500/10 text-tone-green"
                              : "border-blue-500/30 bg-blue-500/10 text-tone-blue",
                          )}
                        >
                          {e.method}
                        </span>
                        <span className="min-w-0 flex-1 truncate text-muted-foreground">
                          {e.host}
                          {e.url.replace(/^https?:\/\/[^/]+/, "").substring(0, 30)}
                        </span>
                        <span className={cn("shrink-0 font-mono text-[12px]", statusColor(e.status))}>{e.status}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </>
            )}
          </Card>
        </div>
      )}
    </PageShell>
  );
}
