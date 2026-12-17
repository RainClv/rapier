"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, ShieldCheckIcon } from "lucide-react";

import { ApprovalRecords } from "@/components/approval-records";
import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import type { InterceptPending } from "@/lib/types";
import { cn } from "@/lib/utils";

/**
 * 审批中心 —— 从 /system/intercept 的 8 个页签里独立出来的一级入口。
 *
 * 为什么拆：审批是**高频、有时效压力**的动作（worker 会停在命令前等人点头），
 * 而自治档位 / 规则版本 / 变更审计 / 治理链是**低频合规配置**。把两者放在同一页，
 * 用户每次处理待办都要先穿过 7 个不相关页签，而侧栏角标又因为 id 改名而失效。
 *
 * 页面上半部是真正的待办队列（谁在等、等了多久、要执行什么），下半部是台账，
 * 两者都由 ApprovalRecords 承载——它已经实现「点一条换详情 + 就地决策 + 执行结果关联」，
 * 这里不复制一份，只把它放到一个不会被配置项淹没的位置上。
 */
export default function ApprovalsPage() {
  const [pending, setPending] = React.useState<InterceptPending[]>([]);
  const [loadError, setLoadError] = React.useState("");
  const [tab, setTab] = React.useState<"pending" | "all">("pending");
  React.useEffect(() => {
    const applyHash = () => {
      if (window.location.hash === "#all") setTab("all");
      else if (window.location.hash === "#pending" || window.location.hash === "") setTab("pending");
    };
    applyHash();
    window.addEventListener("hashchange", applyHash);
    return () => window.removeEventListener("hashchange", applyHash);
  }, []);
  const changeTab = React.useCallback((next: "pending" | "all") => {
    setTab(next);
    if (typeof window !== "undefined") {
      window.history.replaceState(null, "", `${window.location.pathname}#${next}`);
    }
  }, []);

  const refresh = React.useCallback(async () => {
    try {
      const rows = await api.interceptPending();
      setPending(rows);
      setLoadError("");
    } catch (e) {
      setLoadError((e as Error).message || "待审批队列读取失败");
    }
  }, []);

  usePolling(() => void refresh(), 5000);

  const oldest = React.useMemo(() => {
    if (pending.length === 0) return null;
    const oldestTs = pending.reduce((min, row) => {
      const ts = Date.parse(row.created_at ?? "");
      return Number.isNaN(ts) ? min : Math.min(min, ts);
    }, Number.POSITIVE_INFINITY);
    if (!Number.isFinite(oldestTs)) return null;
    const seconds = Math.max(0, Math.floor((Date.now() - oldestTs) / 1000));
    if (seconds < 60) return `${seconds}s`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
    return `${Math.floor(seconds / 3600)}h`;
  }, [pending]);

  return (
    <PageShell>
      <PageHeader
        icon={<ShieldCheckIcon />}
        title="审批中心"
        scope="全局"
        description="人工决定进入执行链之前，先看到完整上下文与影响范围；单次放行不会改动规则，规则变更另有审计。"
        actions={
          <>
            <span
              className={cn(
                "inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium",
                pending.length > 0 ? "border-tone-amber/40 bg-tone-amber/10 text-tone-amber" : "text-muted-foreground",
              )}
            >
              <span
                className={cn("size-1.5 rounded-full", pending.length > 0 ? "bg-current" : "bg-muted-foreground")}
              />
              {pending.length > 0 ? `${pending.length} 项待处理` : "无待处理"}
            </span>
            <Button asChild size="sm" variant="outline" className="h-8 text-xs">
              <Link href="/system/intercept">
                风控与规则 <ArrowUpRightIcon className="size-3.5" />
              </Link>
            </Button>
          </>
        }
      />

      <div className="grid gap-2 sm:grid-cols-3">
        <Metric label="待处理" value={pending.length} tone={pending.length > 0 ? "amber" : "muted"} />
        <Metric label="最长等待" value={oldest ?? "—"} tone={oldest && oldest.endsWith("h") ? "red" : "muted"} />
        <Metric
          label="队列状态"
          value={loadError ? "读取失败" : "实时"}
          tone={loadError ? "red" : "green"}
          hint={loadError || "5s 轮询 · 后台标签页暂停"}
        />
      </div>

      <Tabs
        value={tab}
        onValueChange={(v) => changeTab(v as "pending" | "all")}
        className="flex min-h-0 flex-1 flex-col gap-3"
      >
        <TabsList className="w-fit">
          <TabsTrigger value="pending">待审批 {pending.length > 0 ? pending.length : ""}</TabsTrigger>
          <TabsTrigger value="all">全部记录</TabsTrigger>
        </TabsList>
        <div className="min-h-0 flex-1">
          <ApprovalRecords tab={tab} />
        </div>
      </Tabs>
    </PageShell>
  );
}

function Metric({
  label,
  value,
  hint,
  tone = "muted",
}: {
  label: string;
  value: React.ReactNode;
  hint?: string;
  tone?: "muted" | "amber" | "red" | "green";
}) {
  return (
    <div className="bg-card rounded-lg border px-3 py-2.5">
      <div className="text-muted-foreground text-[12px]">{label}</div>
      <div
        className={cn(
          "mt-1 font-mono text-xl leading-none tracking-tight",
          tone === "amber" && "text-tone-amber",
          tone === "red" && "text-destructive",
          tone === "green" && "text-tone-green",
        )}
      >
        {value}
      </div>
      {hint ? <div className="text-muted-foreground/70 mt-1 truncate text-[12px]">{hint}</div> : null}
    </div>
  );
}
