"use client";

import { useState } from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { ArrowLeft, ListChecks, Radar, Search, ShieldAlert } from "lucide-react";

import { RapierLogo } from "@/components/rapier-logo";
import { Button } from "@/components/ui/button";
import { getWorkMode, workModeDestination } from "@/lib/work-mode";

/** 404 页可搜索的页面目录（名称 + 路由），命中后直达。 */
const PAGE_CATALOG: { name: string; url: string; keywords: string }[] = [
  { name: "总览", url: "/dashboard", keywords: "dashboard 总览 概览" },
  { name: "任务", url: "/function/tasks", keywords: "tasks 任务" },
  { name: "对话", url: "/chat", keywords: "chat 对话" },
  { name: "资产", url: "/function/assets", keywords: "assets 资产" },
  { name: "漏洞", url: "/function/findings", keywords: "findings 漏洞" },
  { name: "流量", url: "/function/traffic", keywords: "traffic 流量" },
  { name: "C2 控制", url: "/function/c2", keywords: "c2" },
  { name: "审批中心", url: "/system/approvals", keywords: "approvals 审批" },
  { name: "模型与 Agent", url: "/system/llm", keywords: "llm 模型 agent" },
  { name: "工具", url: "/system/tools", keywords: "tools 工具" },
  { name: "MCP", url: "/system/mcp", keywords: "mcp" },
  { name: "技能", url: "/skills", keywords: "skills 技能" },
  { name: "知识库", url: "/knowledge", keywords: "knowledge 知识库" },
  { name: "漏洞情报", url: "/function/intel", keywords: "intel 情报" },
  { name: "系统配置", url: "/system/settings", keywords: "settings 配置 主题 外观" },
  { name: "系统日志", url: "/system/logs", keywords: "logs 日志" },
  { name: "通知推送", url: "/system/notify", keywords: "notify 通知" },
  { name: "风控与规则", url: "/system/intercept", keywords: "intercept 风控 规则" },
  { name: "代码审计", url: "/codeaudit", keywords: "codeaudit 审计" },
];

// 404 也走控制台口径：主题化外壳 + 告警色，避免出现模板默认的英文占位页。
// 返回入口按当前工作模式动态决定：渗透 → /dashboard，审计 → /codeaudit。
export default function NotFound() {
  const router = useRouter();
  const [query, setQuery] = useState("");
  const target = workModeDestination(getWorkMode());
  const isAudit = target.startsWith("/codeaudit");

  const q = query.trim().toLowerCase();
  const matches = q
    ? PAGE_CATALOG.filter((p) => p.name.toLowerCase().includes(q) || p.keywords.includes(q)).slice(0, 5)
    : [];

  function submit(e: React.FormEvent) {
    e.preventDefault();
    if (matches.length > 0) router.push(matches[0].url);
  }

  return (
    <div className="authx-shell flex min-h-dvh flex-col items-center justify-center gap-6 px-6 py-10 text-center">
      <div className="authx-lockup" role="img" aria-label="RAPIER">
        <RapierLogo variant="mark" size={72} label="" className="authx-lockup__mark" />
        <span aria-hidden className="authx-lockup__word">
          RAPIER
        </span>
      </div>

      <div className="authx-badge">
        <ShieldAlert className="size-4" />
        <span>404 / ROUTE NOT FOUND</span>
      </div>

      <div className="space-y-3">
        <h1 className="font-mono text-6xl font-semibold tracking-[0.18em] text-primary">404</h1>
        <p className="text-lg font-medium">页面走丢了</p>
        <p className="text-muted-foreground max-w-sm text-sm leading-relaxed">
          请求的页面未在路由表中注册，或已被移动。旧路由大多有兼容跳转，可从侧栏进入，或直接搜索页面。
        </p>
      </div>

      <form onSubmit={submit} className="relative w-full max-w-sm">
        <Search className="text-muted-foreground pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2" />
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="搜索页面或任务…"
          aria-label="搜索页面"
          className="authx-inputgroup h-10 w-full rounded-lg border pr-3 pl-9 text-sm outline-none"
        />
        {matches.length > 0 && (
          <div className="authx-glass absolute inset-x-0 top-12 z-20 overflow-hidden rounded-lg p-1 text-left">
            {matches.map((m) => (
              <button
                key={m.url}
                type="button"
                onClick={() => router.push(m.url)}
                className="hover:bg-primary/10 flex w-full items-center justify-between rounded-md px-3 py-2 text-sm"
              >
                <span>{m.name}</span>
                <span className="text-muted-foreground font-mono text-[12px]">{m.url}</span>
              </button>
            ))}
          </div>
        )}
      </form>

      <div className="flex flex-wrap items-center justify-center gap-3">
        <Link prefetch={false} replace href={target}>
          <Button className="authx-cta">
            <ArrowLeft className="size-4" />
            {isAudit ? "返回代码审计平台" : "返回总览"}
          </Button>
        </Link>
        <Link prefetch={false} replace href="/function/tasks">
          <Button variant="outline" className="authx-ghost-btn">
            <ListChecks className="size-4" />
            返回任务
          </Button>
        </Link>
      </div>

      <p className="text-muted-foreground flex items-center gap-1.5 font-mono text-[12px] tracking-[0.1em]">
        <Radar className="size-3" />
        当前平台 · {isAudit ? "代码审计" : "渗透测试"}
      </p>
    </div>
  );
}
