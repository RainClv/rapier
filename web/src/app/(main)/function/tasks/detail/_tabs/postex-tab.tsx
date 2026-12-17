"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  ArrowRightIcon,
  FootprintsIcon,
  KeyRoundIcon,
  PackageOpenIcon,
  ShieldOffIcon,
} from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { PostexCredential, PostexFoothold, PostexLoot, PostexSummary } from "@/lib/types";

import { PostexChain } from "./postex-chain";
import { PostexEntries } from "./postex-entries";
import { PostexSessions } from "./postex-sessions";
import { PostexWebshells } from "./postex-webshells";

// 后渗透工作台：账本是核心，命令回显收证是最关键信号——
//   态势（工件 0 时给行动召唤）→ 攻击链 → 会话与命令回显 → 操作入口（跳 C2 控制台）
//   → Webshell 管理 → 账本（立足点/凭据/外带）→ 入口画像（默认折叠）→ 清理。
//
// 三条不变量不变：自述 unverified / 凭据原文不入库 / 来源撤销即隐藏。
// 会话句柄与回显工件由 agent 的 postex_* 工具登记；命令可由 worker 实际发出并收证，
// 或经 C2 控制台（人工审批闸门）下发后自动收证。这里只做账本视图，下发操作集中到 /function/c2。

function expiryClass(expiresAt: string | null) {
  if (!expiresAt) return "text-amber-600";
  const diff = new Date(expiresAt).getTime() - Date.now();
  return diff < 3600_000 ? "text-red-600 font-medium" : "";
}

// DetailItem：账本条目统一的可展开详情行。标题行常驻，点击展开显示所有字段——
// 之前凭据/立足点/外带只露出一两个字段，完整指纹、来源意图、会话、时间都看不到。
function DetailItem({
  title,
  subtitle,
  badge,
  fields,
  expanded,
  onToggle,
}: {
  title: React.ReactNode;
  subtitle?: React.ReactNode;
  badge?: React.ReactNode;
  fields: [string, React.ReactNode][];
  expanded: boolean;
  onToggle: () => void;
}) {
  return (
    <div className="rounded-md border px-3 py-2 text-xs">
      <button type="button" className="flex w-full items-center justify-between gap-2 text-left" onClick={onToggle}>
        <span className="flex min-w-0 flex-wrap items-center gap-1.5">
          {badge}
          <span className="font-medium">{title}</span>
          {subtitle && <span className="text-muted-foreground">{subtitle}</span>}
        </span>
        <span className="text-muted-foreground shrink-0">{expanded ? "收起" : "详情"}</span>
      </button>
      {expanded && (
        <dl className="text-muted-foreground mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 border-t pt-2 text-[12px]">
          {fields.map(([k, v]) => (
            <React.Fragment key={k}>
              <dt className="whitespace-nowrap">{k}</dt>
              <dd className="min-w-0 font-mono break-all">{v ?? "—"}</dd>
            </React.Fragment>
          ))}
        </dl>
      )}
    </div>
  );
}

export function PostexTab({ taskId }: { taskId: string }) {
  const [summary, setSummary] = React.useState<PostexSummary | null>(null);
  const [footholds, setFootholds] = React.useState<PostexFoothold[]>([]);
  const [credentials, setCredentials] = React.useState<PostexCredential[]>([]);
  const [loot, setLoot] = React.useState<PostexLoot[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [expanded, setExpanded] = React.useState<string | null>(null);
  const sigRef = React.useRef("");

  React.useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const s = await api.postexSummary(taskId);
        if (cancelled) return;
        const sig = JSON.stringify(s);
        if (sig !== sigRef.current) {
          sigRef.current = sig;
          setSummary(s);
        }
        if (s.enabled) {
          const [cr, fh, lt] = await Promise.all([
            api.postexCredentials(taskId),
            api.postexFootholds(taskId),
            api.postexLoot(taskId),
          ]);
          if (cancelled) return;
          setCredentials(cr.items ?? []);
          setFootholds(fh.items ?? []);
          setLoot(lt.items ?? []);
        }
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

  const cleanAll = async () => {
    try {
      const r = await api.cleanAllFootholds(taskId);
      toast.success(`已登记 ${r.cleaned} 个立足点清理（未在目标机执行命令）`);
      const fh = await api.postexFootholds(taskId);
      setFootholds(fh.items ?? []);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "登记清理失败");
    }
  };

  if (loading || !summary) {
    return (
      <Card>
        <CardContent className="text-muted-foreground py-8 text-center text-sm">加载后渗透工作台…</CardContent>
      </Card>
    );
  }

  if (!summary.enabled) {
    return (
      <Card>
        <CardContent className="py-12 text-center">
          <ShieldOffIcon className="text-muted-foreground mx-auto mb-3 size-8" />
          <p className="text-sm font-medium">本任务未启用后渗透能力</p>
          <p className="text-muted-foreground mt-1 text-xs">在系统配置开启「后渗透能力」并选择完整/主动模式后可用</p>
        </CardContent>
      </Card>
    );
  }

  // 攻击链完成度：verified 工件（绿勾）与 fact 实测达成（蓝圈）都算走通。
  // 只看 verified 会让「全程 record_fact、没有工件」的任务明明打穿了却显示 0%——
  // fact 派生节点 source='fact' 且 outcome!=='blocked' 即实测达成，与链卡片口径一致。
  const chainNodes = summary.chain ?? [];
  const chainDone = chainNodes.filter(
    (n) => n.verification === "verified" || (n.source === "fact" && n.outcome !== "blocked"),
  ).length;
  const chainTotal = chainNodes.length || 7;
  const chainPct = Math.round((chainDone / chainTotal) * 100);

  return (
    <div className="flex flex-col gap-4">
      {/* A HERO：进度环 + 态势判断 + 关键指标——页面的视觉锚点 */}
      <Card className="relative overflow-hidden p-0">
        {/* 背景网格纹理：纯 CSS，随主题色走 */}
        <div
          className="pointer-events-none absolute inset-0 opacity-[0.35]"
          style={{
            backgroundImage:
              "linear-gradient(to right, color-mix(in oklch, var(--primary) 8%, transparent) 1px, transparent 1px), linear-gradient(to bottom, color-mix(in oklch, var(--primary) 8%, transparent) 1px, transparent 1px)",
            backgroundSize: "28px 28px",
            maskImage: "linear-gradient(to right, transparent, black 60%)",
          }}
        />
        <div className="relative flex flex-col gap-5 p-5 sm:flex-row sm:items-center sm:gap-7">
          {/* 进度环 */}
          <div
            className="relative flex size-24 shrink-0 items-center justify-center rounded-full sm:size-28"
            style={{
              background: `conic-gradient(var(--primary) ${chainPct}%, color-mix(in oklch, var(--primary) 12%, transparent) ${chainPct}%)`,
            }}
          >
            <div className="bg-card flex size-[76px] flex-col items-center justify-center rounded-full sm:size-[88px]">
              <span className="text-2xl font-bold tracking-tight tabular-nums">
                {chainPct}
                <span className="text-sm">%</span>
              </span>
              <span className="text-muted-foreground text-[12px]">攻击链</span>
            </div>
          </div>

          {/* 标题 + 判断 + 指标 */}
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold tracking-tight sm:text-xl">后渗透态势</h2>
              <Badge variant={chainDone >= chainTotal ? "default" : "outline"} className="text-[12px]">
                {chainDone}/{chainTotal} 环节已证实
              </Badge>
              {summary.pending_cleanup > 0 && (
                <Badge variant="destructive" className="gap-1 text-[12px]">
                  <AlertTriangleIcon className="size-3" /> {summary.pending_cleanup} 待清理
                </Badge>
              )}
            </div>
            <p className="text-muted-foreground mt-1 text-xs leading-relaxed">
              {summary.artifacts === 0 && chainDone === 0
                ? "尚未有工件或实测事实证明实质推进——拿到命令回显先收证，链条才会往前走。"
                : summary.artifacts === 0
                  ? `${chainDone} 个环节由实测事实推进（蓝圈，未获工件背书）。证据等级由工件派生，补 postex_cmd_record 收证才能升为已证实。`
                  : `${summary.artifacts} 份工件支撑当前链条。证据等级由工件派生，凭据原文不入库。`}
            </p>
            {/* 关键指标：大数字 + 细标签，替代原来一整行小字 */}
            <div className="mt-4 flex flex-wrap gap-x-7 gap-y-3">
              {[
                {
                  label: "工件",
                  n: summary.artifacts,
                  href: "#postex-sessions",
                  tone: summary.artifacts === 0 ? "text-tone-amber" : "text-tone-green",
                },
                { label: "立足点", n: summary.footholds, href: "#postex-footholds", tone: "text-foreground" },
                { label: "凭据", n: summary.credentials, href: "#postex-credentials", tone: "text-tone-cyan" },
                { label: "会话", n: summary.sessions, href: "#postex-sessions", tone: "text-foreground" },
                { label: "Webshell", n: summary.webshells ?? 0, href: "#postex-webshells", tone: "text-foreground" },
                { label: "入口", n: summary.entries ?? 0, href: "#postex-entries", tone: "text-muted-foreground" },
              ].map((s) => (
                <a
                  key={s.label}
                  href={s.href}
                  className="group flex flex-col gap-0.5 hover:underline hover:underline-offset-4"
                >
                  <span className={`font-mono text-xl leading-none font-semibold tabular-nums ${s.tone}`}>{s.n}</span>
                  <span className="text-muted-foreground group-hover:text-foreground text-[12px]">{s.label}</span>
                </a>
              ))}
              {summary.loot > 0 && (
                <a href="#postex-loot" className="group flex flex-col gap-0.5 hover:underline">
                  <span className="font-mono text-xl leading-none font-semibold tabular-nums">{summary.loot}</span>
                  <span className="text-muted-foreground text-[12px]">外带</span>
                </a>
              )}
            </div>
          </div>
        </div>
        {summary.artifacts === 0 && chainDone === 0 && (
          <a
            href="#postex-sessions"
            className="border-tone-amber/30 bg-tone-amber/5 hover:bg-tone-amber/10 relative flex items-center gap-2 border-t px-5 py-2.5 text-xs transition-colors"
          >
            <AlertTriangleIcon className="text-tone-amber size-3.5 shrink-0" />
            <span className="text-muted-foreground flex-1">
              还没有任何命令回显工件。拿到 id / whoami / 配置 / 凭据后，务必用{" "}
              <code className="text-foreground font-mono">postex_cmd_record</code> 收证——只记 fact
              不算证据，攻击链会停在入口。
            </span>
            <span className="text-tone-amber font-medium">
              去收证 <ArrowRightIcon className="inline size-3" />
            </span>
          </a>
        )}
      </Card>

      {/* B 攻击链 */}
      <PostexChain taskId={taskId} nodes={summary.chain ?? []} />

      {/* C 会话与命令回显（核心推进信号，紧跟攻击链）——主工作区高亮 */}
      <section className="ring-primary/20 bg-primary/[0.02] relative rounded-xl p-1 ring-1">
        <span className="bg-primary text-primary-foreground absolute -top-2.5 left-4 z-10 rounded-full px-2 py-0.5 text-[12px] font-medium">
          主工作区 · 命令回显收证
        </span>
        <div id="postex-sessions">
          <PostexSessions taskId={taskId} />
        </div>
      </section>

      {/* D Webshell 管理（手工 + agent 双通道登记） */}
      <div id="postex-webshells">
        <PostexWebshells taskId={taskId} />
      </div>

      {/* E 立足点 / 凭据 / 外带（items-start：空卡按内容收高，不被 grid 拉成等高空白） */}
      <div id="postex-footholds" className="grid items-start gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <FootprintsIcon className="size-4" /> 立足点
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {footholds.length === 0 ? (
              <p className="text-muted-foreground text-xs">暂无立足点</p>
            ) : (
              footholds.map((f) => (
                <DetailItem
                  key={f.id}
                  title={`${f.mechanism} · ${f.target_host}`}
                  badge={
                    <Badge
                      variant={
                        f.cleanup_state === "pending"
                          ? "destructive"
                          : f.cleanup_state === "cleaned"
                            ? "default"
                            : "secondary"
                      }
                      className="text-[12px]"
                    >
                      {f.cleanup_state}
                    </Badge>
                  }
                  expanded={expanded === `fh-${f.id}`}
                  onToggle={() => setExpanded((e) => (e === `fh-${f.id}` ? null : `fh-${f.id}`))}
                  fields={[
                    ["位置", f.location || "—"],
                    [
                      "到期",
                      <span key="expiry" className={expiryClass(f.expires_at)}>
                        {f.expires_at ? new Date(f.expires_at).toLocaleString() : "无到期"}
                      </span>,
                    ],
                    ["来源意图", f.source_intent_id ? `#${f.source_intent_id}` : "—"],
                    ["会话", f.session_id ? `#${f.session_id}` : "—"],
                    ["清理引用", f.cleanup_ref || "—"],
                    ["撤销时间", f.revoked_at ? new Date(f.revoked_at).toLocaleString() : "—"],
                    ["登记时间", f.created_at ? new Date(f.created_at).toLocaleString() : "—"],
                  ]}
                />
              ))
            )}
          </CardContent>
        </Card>

        <Card id="postex-credentials">
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRoundIcon className="size-4" /> 凭据
            </CardTitle>
            <CardDescription className="text-[12px]">原文不存储，仅 SHA-256 指纹与引用</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {credentials.length === 0 ? (
              <p className="text-muted-foreground text-xs">暂无凭据</p>
            ) : (
              credentials.map((c) => (
                <DetailItem
                  key={c.id}
                  title={c.kind}
                  subtitle={c.scope}
                  badge={
                    c.used_for_lateral ? (
                      <Badge variant="outline" className="text-[12px]">
                        已用于横向
                      </Badge>
                    ) : undefined
                  }
                  expanded={expanded === `cr-${c.id}`}
                  onToggle={() => setExpanded((e) => (e === `cr-${c.id}` ? null : `cr-${c.id}`))}
                  fields={[
                    ["完整指纹", c.fingerprint || "—"],
                    ["引用/说明", c.ref || "—"],
                    ["来源意图", c.source_intent_id ? `#${c.source_intent_id}` : "—"],
                    ["会话", c.session_id ? `#${c.session_id}` : "—"],
                    ["撤销时间", c.revoked_at ? new Date(c.revoked_at).toLocaleString() : "—"],
                    ["登记时间", c.created_at ? new Date(c.created_at).toLocaleString() : "—"],
                  ]}
                />
              ))
            )}
          </CardContent>
        </Card>

        <Card id="postex-loot">
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <PackageOpenIcon className="size-4" /> 外带回执
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {loot.length === 0 ? (
              <p className="text-muted-foreground text-xs">暂无外带记录</p>
            ) : (
              loot.map((l) => (
                <DetailItem
                  key={l.id}
                  title={l.label}
                  badge={
                    <span className={l.integrity_ok ? "text-emerald-600 dark:text-emerald-400" : "text-destructive"}>
                      {l.integrity_ok ? "✓ 一致" : "✗ 不一致"}
                    </span>
                  }
                  expanded={expanded === `lt-${l.id}`}
                  onToggle={() => setExpanded((e) => (e === `lt-${l.id}` ? null : `lt-${l.id}`))}
                  fields={[
                    ["类型", l.kind || "—"],
                    ["预览", l.redacted_preview || "—"],
                    ["信道", l.channel || "—"],
                    ["大小", l.size_bytes ? `${l.size_bytes} B` : "—"],
                    [
                      "SHA256 前/后",
                      `${(l.sha256_before || "—").slice(0, 16)} / ${(l.sha256_after || "—").slice(0, 16)}`,
                    ],
                    ["回执哈希", l.receipt_hash || "—"],
                    ["来源意图", l.source_intent_id ? `#${l.source_intent_id}` : "—"],
                    ["会话", l.session_id ? `#${l.session_id}` : "—"],
                    ["时间", l.created_at ? new Date(l.created_at).toLocaleString() : "—"],
                  ]}
                />
              ))
            )}
          </CardContent>
        </Card>
      </div>

      {/* F 入口画像（默认折叠：背景面，不占首屏） */}
      <div id="postex-entries">
        <PostexEntries taskId={taskId} defaultCollapsed />
      </div>

      {/* G 清理 */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">清理</CardTitle>
          <CardDescription className="text-xs">仅登记清理状态，不会在目标机执行命令</CardDescription>
        </CardHeader>
        <CardContent>
          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button variant="destructive" disabled={summary.pending_cleanup === 0}>
                <ShieldOffIcon className="mr-2 size-4" />
                批量登记清理（{summary.pending_cleanup}）
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>批量登记立足点清理</AlertDialogTitle>
                <AlertDialogDescription>
                  将 {summary.pending_cleanup} 个待清理立足点标记为已登记清理。此操作只改平台账本状态，
                  不会在目标机执行任何清理命令，实际处置需人工完成。
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>取消</AlertDialogCancel>
                <AlertDialogAction onClick={() => void cleanAll()}>确认登记</AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </CardContent>
      </Card>
    </div>
  );
}
