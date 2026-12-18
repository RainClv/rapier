"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { PageShell } from "@/components/shell/page-shell";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { uniqueFindingAssets } from "@/lib/finding-assets";
import { type StatusDomain, statusMeta } from "@/lib/status";
import type { Finding, FindingStatus, Severity } from "@/lib/types";

import { FindingLineageView } from "./lineage";
import { FindingPostexArtifacts } from "./postex-artifacts";
import { FindingReportPanel } from "./report-panel";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN");
}

// 严重等级与处理状态只保留一个编辑入口：header 上的徽标本身就是下拉触发器。
// 原来右栏状态卡里还有一份同样的 Select，同一字段摆两处入口，用户第一反应是
// 「改哪个才算数」——而详情页的 header 是每个 Tab 都在的，右栏只在概览里。
function StatusSelect({
  domain,
  value,
  options,
  disabled,
  onChange,
  hint,
}: {
  domain: StatusDomain;
  value: string;
  options: readonly string[];
  disabled?: boolean;
  onChange: (next: string) => void;
  hint?: string;
}) {
  if (disabled) {
    return <StatusBadge domain={domain} value={value} dot />;
  }
  return (
    <Select value={value} onValueChange={onChange}>
      {/* 触发器零内边距、只留徽标本体：它读起来必须还是一枚状态徽标，否则
          header 会出现一排看起来像表单控件的框，抢走标题的注意力。小箭头是
          唯一的「可点」暗示，所以不能一起藏掉。 */}
      <SelectTrigger
        size="sm"
        aria-label={hint}
        title={hint}
        className="h-6 w-auto gap-0 rounded-md border-0 bg-transparent p-0 shadow-none hover:bg-muted/60 focus-visible:ring-2 [&>svg]:-ml-0.5 [&>svg]:size-3 [&>svg]:opacity-50"
      >
        <StatusBadge domain={domain} value={value} dot />
      </SelectTrigger>
      <SelectContent position="popper" align="start">
        <SelectGroup>
          {options.map((opt) => (
            <SelectItem key={opt} value={opt}>
              {statusMeta(domain, opt).label}
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  );
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const from = searchParams.get("from") ?? "";
  const sub = searchParams.get("sub") ?? "";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  // ?tab=report 让旧报告页重定向与任务侧报告入口直接落到第三标签。
  const [tab, setTab] = React.useState(() => (searchParams.get("tab") === "report" ? "report" : "overview"));

  // 标签切换写回 URL，刷新后仍停在原标签；保留 id / context_task / from。
  const changeTab = React.useCallback((next: string) => {
    setTab(next);
    if (typeof window === "undefined") return;
    const params = new URLSearchParams(window.location.search);
    if (next === "overview") params.delete("tab");
    else params.set("tab", next);
    const qs = params.toString();
    window.history.replaceState(null, "", `${window.location.pathname}${qs ? `?${qs}` : ""}`);
  }, []);

  const load = React.useCallback(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    api
      .getFinding(id, contextTaskId || undefined)
      .then((f) => setFinding(f))
      .catch(() => setFinding(null))
      .finally(() => setLoaded(true));
  }, [contextTaskId, id]);
  React.useEffect(() => {
    load();
  }, [load]);

  // URL 带 tab=report（旧报告页重定向）时同步到第三标签，兼容组件复用。
  React.useEffect(() => {
    const t = searchParams.get("tab");
    if (t === "report" || t === "lineage") setTab(t);
  }, [searchParams]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(`严重等级已改为「${statusMeta("severity", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error(`更新失败：${(e as Error).message}`);
      }
    },
    [finding, id],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(`处理状态已改为「${statusMeta("finding", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error(`更新失败：${(e as Error).message}`);
      }
    },
    [finding, id],
  );

  // 返回目标按来源还原：从任务详情「漏洞与复测」进来就回到同一个 view/sub，
  // 从治理与报告进来仍回到 report，其余（全局漏洞列表）回到列表页。
  const backIsTaskReport = from === "task-report" && !!contextTaskId;
  const backIsTaskFindings = from === "task-findings" && !!contextTaskId;
  const findingsSub = sub === "retests" ? "retests" : "findings";
  let backLabel = "返回漏洞列表";
  let backHref = "/function/findings";
  if (backIsTaskReport) {
    backLabel = "返回治理与报告";
    backHref = `/function/tasks/detail?id=${encodeURIComponent(contextTaskId)}&view=report`;
  } else if (backIsTaskFindings) {
    backLabel = "返回漏洞与复测";
    backHref = `/function/tasks/detail?id=${encodeURIComponent(contextTaskId)}&view=findings&sub=${findingsSub}`;
  }

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `未找到漏洞 ${id}` : "加载中…"}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href={backHref}>
              <ArrowLeftIcon /> {backLabel}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const title = finding.name || finding.vulnclass || "未分类";
  // 资产按 id 去重后再渲染：同一 id 出现两次会重复 key，页面上也是同一资产两遍。
  const assets = uniqueFindingAssets(finding.assets);
  const taskHref = finding.task_id
    ? `/function/tasks/detail?id=${encodeURIComponent(finding.task_id)}${from === "task-report" ? "&view=report" : ""}`
    : "";

  return (
    <PageShell mode="fullHeight">
      <Tabs value={tab} onValueChange={changeTab} className="flex min-h-0 flex-1 flex-col gap-0">
        {/* 紧凑头部：身份 + 主操作。严重度/状态/验证等编辑能力移到右侧栏，
          避免一排下拉与徽标挤在一起、窄屏换行成几排。 */}
        <header className="sticky top-0 z-10 flex shrink-0 flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
          <div className="flex items-start gap-2">
            <Button asChild variant="ghost" size="icon" className="mt-0.5 size-7">
              <Link href={backHref} title={backLabel}>
                <ArrowLeftIcon />
              </Link>
            </Button>
            <div className="min-w-0 flex-1">
              <div className="flex min-w-0 items-center gap-1.5">
                <ShieldAlertIcon className="size-4 shrink-0 text-muted-foreground" />
                <h1 className="min-w-0 truncate text-sm font-semibold" title={title}>
                  {title}
                </h1>
                <code className="shrink-0 rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                  #{finding.id}
                </code>
                {finding.inherited && finding.source_task_id && (
                  <Badge variant="outline" className="shrink-0">
                    来源任务 #{finding.source_task_id} · 只读
                  </Badge>
                )}
              </div>
              <div className="text-muted-foreground mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">
                {finding.task_id ? (
                  <Link
                    href={taskHref}
                    className="text-primary inline-flex max-w-[24rem] items-center gap-1 hover:underline"
                    title={finding.task_description}
                  >
                    <span className="truncate">{finding.task_description || `任务 #${finding.task_id}`}</span>
                    <ArrowUpRightIcon className="size-3 shrink-0" />
                  </Link>
                ) : (
                  <span>任务已删除</span>
                )}
                <span className="tabular-nums" title="发现时间">
                  {fmtTime(finding.ts)}
                </span>
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              {finding.report_stale ? (
                <Badge
                  variant="outline"
                  className="border-amber-500/60 text-tone-amber"
                  title="证据已变更，报告内容可能已过时"
                >
                  报告待更新
                </Badge>
              ) : null}
            </div>
          </div>
          <TabsList>
            <TabsTrigger value="overview">概览</TabsTrigger>
            <TabsTrigger value="lineage">链路图</TabsTrigger>
            <TabsTrigger value="report">报告</TabsTrigger>
          </TabsList>
        </header>

        {/* Tab content —— fullHeight 页的外壳 overflow-hidden，滚动只在这个分栏里发生；
            min-h-0 让它在 flex 列里可被压缩到内容高度并产生滚动条，否则内容会被直接裁掉。 */}
        <div className="min-h-0 flex-1 overflow-y-auto p-4 lg:p-6">
          {/* 概览：只描述漏洞——摘要/元信息 + 证据与流量。 */}
          <TabsContent value="overview" className="mt-0">
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_20rem]">
              {/* 左主区：证据与流量（关联流量 / 证据原文）。 */}
              <div className="min-w-0">
                <Card className="gap-0 overflow-hidden py-0">
                  <Tabs defaultValue="traffic">
                    <CardHeader className="flex-row items-center justify-between gap-2 border-b py-2">
                      <CardTitle className="text-sm">证据与流量</CardTitle>
                      <TabsList>
                        <TabsTrigger value="traffic">关联流量</TabsTrigger>
                        <TabsTrigger value="evidence">证据原文</TabsTrigger>
                        <TabsTrigger value="postex">后渗透工件</TabsTrigger>
                      </TabsList>
                    </CardHeader>
                    <CardContent className="p-0">
                      <TabsContent value="traffic" className="mt-0 p-3">
                        <FindingTrafficPanel
                          key={id}
                          findingId={id}
                          contextTask={contextTaskId || undefined}
                          readOnly={finding.inherited}
                          onChanged={load}
                        />
                      </TabsContent>
                      <TabsContent value="evidence" className="mt-0 p-3">
                        <p className="text-muted-foreground mb-2 text-xs">
                          {finding.verification === "verified"
                            ? finding.verification_note?.startsWith("retest:")
                              ? "已由独立复测确认。"
                              : finding.verification_note?.startsWith("review:")
                                ? "已由独立复核重放确认。"
                                : "已绑定可复现的流量证据（proof / verification）。"
                            : finding.verification === "untestable"
                              ? "已做过独立复核，但被环境/凭据/网络位置挡住，无法判定——这不等于漏洞不存在；阻塞解除后可重新复核。"
                              : "尚未绑定 proof 流量，也未经过独立复核确认：下面的内容只是上报者的自述。"}
                        </p>
                        {finding.evidence ? (
                          <pre className="max-h-[52vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                            {finding.evidence}
                          </pre>
                        ) : (
                          <p className="text-muted-foreground text-sm">（无证据）</p>
                        )}
                      </TabsContent>
                      <TabsContent value="postex" className="mt-0 p-3">
                        <FindingPostexArtifacts taskId={finding.task_id || contextTaskId} findingId={finding.id} />
                      </TabsContent>
                    </CardContent>
                  </Tabs>
                </Card>
              </div>

              {/* 右侧栏：状态编辑 + 元信息 + 补丁草案。窄屏时落到主区下方。 */}
              <aside className="flex min-w-0 flex-col gap-4">
                <Card className="gap-2 py-0">
                  <CardHeader className="py-2">
                    <CardTitle className="text-sm">当前状态</CardTitle>
                  </CardHeader>
                  <CardContent className="flex flex-col gap-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted-foreground">严重等级</span>
                      <StatusSelect
                        domain="severity"
                        value={finding.severity}
                        options={SEVERITIES}
                        disabled={finding.inherited}
                        hint={finding.inherited ? "继承的漏洞只读，请到来源任务修改" : "点击修改严重等级"}
                        onChange={(v) => void changeSeverity(v as Severity)}
                      />
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted-foreground">处理状态</span>
                      <StatusSelect
                        domain="finding"
                        value={finding.status}
                        options={FINDING_STATUSES}
                        disabled={finding.inherited}
                        hint={finding.inherited ? "继承的漏洞只读，请到来源任务修改" : "点击修改处理状态"}
                        onChange={(v) => void changeStatus(v as FindingStatus)}
                      />
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted-foreground">验证状态</span>
                      <StatusBadge domain="verification" value={finding.verification ?? "unverified"} dot />
                    </div>
                  </CardContent>
                </Card>

                <Card className="gap-2 py-0">
                  <CardHeader className="py-2">
                    <CardTitle className="text-sm">元信息</CardTitle>
                  </CardHeader>
                  <CardContent className="flex flex-col gap-2 text-xs">
                    <div className="flex flex-col gap-1">
                      <span className="text-muted-foreground">漏洞类型</span>
                      {finding.vulnclass ? (
                        <code className="rounded bg-muted px-1.5 py-1 font-mono text-[12px] break-words text-foreground">
                          {finding.vulnclass}
                        </code>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </div>
                    <div className="flex flex-col gap-1">
                      <span className="text-muted-foreground">涉及资产</span>
                      {assets.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {assets.map((a) => (
                            <code
                              key={a.id}
                              className="max-w-full truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[12px] text-foreground"
                              title={`${a.type} · ${a.label}`}
                            >
                              {a.label}
                            </code>
                          ))}
                        </div>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </div>
                    {finding.summary ? (
                      <div className="flex flex-col gap-1">
                        <span className="text-muted-foreground">摘要</span>
                        <p className="text-[12px] leading-relaxed whitespace-pre-wrap">{finding.summary}</p>
                      </div>
                    ) : null}
                  </CardContent>
                </Card>

                {finding.patch_draft ? (
                  <Card className="gap-2 py-0">
                    <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 py-2">
                      <CardTitle className="text-sm">补丁草案</CardTitle>
                      <Badge variant="outline" title="补丁只在隔离副本验证，绝不写回用户仓库">
                        可审阅 · 未应用
                      </Badge>
                    </CardHeader>
                    <CardContent className="flex flex-col gap-2 text-[12px]">
                      <div className="grid grid-cols-[auto_1fr] gap-x-2 gap-y-1">
                        <span className="text-muted-foreground">源码位置</span>
                        <span className="font-mono break-all">
                          {finding.patch_draft.file}:{finding.patch_draft.line}
                        </span>
                        <span className="text-muted-foreground">修复口径</span>
                        <span>{finding.patch_draft.remediation || "按漏洞类型修复并复测确认"}</span>
                        {finding.patch_draft.verify_note ? (
                          <>
                            <span className="text-muted-foreground">验证说明</span>
                            <span>{finding.patch_draft.verify_note}</span>
                          </>
                        ) : null}
                      </div>
                      <p className="text-muted-foreground">
                        静态草案只是修复建议，不代表漏洞已修复；由工件比对派生结论（fixed / inconclusive）。
                      </p>
                    </CardContent>
                  </Card>
                ) : null}
              </aside>
            </div>
          </TabsContent>

          <TabsContent value="lineage" className="mt-0">
            <FindingLineageView findingId={finding.id} />
          </TabsContent>

          <TabsContent value="report" className="mt-0">
            <FindingReportPanel
              findingId={id}
              contextTaskId={contextTaskId}
              from={from}
              finding={finding}
              onChanged={load}
            />
          </TabsContent>
        </div>
      </Tabs>
    </PageShell>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
