"use client";

// 审批规则成长性面板：把「模型兜底 → 候选形态 → 确定性规则」这条回路摊开给用户看。
//
// 三块：
//  1. 摘要一行：模型裁决占比 / 成长规则命中 / 已提升规则数——回答「模型兜底的工作
//     有没有真的变少」；
//  2. 候选表：每个形态的状态、样本数（allows/asks/denies）、一致率、是否可自动提升；
//  3. 人工处置：pending_review / rejected 的候选可以手动「提升」「重新观察」「忽略」。
//
// 每个形态行可以展开：行内展开显示全部信息（完整正则、全部样例命令、时间戳、
// 关联规则），也可点「详情」在弹窗里看同样内容的宽版——长正则与多行命令在表格
// 里会被截断，展开/详情是唯一能看到全文的入口。

import * as React from "react";

import { CheckIcon, ChevronDownIcon, ChevronRightIcon, CopyIcon, RefreshCwIcon, SproutIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { GrowthCandidate, GrowthSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

const STATUS_LABEL: Record<string, { label: string; cls: string }> = {
  observing: { label: "观察中", cls: "text-tone-blue border-tone-blue/40 bg-tone-blue/10" },
  pending_review: { label: "待确认", cls: "text-tone-amber border-tone-amber/40 bg-tone-amber/10" },
  promoted: { label: "已提升", cls: "text-tone-green border-tone-green/40 bg-tone-green/10" },
  rejected: { label: "已拒绝", cls: "text-tone-red border-tone-red/40 bg-tone-red/10" },
  demoted: { label: "已降级", cls: "text-tone-slate border-tone-slate/40 bg-tone-slate/10" },
};

function statusBadge(status: string) {
  const s = STATUS_LABEL[status] ?? { label: status, cls: "" };
  return (
    <span className={cn("inline-flex items-center rounded-full border px-2 py-0.5 text-[12px] font-medium", s.cls)}>
      {s.label}
    </span>
  );
}

function fmtTime(iso: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("zh-CN", { hour12: false });
}

// 复制到剪贴板（带降级），用于复制完整正则或样例命令。
async function copyText(text: string, label: string) {
  try {
    await navigator.clipboard.writeText(text);
    toast.success(`已复制${label}`);
  } catch {
    toast.error("复制失败：浏览器未授予剪贴板权限");
  }
}

// 代码块：完整显示不截断，长内容可横向滚动。
function CodeBlock({ text, onCopy }: { text: string; onCopy?: () => void }) {
  return (
    <div className="relative">
      <pre className="bg-muted/40 max-h-64 overflow-auto rounded-md border p-2 pr-8 font-mono text-[11px] leading-relaxed break-all whitespace-pre-wrap">
        {text}
      </pre>
      {onCopy && (
        <Button
          variant="ghost"
          size="icon"
          className="absolute top-1 right-1 h-6 w-6"
          onClick={onCopy}
          title="复制"
          aria-label="复制"
        >
          <CopyIcon className="size-3" />
        </Button>
      )}
    </div>
  );
}

// 形态详情主体：行内展开与弹窗共用。
function CandidateDetail({ c }: { c: GrowthCandidate }) {
  const samples = c.samples_json ?? [];
  return (
    <div className="space-y-3 text-[12px]">
      <div className="grid gap-x-4 gap-y-1.5 sm:grid-cols-2">
        <div>
          <span className="text-muted-foreground">shape_key：</span>
          <code className="font-mono">{c.shape_key}</code>
        </div>
        <div>
          <span className="text-muted-foreground">状态：</span>
          {statusBadge(c.status)}
        </div>
        <div>
          <span className="text-muted-foreground">规则名：</span>
          {c.shape_name}
        </div>
        <div>
          <span className="text-muted-foreground">动作：</span>
          <code className="font-mono">{c.action}</code>
        </div>
        <div>
          <span className="text-muted-foreground">样本 / allow / ask / deny：</span>
          <span className="tabular-nums">
            {c.samples} / {c.allows} / {c.asks} / {c.denies}
          </span>
        </div>
        <div>
          <span className="text-muted-foreground">自动提升：</span>
          {c.auto_promotable ? "可自动（样本达标直接建规则）" : "需人工确认"}
        </div>
        <div>
          <span className="text-muted-foreground">关联规则：</span>
          {c.rule_id ? <code className="font-mono">#{c.rule_id}</code> : "—"}
        </div>
        <div>
          <span className="text-muted-foreground">最近观察：</span>
          {fmtTime(c.updated_at)}
        </div>
        <div className="sm:col-span-2">
          <span className="text-muted-foreground">首次观察：</span>
          {fmtTime(c.created_at)}
        </div>
      </div>

      <div>
        <div className="text-muted-foreground mb-1">规则消息：</div>
        <p className="leading-relaxed">{c.message}</p>
      </div>

      <div>
        <div className="text-muted-foreground mb-1">完整正则（作用于归一化后的命令骨架）：</div>
        <CodeBlock text={c.pattern} onCopy={() => void copyText(c.pattern, "正则")} />
      </div>

      <div>
        <div className="text-muted-foreground mb-1">样例命令（最近 {samples.length} 条，原始命令单行化）：</div>
        {samples.length === 0 ? (
          <p className="text-muted-foreground">暂无样例</p>
        ) : (
          <ol className="space-y-1.5">
            {samples.map((s, i) => (
              <li key={i} className="flex gap-2">
                <span className="text-muted-foreground w-4 shrink-0 text-right tabular-nums">{i + 1}</span>
                <div className="min-w-0 flex-1">
                  <CodeBlock text={s} onCopy={() => void copyText(s, `第 ${i + 1} 条样例`)} />
                </div>
              </li>
            ))}
          </ol>
        )}
      </div>
    </div>
  );
}

export function GrowthPanel() {
  const [data, setData] = React.useState<{ candidates: GrowthCandidate[]; summary: GrowthSummary } | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState<string | null>(null);
  // 行内展开的 shape_key 集合（可多行同时展开）。
  const [expanded, setExpanded] = React.useState<Set<string>>(new Set());
  // 弹窗详情的当前候选。
  const [detail, setDetail] = React.useState<GrowthCandidate | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setData(await api.interceptGrowth(7));
    } catch (e) {
      toast.error(`读取成长性数据失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  function toggle(shape: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(shape)) next.delete(shape);
      else next.add(shape);
      return next;
    });
  }

  async function act(shape: string, action: "approve" | "reject" | "reset") {
    setBusy(shape);
    try {
      await api.interceptGrowthAction(shape, action);
      toast.success(
        action === "approve" ? "已提升为确定性 allow 规则" : action === "reject" ? "已忽略该形态" : "已回到观察中",
      );
      await load();
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    } finally {
      setBusy(null);
    }
  }

  if (loading && !data) {
    return (
      <Card>
        <CardContent className="text-muted-foreground flex items-center gap-2 p-3 text-xs">
          <RefreshCwIcon className="size-3 animate-spin" />
          读取成长性数据…
        </CardContent>
      </Card>
    );
  }
  if (!data) return null;
  const { candidates, summary } = data;

  return (
    <Card>
      <CardContent className="space-y-3 p-3">
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px]">
            <span className="flex items-center gap-1.5 text-sm font-medium">
              <SproutIcon className="text-tone-green size-4" />
              规则成长
              <span className="text-muted-foreground font-mono font-normal">近 7 天</span>
            </span>
            <span className="text-muted-foreground">
              模型裁决占比 <span className="text-foreground font-medium tabular-nums">{summary.model_share_pct}%</span>
            </span>
            <span className="text-muted-foreground">
              成长规则命中 <span className="text-foreground font-medium tabular-nums">{summary.growth_hits}</span>
              <span className="ml-1">（省下 {summary.model_calls_saved} 次模型调用）</span>
            </span>
            <span className="text-muted-foreground">
              已提升 <span className="text-foreground font-medium tabular-nums">{summary.promoted_rules}</span> 条
            </span>
            <span className="text-muted-foreground">
              候选 <span className="text-foreground font-medium tabular-nums">{candidates.length}</span> 个
            </span>
          </div>
          <Button
            variant="ghost"
            size="sm"
            className="h-6 px-1.5 text-xs"
            onClick={() => void load()}
            disabled={loading}
          >
            <RefreshCwIcon className={cn("size-3", loading && "animate-spin")} />
            刷新
          </Button>
        </div>

        {candidates.length === 0 ? (
          <p className="text-muted-foreground text-[12px] leading-relaxed">
            还没有候选形态。模型每次对「规则没覆盖到」的调用给出 allow 时，会按命令形态计数；同一形态累计 8 次且全部
            allow，可自动提升的形态会直接变成确定性 allow 规则，此后同类调用不再调模型。
          </p>
        ) : (
          <Collapsible defaultOpen>
            <div className="flex items-center justify-between">
              <CollapsibleTrigger className="text-muted-foreground hover:text-foreground text-[12px]">
                查看候选形态（{candidates.length}）
              </CollapsibleTrigger>
              <Button
                variant="ghost"
                size="sm"
                className="h-6 px-1.5 text-[12px]"
                onClick={() =>
                  setExpanded(
                    expanded.size === candidates.length ? new Set() : new Set(candidates.map((c) => c.shape_key)),
                  )
                }
              >
                {expanded.size === candidates.length ? "全部收起" : "全部展开"}
              </Button>
            </div>
            <CollapsibleContent className="mt-2">
              <div className="overflow-x-auto rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-8 text-[12px]" />
                      <TableHead className="text-[12px]">形态</TableHead>
                      <TableHead className="w-20 text-[12px]">状态</TableHead>
                      <TableHead className="w-14 text-[12px]">样本</TableHead>
                      <TableHead className="w-24 text-[12px]">allow/ask/deny</TableHead>
                      <TableHead className="w-16 text-[12px]">一致率</TableHead>
                      <TableHead className="w-20 text-[12px]">自动提升</TableHead>
                      <TableHead className="w-40 text-[12px]">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {candidates.map((c) => {
                      const open = expanded.has(c.shape_key);
                      return (
                        <React.Fragment key={c.shape_key}>
                          <TableRow>
                            <TableCell className="pr-0">
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-6 w-6"
                                onClick={() => toggle(c.shape_key)}
                                aria-expanded={open}
                                aria-label={open ? "收起详情" : "展开详情"}
                                title={open ? "收起详情" : "展开详情"}
                              >
                                {open ? (
                                  <ChevronDownIcon className="size-3.5" />
                                ) : (
                                  <ChevronRightIcon className="size-3.5" />
                                )}
                              </Button>
                            </TableCell>
                            <TableCell className="text-[12px]">
                              <div className="font-medium">{c.shape_name}</div>
                              <code className="text-muted-foreground block max-w-[420px] truncate text-[11px]">
                                {c.samples_json[0] ?? c.pattern}
                              </code>
                            </TableCell>
                            <TableCell>{statusBadge(c.status)}</TableCell>
                            <TableCell className="text-[12px] tabular-nums">{c.samples}</TableCell>
                            <TableCell className="text-[12px] tabular-nums">
                              {c.allows}/{c.asks}/{c.denies}
                            </TableCell>
                            <TableCell className="text-[12px] tabular-nums">
                              {c.samples > 0 ? `${Math.round((c.allows / c.samples) * 100)}%` : "—"}
                            </TableCell>
                            <TableCell className="text-[12px]">{c.auto_promotable ? "可自动" : "需人工"}</TableCell>
                            <TableCell>
                              <div className="flex items-center gap-1">
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  className="h-6 px-1.5 text-[12px]"
                                  onClick={() => setDetail(c)}
                                  title="在弹窗中查看完整信息"
                                >
                                  详情
                                </Button>
                                {c.status !== "promoted" && (
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    className="h-6 gap-1 px-1.5 text-[12px]"
                                    disabled={busy === c.shape_key}
                                    onClick={() => void act(c.shape_key, "approve")}
                                    title="提升为确定性 allow 规则（优先级 5，低于全部内置保护规则）"
                                  >
                                    <CheckIcon className="size-3" />
                                    提升
                                  </Button>
                                )}
                                {c.status === "observing" && (
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    className="h-6 gap-1 px-1.5 text-[12px]"
                                    disabled={busy === c.shape_key}
                                    onClick={() => void act(c.shape_key, "reject")}
                                    title="忽略该形态，不再计数"
                                  >
                                    <XIcon className="size-3" />
                                    忽略
                                  </Button>
                                )}
                                {(c.status === "rejected" || c.status === "demoted") && (
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    className="h-6 gap-1 px-1.5 text-[12px]"
                                    disabled={busy === c.shape_key}
                                    onClick={() => void act(c.shape_key, "reset")}
                                    title="回到观察中，重新累计样本"
                                  >
                                    重试
                                  </Button>
                                )}
                              </div>
                            </TableCell>
                          </TableRow>
                          {open && (
                            <TableRow className="bg-muted/20 hover:bg-muted/20">
                              <TableCell colSpan={8} className="p-3">
                                <CandidateDetail c={c} />
                              </TableCell>
                            </TableRow>
                          )}
                        </React.Fragment>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            </CollapsibleContent>
          </Collapsible>
        )}
        {summary.promoted_rules > 0 && (
          <Badge variant="outline" className="text-tone-green border-tone-green/40 text-[12px]">
            已提升 {summary.promoted_rules} 条成长规则正在生效
          </Badge>
        )}

        {/* 详情弹窗：宽版，长正则与多行样例命令不截断 */}
        <Dialog open={detail !== null} onOpenChange={(v) => !v && setDetail(null)}>
          <DialogContent className="sm:max-w-3xl">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2 text-base">{detail?.shape_name}</DialogTitle>
              <DialogDescription className="text-[12px]">
                形态的完整定义：正则、样例命令与状态统计。状态为「观察中」时可在此直接提升、忽略或重置。
              </DialogDescription>
            </DialogHeader>
            {detail && (
              <>
                <CandidateDetail c={detail} />
                <div className="flex flex-wrap items-center justify-end gap-2 border-t pt-3">
                  {detail.status !== "promoted" && (
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 gap-1 text-xs"
                      disabled={busy === detail.shape_key}
                      onClick={() => void act(detail.shape_key, "approve")}
                    >
                      <CheckIcon className="size-3.5" />
                      提升为规则
                    </Button>
                  )}
                  {detail.status === "observing" && (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 gap-1 text-xs"
                      disabled={busy === detail.shape_key}
                      onClick={() => void act(detail.shape_key, "reject")}
                    >
                      <XIcon className="size-3.5" />
                      忽略
                    </Button>
                  )}
                  {(detail.status === "rejected" || detail.status === "demoted") && (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 text-xs"
                      disabled={busy === detail.shape_key}
                      onClick={() => void act(detail.shape_key, "reset")}
                    >
                      重新观察
                    </Button>
                  )}
                  <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => setDetail(null)}>
                    关闭
                  </Button>
                </div>
              </>
            )}
          </DialogContent>
        </Dialog>
      </CardContent>
    </Card>
  );
}

export default GrowthPanel;
