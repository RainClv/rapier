"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  FileTextIcon,
  FlaskConicalIcon,
  RotateCcwIcon,
  ShieldAlertIcon,
  Trash2Icon,
} from "lucide-react";

import { BottomDetailSheet, SheetFullscreenButton } from "@/components/bottom-detail-sheet";
import { CopyButton } from "@/components/copy-button";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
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
import { Checkbox } from "@/components/ui/checkbox";
import { ColumnResizer, useResizableColumns } from "@/components/ui/column-resizer";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { uniqueFindingAssets } from "@/lib/finding-assets";
import { statusMeta } from "@/lib/status";
import { fmtStamp } from "@/lib/time";
import type { ActiveFindingRetest, Finding, FindingStatus, Severity } from "@/lib/types";
import { cn } from "@/lib/utils";

// 列宽默认值 = 改前表头上的 w-*（2/5/13/7/8/6/12 rem）。所有列都可拖拽，
// 「漏洞名称」给一个初始值后也能拖，不再靠自适应吃掉剩余宽度。
// 升版后缀 = 丢弃旧的手调宽度记录，回到 COLUMN_DEFAULTS；之后仍可正常拖动保存。
const COLUMNS_STORAGE_KEY = "findings-column-widths-v4";
const COLUMN_DEFAULTS: Record<string, number> = {
  task: 136,
  severity: 80,
  name: 360,
  assets: 240,
  ts: 96,
  actions: 210,
};

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export const FINDING_STATUSES: FindingStatus[] = [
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

export const UNASSIGNED_TASK = "__unassigned__";

// 行内编辑缓冲:当前展开行的名称/类别/严重等级。
export interface FindingEdit {
  name: string;
  vulnclass: string;
  severity: Severity;
}

export type FindingReport = { status: "loading" | "done" | "error"; text: string };

// Exploration node ids are only unique inside a task. Prefer the persisted
// finding id and otherwise namespace the node id by task so editing one group
// cannot update a similarly-named node in another expanded group.
export function findingRowKey(finding: Finding): string {
  if (finding.finding_id) return `finding:${finding.finding_id}`;
  return `node:${finding.task_id ?? UNASSIGNED_TASK}:${finding.id}`;
}

export function isSameFinding(left: Finding, right: Finding): boolean {
  return findingRowKey(left) === findingRowKey(right);
}

export function fmtTime(ts: string) {
  return fmtStamp(ts);
}

// 后端 assetLabel 把 HTTP 资产拼成「METHOD url」，列表只展示 URL 本身：
// GET/POST 在「漏洞 URL」这一列里没有定位价值，白白吃掉列宽。
const METHOD_PREFIX_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+/i;

function stripMethodPrefix(label: string): string {
  return label.trim().replace(METHOD_PREFIX_RE, "").trim();
}

// findingUrlLabels 把一条漏洞的资产算成去重后的 URL 列表。
// 结果按 assets 数组引用缓存：5 秒轮询会重渲染整表，未变的行必须命中缓存，
// 否则每帧都要为每一行重跑 unique + map + filter。
const urlLabelsCache = new WeakMap<object, string[]>();

function findingUrlLabels(f: Finding): string[] {
  const assets = f.assets;
  if (!assets) return [];
  const cached = urlLabelsCache.get(assets);
  if (cached) return cached;
  const labels = uniqueFindingAssets(assets)
    .map((asset) => stripMethodPrefix(asset?.label ?? ""))
    .filter(Boolean);
  urlLabelsCache.set(assets, labels);
  return labels;
}

// 列数：勾选 / 所属任务 / 严重度 / 漏洞名称 / 漏洞 URL / 时间 / 操作。
const COLUMN_COUNT = 7;

interface FindingsTableProps {
  items: Finding[];
  selectedIds: Set<string>;
  onToggleSelected: (id: string, checked: boolean) => void;
  onToggleSelectedPage: (ids: string[], checked: boolean) => void;
  /** 当前展开行的 findingRowKey;null = 全部收起。 */
  expandedKey: string | null;
  onToggleRow: (finding: Finding) => void;
  reports: Record<string, FindingReport>;
  edit: FindingEdit | null;
  onEditChange: React.Dispatch<React.SetStateAction<FindingEdit | null>>;
  saving: boolean;
  onSave: (finding: Finding) => void;
  /** 抽屉内改处理状态（与详情页同口径）；失败由页面层回滚。 */
  onChangeStatus: (finding: Finding, next: FindingStatus) => void;
  onRetest: (finding: Finding) => void;
  activeRetests: Record<string, ActiveFindingRetest>;
  onDeepen: (finding: Finding) => void;
  onDelete: (finding: Finding) => void;
  /** 全选框的无障碍标签,平铺视图与分组视图措辞不同。 */
  selectAllLabel?: string;
}

// FindingsTable 是发现列表的表格主体,平铺视图与按任务分组视图共用同一份行渲染
// (勾选 / 行内展开 / 行内改名与改状态 / 复测 / 深入 / 删除),差异只在外层容器与分页。
// 列表页有多个 5 秒轮询，任一统计/复测状态变化都会重渲染整个页面。memo 让表格在
// props 引用未变时直接跳过：行数越多、轮询越频繁，省下的渲染越可观。
export const FindingsTable = React.memo(function FindingsTable({
  items,
  selectedIds,
  onToggleSelected,
  onToggleSelectedPage,
  expandedKey,
  onToggleRow,
  reports,
  edit,
  onEditChange,
  saving,
  onSave,
  onChangeStatus,
  onRetest,
  activeRetests,
  onDeepen,
  onDelete,
  selectAllLabel = "选择当前页全部",
}: FindingsTableProps) {
  const selectableIds = items.map((finding) => finding.finding_id).filter((id): id is string => Boolean(id));
  const selectedCount = selectableIds.filter((id) => selectedIds.has(id)).length;
  let headerChecked: boolean | "indeterminate" = false;
  if (selectableIds.length > 0 && selectedCount === selectableIds.length) {
    headerChecked = true;
  } else if (selectedCount > 0) {
    headerChecked = "indeterminate";
  }

  // 抽屉只绑当前展开行：收起即卸载，不必为每一行挂一个 Sheet 实例。
  const detailFinding = expandedKey ? (items.find((item) => findingRowKey(item) === expandedKey) ?? null) : null;

  // 列宽可拖动：宽度走 colgroup，行内不挂样式；拖过的结果按 storageKey 记住。
  const cols = useResizableColumns(COLUMNS_STORAGE_KEY, COLUMN_DEFAULTS);
  const resizer = (key: string, label: string) => (
    <ColumnResizer
      label={`调整${label}列的宽度`}
      columnKey={key}
      active={cols.activeKey === key}
      width={cols.widths[key]}
      onPointerDown={cols.startResize(key)}
      onDoubleClick={cols.resetColumn(key)}
    />
  );

  return (
    <>
      {/* 固定列宽由表格自己承担；详情在抽屉里，不再挤表格宽度。 */}
      <Table className={cn("min-w-[60rem] table-fixed", cols.tableClassName)}>
        {/* 列宽走 colgroup：每一列都可拖表头右边缘调整。 */}
        <colgroup>
          <col style={{ width: 32 }} />
          <col style={{ width: cols.widths.task }} />
          <col style={{ width: cols.widths.severity }} />
          <col style={{ width: cols.widths.name }} />
          <col style={{ width: cols.widths.assets }} />
          <col style={{ width: cols.widths.ts }} />
          <col style={{ width: cols.widths.actions }} />
        </colgroup>
        {/* 表头吸附：列表一页 20 行、翻页频繁，滚到中段仍能看到列名与拖拽把手。
            背景必须不透明，否则行内容会透上来。 */}
        <TableHeader className="sticky top-0 z-10 bg-muted/70 backdrop-blur [&_th]:h-11 [&_th]:bg-muted/70 [&_th]:border-b [&_th]:border-primary/25 [&_th]:text-xs [&_th]:font-semibold [&_th]:tracking-wide">
          <TableRow>
            <TableHead className="relative">
              <Checkbox
                checked={headerChecked}
                onCheckedChange={(checked) => onToggleSelectedPage(selectableIds, checked === true)}
                aria-label={selectAllLabel}
              />
            </TableHead>
            <TableHead className="relative">
              所属任务
              {resizer("task", "所属任务")}
            </TableHead>
            <TableHead className="relative">
              严重度
              {resizer("severity", "严重度")}
            </TableHead>
            <TableHead className="relative">
              漏洞名称
              {resizer("name", "漏洞名称")}
            </TableHead>
            <TableHead className="relative">
              漏洞 URL
              {resizer("assets", "漏洞 URL")}
            </TableHead>
            <TableHead className="relative">
              时间
              {resizer("ts", "时间")}
            </TableHead>
            <TableHead className="relative" data-column-key="actions">
              操作
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.map((f) => {
            const rowKey = findingRowKey(f);
            const open = expandedKey === rowKey;
            const retest = f.finding_id ? activeRetests[f.finding_id] : undefined;
            // 漏洞 URL：只展示 URL 本身，去掉后端 label 里的「METHOD 」前缀
            // （GET/POST 对定位资产没帮助，反而吃掉列宽）；去重保序，最多显示两条。
            // 按 assets 引用缓存：轮询刷新时未变的行拿到同一份数组，省掉每帧的 map/filter。
            const urlLabels = findingUrlLabels(f);
            return (
              <React.Fragment key={rowKey}>
                <TableRow
                  // 抽屉打开时高亮当前行：箭头去掉后，这是「哪条在看」的唯一视觉锚点。
                  // 未展开时给左侧一条主题色细边，悬停才显现——鼠标扫过能立刻定位到行。
                  className={cn(
                    "group/row cursor-pointer transition-all duration-150 [&>td]:py-1.5",
                    open
                      ? "bg-accent/50 shadow-[inset_3px_0_0_0_var(--primary)]"
                      : "hover:bg-primary/[0.06] hover:shadow-[inset_3px_0_0_0_color-mix(in_oklch,var(--primary)_55%,transparent)]",
                  )}
                  role="button"
                  tabIndex={0}
                  aria-expanded={open}
                  onClick={() => onToggleRow(f)}
                  onKeyDown={(event) => {
                    if (event.target !== event.currentTarget || (event.key !== "Enter" && event.key !== " ")) return;
                    event.preventDefault();
                    onToggleRow(f);
                  }}
                >
                  <TableCell onClick={(e) => e.stopPropagation()}>
                    {f.finding_id && (
                      <Checkbox
                        checked={selectedIds.has(f.finding_id)}
                        onCheckedChange={(c) => onToggleSelected(f.finding_id as string, c === true)}
                        aria-label="选择该漏洞"
                      />
                    )}
                  </TableCell>
                  <TableCell className="overflow-hidden">
                    {f.task_id ? (
                      <Link
                        href={`/function/tasks/detail?id=${f.task_id}`}
                        onClick={(e) => e.stopPropagation()}
                        className="relative inline-flex max-w-full items-center gap-1 text-primary after:absolute after:-inset-y-1 after:inset-x-0 after:content-[''] hover:underline"
                        title={f.task_description}
                      >
                        <span className="truncate">{f.task_description}</span>
                        <ArrowUpRightIcon className="size-3 shrink-0" />
                      </Link>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </TableCell>
                  <TableCell className="overflow-hidden">
                    <StatusBadge domain="severity" value={f.severity} dot />
                  </TableCell>
                  <TableCell className="max-w-md">
                    <div className="flex min-w-0 flex-col gap-0.5">
                      {f.finding_id ? (
                        <Link
                          href={`/function/findings/detail?id=${f.finding_id}`}
                          onClick={(e) => e.stopPropagation()}
                          className="relative truncate font-medium after:absolute after:-inset-y-1 after:inset-x-0 after:content-[''] hover:text-primary hover:underline"
                          title="查看漏洞详情"
                        >
                          {f.name || f.vulnclass || "未分类"}
                        </Link>
                      ) : (
                        <span className="truncate font-medium">{f.name || f.vulnclass || "未分类"}</span>
                      )}
                      <div className="flex flex-wrap items-center gap-1">
                        <Badge variant="outline" title="该漏洞绑定的流量证据条数">
                          流量 {f.traffic_count ?? 0}
                        </Badge>
                        {f.report_state === "missing" && (
                          <Badge
                            variant="outline"
                            className="border-amber-500/60 text-tone-amber"
                            title="该漏洞还没有详细报告，请在详情页的「报告」标签生成"
                          >
                            无报告
                          </Badge>
                        )}
                        {f.report_state === "stale" && (
                          <Badge
                            variant="outline"
                            className="border-amber-500/60 text-tone-amber"
                            title="证据已变更，请在详情页的「报告」标签重新生成"
                          >
                            报告待更新
                          </Badge>
                        )}
                        {f.verification === "verified" ? (
                          <StatusBadge domain="verification" value="verified" dot />
                        ) : f.verification === "untestable" ? (
                          <span title="已做过独立复核，但被环境/凭据/网络位置挡住，无法判定——这不等于漏洞不存在">
                            <StatusBadge domain="verification" value="untestable" dot />
                          </span>
                        ) : (
                          <span title="只有上报者写的文字证据，尚未绑定 proof 流量或经独立复核确认">
                            <StatusBadge domain="verification" value="unverified" dot />
                          </span>
                        )}
                      </div>
                    </div>
                  </TableCell>
                  <TableCell className="overflow-hidden">
                    {urlLabels.length > 0 ? (
                      <code
                        className="block max-w-full truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                        title={urlLabels.join("\n")}
                      >
                        {urlLabels[0]}
                        {urlLabels.length > 1 && (
                          <span className="text-muted-foreground"> +{urlLabels.length - 1}</span>
                        )}
                      </code>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </TableCell>
                  <TableCell className="overflow-hidden text-[12px] text-muted-foreground tabular-nums">
                    {fmtTime(f.ts)}
                  </TableCell>
                  <TableCell className="overflow-hidden" onClick={(e) => e.stopPropagation()}>
                    <div className="flex items-center gap-0.5">
                      {retest ? (
                        <Button asChild size="sm" variant="ghost" className="gap-1 px-1.5 text-[12px]">
                          <Link href={`/chat?c=${retest.conversation_id}`} title="查看正在进行的复测会话">
                            <Spinner data-icon="inline-start" />
                            复测中
                          </Link>
                        </Button>
                      ) : null}
                      {!retest && f.finding_id && !f.inherited ? (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="gap-1 px-1.5 text-[12px]"
                          title="复测该漏洞"
                          onClick={() => onRetest(f)}
                        >
                          <RotateCcwIcon className="size-3.5" /> 复测
                        </Button>
                      ) : null}
                      {f.finding_id && f.task_id ? (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="gap-1 px-1.5 text-[12px]"
                          title="深入利用该漏洞"
                          onClick={() => onDeepen(f)}
                        >
                          <FlaskConicalIcon className="size-3.5" /> 深入
                        </Button>
                      ) : null}
                      {f.finding_id ? (
                        <AlertDialog>
                          <AlertDialogTrigger asChild>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="gap-1 px-1.5 text-[12px] text-destructive hover:text-destructive"
                              title="删除该漏洞"
                            >
                              <Trash2Icon className="size-3.5" /> 删除
                            </Button>
                          </AlertDialogTrigger>
                          <AlertDialogContent>
                            <AlertDialogHeader>
                              <AlertDialogTitle>确认删除该漏洞？</AlertDialogTitle>
                              <AlertDialogDescription className="break-words">
                                「
                                <span className="break-all">
                                  {f.name || f.vulnclass || f.summary || `#${f.finding_id}`}
                                </span>
                                」将被永久删除， 同时从漏洞列表、任务漏洞 Tab 与探索图中移除，此操作不可撤销。
                              </AlertDialogDescription>
                            </AlertDialogHeader>
                            <AlertDialogFooter>
                              <AlertDialogCancel>取消</AlertDialogCancel>
                              <AlertDialogAction onClick={() => onDelete(f)}>删除</AlertDialogAction>
                            </AlertDialogFooter>
                          </AlertDialogContent>
                        </AlertDialog>
                      ) : null}
                    </div>
                  </TableCell>
                </TableRow>
              </React.Fragment>
            );
          })}
          {items.length === 0 && (
            <TableRow>
              <TableCell colSpan={COLUMN_COUNT} className="py-12 text-center text-sm text-muted-foreground">
                没有匹配的漏洞。
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>

      {detailFinding ? (
        <BottomDetailSheet
          open
          onOpenChange={(open) => {
            if (!open) onToggleRow(detailFinding);
          }}
          storageKey="finding-sheet-height"
        >
          {({ expanded, toggleExpanded }) => (
            <>
              <SheetHeader className="border-b px-5 pt-1 pb-3">
                <div className="flex items-center gap-2 pr-12">
                  <StatusBadge domain="severity" value={detailFinding.severity} dot />
                  <SheetTitle className="min-w-0 truncate text-base">
                    {detailFinding.name || detailFinding.vulnclass || "漏洞详情"}
                  </SheetTitle>
                  <div className="ml-auto flex items-center gap-1">
                    <span className="text-muted-foreground text-xs tabular-nums">{fmtTime(detailFinding.ts)}</span>
                    <SheetFullscreenButton expanded={expanded} onToggle={toggleExpanded} />
                  </div>
                </div>
                <SheetDescription asChild>
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge domain="finding" value={detailFinding.status} />
                    {detailFinding.task_description && (
                      <span className="text-muted-foreground text-xs">任务：{detailFinding.task_description}</span>
                    )}
                    {uniqueFindingAssets(detailFinding.assets).map((a) => (
                      <code key={a.id} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs" title={a.type}>
                        {a.label}
                      </code>
                    ))}
                  </div>
                </SheetDescription>
              </SheetHeader>
              <FindingDetailPanel
                finding={detailFinding}
                rowKey={expandedKey ?? ""}
                reports={reports}
                edit={edit}
                onEditChange={onEditChange}
                saving={saving}
                onSave={onSave}
                onChangeStatus={onChangeStatus}
              />
            </>
          )}
        </BottomDetailSheet>
      ) : null}
    </>
  );
});

// FindingDetailPanel 是抽屉里的正文：宽屏左右并列（证据 | 详细报告），窄屏自动堆叠。
// 行内编辑只对独立 finding 行开放，证据与报告按 rowKey 懒加载缓存。
function FindingDetailPanel({
  finding,
  rowKey,
  reports,
  edit,
  onEditChange,
  saving,
  onSave,
  onChangeStatus,
}: {
  finding: Finding;
  rowKey: string;
  reports: Record<string, FindingReport>;
  edit: FindingEdit | null;
  onEditChange: React.Dispatch<React.SetStateAction<FindingEdit | null>>;
  saving: boolean;
  onSave: (finding: Finding) => void;
  onChangeStatus: (finding: Finding, next: FindingStatus) => void;
}) {
  const report = reports[rowKey];
  return (
    <div className="grid min-h-0 flex-1 grid-cols-1 gap-0 lg:grid-cols-2 lg:divide-x">
      <section className="flex min-h-0 min-w-0 flex-col">
        <div className="flex items-center gap-2 px-5 pt-4 pb-2 font-medium text-xs text-muted-foreground">
          <ShieldAlertIcon className="size-3.5" />
          <span className="text-primary">证据 Evidence</span>
        </div>
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-auto px-5 pb-5">
          {finding.finding_id && edit && (
            <div className="flex flex-wrap items-end gap-3 rounded-md border bg-background px-3 py-2.5">
              <div className="flex min-w-[12rem] flex-1 flex-col gap-1">
                <Label className="text-xs text-muted-foreground">漏洞名称</Label>
                <Input
                  value={edit.name}
                  onChange={(e) => onEditChange((s) => (s ? { ...s, name: e.target.value } : s))}
                  placeholder="可读标题，留空回退类别"
                />
              </div>
              <div className="flex min-w-[10rem] flex-col gap-1">
                <Label className="text-xs text-muted-foreground">类别</Label>
                <Input
                  value={edit.vulnclass}
                  onChange={(e) => onEditChange((s) => (s ? { ...s, vulnclass: e.target.value } : s))}
                  placeholder="如 SQL Injection"
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label className="text-xs text-muted-foreground">严重等级</Label>
                <Select
                  value={edit.severity}
                  onValueChange={(v) => onEditChange((s) => (s ? { ...s, severity: v as Severity } : s))}
                >
                  <SelectTrigger size="sm" className="w-28">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {SEVERITIES.map((sv) => (
                      <SelectItem key={sv} value={sv}>
                        {statusMeta("severity", sv).label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex flex-col gap-1">
                <Label className="text-xs text-muted-foreground">处理状态</Label>
                <Select
                  value={finding.status}
                  disabled={finding.inherited}
                  onValueChange={(v) => onChangeStatus(finding, v as FindingStatus)}
                >
                  <SelectTrigger size="sm" className="w-28">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {FINDING_STATUSES.map((st) => (
                      <SelectItem key={st} value={st}>
                        {statusMeta("finding", st).label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <Button size="sm" disabled={saving} onClick={() => onSave(finding)}>
                {saving ? "保存中…" : "保存"}
              </Button>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2 text-muted-foreground text-xs">
            <ShieldAlertIcon className="size-3.5" />
            证据
            {finding.vulnclass && (
              <span>
                · 类型：
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{finding.vulnclass}</code>
              </span>
            )}
            {finding.param_id && <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{finding.param_id}</code>}
            {finding.assets && finding.assets.length > 0 && (
              <span className="flex flex-wrap items-center gap-1">
                · 资产：
                {uniqueFindingAssets(finding.assets).map((a) => (
                  <code key={a.id} className="rounded bg-muted px-1.5 py-0.5 font-mono" title={a.type}>
                    {a.label}
                  </code>
                ))}
              </span>
            )}
          </div>
          <pre className="overflow-x-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
            {finding.evidence}
          </pre>
        </div>
      </section>
      <section className="flex min-h-0 min-w-0 flex-col">
        <div className="flex items-center justify-between gap-2 px-5 pt-4 pb-2 font-medium text-xs text-muted-foreground">
          <span className="flex items-center gap-2">
            <FileTextIcon className="size-3.5" />
            <span className="text-primary">详细报告</span>
          </span>
          {report?.status === "done" && report.text.trim() && (
            <CopyButton
              text={report.text}
              successMessage="已复制详细报告"
              variant="ghost"
              className="h-6 px-2 text-xs"
            />
          )}
        </div>
        <div className="min-h-0 flex-1 overflow-auto px-5 pb-5">
          {(() => {
            if (!report || report.status === "loading") {
              return <p className="text-xs text-muted-foreground">加载中…</p>;
            }
            if (report.status === "error") {
              return <p className="text-xs text-muted-foreground">报告加载失败。</p>;
            }
            if (!report.text.trim()) {
              return <p className="text-xs text-muted-foreground">暂无详细报告。</p>;
            }
            return (
              // break-words 会继承到段落/列表，pre 另加 whitespace-pre-wrap 让代码块也换行。
              <div className="min-w-0 break-words rounded-md border bg-background px-3 py-2 [&_pre]:whitespace-pre-wrap">
                <Markdown text={report.text} />
              </div>
            );
          })()}
        </div>
      </section>
    </div>
  );
}
