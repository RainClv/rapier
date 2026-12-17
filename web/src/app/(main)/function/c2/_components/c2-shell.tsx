"use client";

import * as React from "react";

import {
  ArrowRightIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CopyIcon,
  DownloadIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  SendIcon,
  ShieldCheckIcon,
  TerminalIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import { fmtStampSec } from "@/lib/time";
import type { C2Beacon, C2CommandLogEvent, C2Listener, C2Result, C2ResultBody, C2Task } from "@/lib/types";
import { cn } from "@/lib/utils";

import { PostexPayload } from "../../tasks/detail/_tabs/postex-payload";

// C2 控制台：监听器 → 会话操作台（审批 + 下发 + 回显）→ 载荷生成 → 审计链。
// 布局取 Havoc / Sliver / Mythic 的「会话列表 + 交互终端 + 状态栏」结构：
// 左侧一列是 listener/beacon 列表，右侧三栏是命令时间线，底部是下发输入框。
// 所有审批闸门、哈希链校验、只渲染不执行的纪律与后端 / 原页面保持一致。

const BEACON_STATE: Record<string, { label: string; dot: string; text: string }> = {
  pending: { label: "待审批", dot: "bg-amber-500", text: "text-amber-600 dark:text-amber-400" },
  active: { label: "在线", dot: "bg-emerald-500", text: "text-emerald-600 dark:text-emerald-400" },
  dead: { label: "离线", dot: "bg-zinc-500", text: "text-muted-foreground" },
  killed: { label: "已终止", dot: "bg-destructive", text: "text-destructive" },
  rejected: { label: "已拒绝", dot: "bg-destructive", text: "text-destructive" },
};

function fmtTime(iso: string | null): string {
  if (!iso) return "—";
  return fmtStampSec(iso);
}

function taskStateVariant(state: C2Task["state"]): "default" | "destructive" | "secondary" {
  if (state === "done") return "default";
  if (state === "failed") return "destructive";
  return "secondary";
}

function shortHash(value: string | null | undefined, head = 12): string {
  if (!value) return "—";
  return value.length > head ? `${value.slice(0, head)}…` : value;
}

function SecretBlock({ label, value }: { label: string; value: string }) {
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between">
        <span className="text-muted-foreground text-xs">{label}</span>
        <Button
          variant="ghost"
          size="sm"
          className="h-6 px-2"
          onClick={() => void navigator.clipboard.writeText(value).then(() => toast.success(`${label} 已复制`))}
        >
          <CopyIcon className="size-3" /> 复制
        </Button>
      </div>
      <pre className="max-h-24 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-2 font-mono text-[12px]">
        {value}
      </pre>
    </div>
  );
}

function StatChip({
  label,
  value,
  tone = "default",
}: {
  label: string;
  value: number | string;
  tone?: "default" | "amber" | "emerald" | "destructive";
}) {
  const tones: Record<string, string> = {
    default: "text-foreground",
    amber: "text-amber-600 dark:text-amber-400",
    emerald: "text-emerald-600 dark:text-emerald-400",
    destructive: "text-destructive",
  };
  return (
    <div className="flex items-baseline gap-1.5 border-r pr-3 last:border-0">
      <span className={cn("font-mono font-semibold text-sm", tones[tone])}>{value}</span>
      <span className="text-[12px] text-muted-foreground">{label}</span>
    </div>
  );
}

function SectionTitle({
  icon,
  title,
  suffix,
  action,
}: {
  icon: React.ReactNode;
  title: string;
  suffix?: React.ReactNode;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex h-11 shrink-0 items-center gap-2 border-b px-3">
      {icon}
      <span className="font-semibold text-sm">{title}</span>
      {suffix}
      <div className="grow" />
      {action}
    </div>
  );
}

export function C2Shell() {
  const [listeners, setListeners] = React.useState<C2Listener[]>([]);
  const [beacons, setBeacons] = React.useState<C2Beacon[]>([]);
  const [listenersOpen, setListenersOpen] = React.useState(false);
  const [selectedBeacon, setSelectedBeacon] = React.useState<string>("");
  const [tasks, setTasks] = React.useState<C2Task[]>([]);
  const [results, setResults] = React.useState<C2Result[]>([]);
  const [cmd, setCmd] = React.useState("");
  const [busy, setBusy] = React.useState("");
  const [openBody, setOpenBody] = React.useState<number | null>(null);
  const [bodies, setBodies] = React.useState<Record<number, C2ResultBody>>({});
  const [filter, setFilter] = React.useState("");
  const [stateFilter, setStateFilter] = React.useState("all");
  const [killTarget, setKillTarget] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [pendingDelete, setPendingDelete] = React.useState<C2Listener | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [creating, setCreating] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", bind_addr: "http://127.0.0.1:8091" });
  const [created, setCreated] = React.useState<{ master_key: string; pair_code: string; id: number } | null>(null);
  const [buildEndpoint, _setBuildEndpoint] = React.useState("http://127.0.0.1:8091");
  const [build, setBuild] = React.useState<{
    ldflags: string;
    targets: { goos: string; goarch: string; cmd: string }[];
  } | null>(null);
  const [building, setBuilding] = React.useState(false);
  const [auditLog, setAuditLog] = React.useState<C2CommandLogEvent[]>([]);
  const [chainVerify, setChainVerify] = React.useState<{ broken: boolean; signed: boolean } | null>(null);
  const [auditOpen, setAuditOpen] = React.useState(false);
  const [sameCommand, setSameCommand] = React.useState<{ cmd: string; items: C2CommandLogEvent[] } | null>(null);
  const [payloadOpen, setPayloadOpen] = React.useState(false);

  const loadListeners = React.useCallback(async () => {
    try {
      const ls = await api.c2Listeners();
      setListeners(ls.items ?? []);
      if (!ls.items?.length) setListenersOpen(true);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "加载监听器失败");
    } finally {
      setLoading(false);
    }
  }, []);

  const loadBeacons = React.useCallback(async () => {
    try {
      const b = await api.c2Beacons();
      const list = b.items ?? [];
      setBeacons(list);
      if (selectedBeacon && !list.some((x) => x.beacon_id === selectedBeacon)) setSelectedBeacon("");
    } catch {
      /* keep last good data */
    }
  }, [selectedBeacon]);

  const loadTasks = React.useCallback(async () => {
    if (!selectedBeacon) {
      setTasks([]);
      setResults([]);
      return;
    }
    try {
      const [ts, rs] = await Promise.all([api.c2Tasks(selectedBeacon), api.c2Results(selectedBeacon)]);
      setTasks(ts.items ?? []);
      setResults(rs.items ?? []);
    } catch {
      /* keep last good data */
    }
  }, [selectedBeacon]);

  const loadAudit = React.useCallback(async () => {
    try {
      const [log, verify] = await Promise.all([
        api.c2CommandLog(selectedBeacon || undefined),
        api.c2VerifyCommandLog(selectedBeacon || undefined),
      ]);
      setAuditLog(log.items ?? []);
      setChainVerify({
        broken: (verify.broken_at ?? 0) !== 0,
        signed: verify.signed === true,
      });
    } catch {
      /* keep last good data */
    }
  }, [selectedBeacon]);

  // visibility-aware：后台标签页暂停，切回前台立即补一次，避免多标签叠加打爆后端。
  usePolling(() => void loadListeners(), 10000, [loadListeners]);
  usePolling(() => void loadBeacons(), 8000, [loadBeacons]);
  usePolling(() => void loadTasks(), 6000, [loadTasks]);
  usePolling(() => void loadAudit(), 8000, [loadAudit]);

  const current = beacons.find((b) => b.beacon_id === selectedBeacon) ?? null;
  const canDispatch = current?.state === "active";
  const pendingCount = beacons.filter((b) => b.state === "pending").length;
  const activeCount = beacons.filter((b) => b.state === "active").length;
  const resultByTask = React.useMemo(() => {
    const m = new Map<number, C2Result>();
    for (const r of results) m.set(r.c2_task_id, r);
    return m;
  }, [results]);
  const filteredBeacons = React.useMemo(() => {
    const q = filter.trim().toLowerCase();
    return beacons.filter((b) => {
      if (stateFilter !== "all" && b.state !== stateFilter) return false;
      if (!q) return true;
      return [b.beacon_id, b.hostname, b.username, b.os, b.privilege].some((v) => v.toLowerCase().includes(q));
    });
  }, [beacons, filter, stateFilter]);

  const setStateFilterSafe = (value: string) => setStateFilter(value);

  const approve = async (id: string, accept: boolean) => {
    setBusy(id);
    try {
      if (accept) await api.c2ApproveBeacon(id);
      else await api.c2RejectBeacon(id);
      toast.success(accept ? "会话已批准上线" : "会话已拒绝（终态，密钥已作废）");
      void loadBeacons();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "审批失败");
    } finally {
      setBusy("");
    }
  };

  const kill = async (id: string) => {
    setBusy(id);
    try {
      await api.c2KillBeacon(id);
      toast.success("会话已终止");
      void loadBeacons();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "操作失败");
    } finally {
      setBusy("");
    }
  };

  const dispatch = async () => {
    if (!selectedBeacon || !cmd.trim()) return;
    setBusy("dispatch");
    try {
      await api.c2EnqueueTask({ beacon_id: selectedBeacon, cmd: cmd.trim() });
      setCmd("");
      toast.success("命令已下发");
      void loadTasks();
      void loadAudit();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "下发失败");
    } finally {
      setBusy("");
    }
  };

  const toggleBody = async (r: C2Result) => {
    if (openBody === r.id) {
      setOpenBody(null);
      return;
    }
    setOpenBody(r.id);
    if (bodies[r.id]) return;
    try {
      const body = await api.c2ResultBody(r.id);
      setBodies((prev) => ({ ...prev, [r.id]: body }));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "读取回显失败");
    }
  };

  const downloadBody = (r: C2Result) => {
    const body = bodies[r.id];
    if (!body) return;
    const blob = new Blob([body.body], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `c2-result-${r.id}.txt`;
    a.click();
    URL.revokeObjectURL(a.href);
  };

  const deleteListener = async () => {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      const r = await api.c2DeleteListener(pendingDelete.id);
      toast.success(`已删除监听器「${pendingDelete.name}」及其 ${r.beacons_deleted} 个会话`);
      setPendingDelete(null);
      void loadListeners();
      void loadBeacons();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "删除失败");
    } finally {
      setDeleting(false);
    }
  };

  const createListener = async () => {
    if (!form.bind_addr.trim()) {
      toast.error("监听地址必填");
      return;
    }
    setCreating(true);
    try {
      const r = await api.c2CreateListener({
        name: form.name.trim() || `listener-${Date.now()}`,
        bind_addr: form.bind_addr.trim(),
        profile: '{"sleep_ms":5000,"jitter_min_ms":1000,"jitter_max_ms":3000}',
      });
      setCreated({ master_key: r.master_key, pair_code: r.pair_code, id: r.id });
      setCreateOpen(false);
      toast.success("监听器已创建，密钥与配对码只显示一次");
      void loadListeners();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "创建失败");
    } finally {
      setCreating(false);
    }
  };

  const showBuild = async () => {
    if (!created) return;
    setBuilding(true);
    try {
      const b = await api.c2ImplantBuild({
        endpoint: buildEndpoint.trim(),
        master_key: created.master_key,
        pair_code: created.pair_code,
        listener: created.id,
      });
      setBuild(b);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "生成失败");
    } finally {
      setBuilding(false);
    }
  };

  const findSameCommand = async (command: string) => {
    try {
      const r = await api.c2CommandLogByHash(command);
      setSameCommand({ cmd: command, items: r.items ?? [] });
      toast.success(`找到 ${r.count} 条同源下发记录`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "检索失败");
    }
  };

  const rawSteps = [
    { n: 1, label: "建监听器", ok: listeners.length > 0, hint: "点「新建监听器」" },
    { n: 2, label: "回连 implant", ok: beacons.length > 0, hint: "编译并用密钥回连" },
    { n: 3, label: "批准会话", ok: beacons.some((b) => b.state === "active"), hint: "待审批会话需人工批准" },
    { n: 4, label: "下发命令", ok: auditLog.some((e) => e.kind === "dispatch"), hint: "在会话终端下发" },
  ];
  let chainOk = true;
  const steps = rawSteps.map((s) => {
    const done = chainOk && s.ok;
    if (!done) chainOk = false;
    return { ...s, done };
  });
  const currentStep = steps.find((s) => !s.done);

  return (
    // 本页内容（状态条 + 动线 + 双栏控制台 + 工具条 + 可展开的审计/载荷）在常见
    // 视口下无法一屏放下。用 scroll 模式交给 MainContent 唯一滚动容器，避免
    // fullHeight + overflow-hidden 把各分栏压扁、互相重叠。
    <PageShell mode="scroll">
      <div className="flex flex-col gap-3">
        <PageHeader title="C2 控制" description="监听器 → 会话操作台 → 载荷生成 → 审计链" scope="GLOBAL" />
        {/* 状态条 + 操作动线：常驻，不随工作区滚动 */}
        <div className="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border bg-card px-3 py-2">
          <div className="flex items-center gap-2">
            <span className="font-semibold">C2 控制</span>
            <Badge variant="outline">授权隔离靶场内使用</Badge>
          </div>
          <div className="flex items-center gap-3">
            <StatChip label="监听器" value={listeners.length} />
            <StatChip label="会话" value={beacons.length} />
            <StatChip label="在线" value={activeCount} tone="emerald" />
            <StatChip label="待审批" value={pendingCount} tone={pendingCount ? "amber" : "default"} />
          </div>
          <div className="grow" />
          <div className="flex items-center gap-1">
            <Button
              variant="ghost"
              size="sm"
              onClick={() => void loadListeners()}
              disabled={loading}
              title="刷新监听器"
            >
              <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
            </Button>
            <Button onClick={() => setCreateOpen(true)} size="sm">
              <PlusIcon className="size-3.5" /> 新建监听器
            </Button>
          </div>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-x-1 gap-y-1.5 rounded-lg border bg-card px-3 py-2">
          {steps.map((s, i) => {
            const isCurrent = currentStep?.n === s.n;
            let chipClass = "border-transparent text-muted-foreground";
            let dotClass = "bg-muted";
            if (s.done) {
              chipClass = "border-emerald-500/40 bg-emerald-500/5 text-emerald-600 dark:text-emerald-400";
              dotClass = "bg-emerald-500/20";
            } else if (isCurrent) {
              chipClass = "border-primary bg-primary/10 font-medium text-foreground";
              dotClass = "bg-primary/20";
            }
            return (
              <React.Fragment key={s.n}>
                <div
                  className={cn("flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[12px]", chipClass)}
                  title={s.hint}
                >
                  <span
                    className={cn(
                      "flex size-4 items-center justify-center rounded-full font-mono text-[12px]",
                      dotClass,
                    )}
                  >
                    {s.done ? "✓" : s.n}
                  </span>
                  {s.label}
                </div>
                {i < steps.length - 1 && <ArrowRightIcon className="size-3 text-muted-foreground/50" />}
              </React.Fragment>
            );
          })}
          {currentStep && (
            <span className="ml-2 text-[12px] text-muted-foreground">
              下一步：<span className="font-medium text-foreground">{currentStep.label}</span> —— {currentStep.hint}
            </span>
          )}
        </div>

        {/* 主工作区：左侧会话列表 + 右侧命令行。给定高度，内部各自滚动，
            不依赖视口剩余高度——否则内容一多就被压扁。 */}
        <div className="grid gap-3 lg:grid-cols-[minmax(260px,320px)_minmax(0,1fr)]">
          <section className="flex h-[560px] min-h-0 flex-col overflow-hidden rounded-xl border bg-card">
            <SectionTitle
              icon={<TerminalIcon className="size-4 text-muted-foreground" />}
              title="会话"
              suffix={
                <Badge variant="secondary" className="font-mono text-[12px]">
                  {beacons.length}
                </Badge>
              }
            />
            <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-2">
              <div className="relative min-w-0 flex-1">
                <SearchIcon className="absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  placeholder="搜索 ID / 主机 / 用户"
                  className="h-7 pl-7 font-mono text-[12px]"
                />
              </div>
              <Select value={stateFilter} onValueChange={(v) => setStateFilterSafe(v)}>
                <SelectTrigger className="h-7 w-24 text-[12px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部</SelectItem>
                  <SelectItem value="pending">待审批</SelectItem>
                  <SelectItem value="active">在线</SelectItem>
                  <SelectItem value="dead">离线</SelectItem>
                  <SelectItem value="rejected">已拒绝</SelectItem>
                  <SelectItem value="killed">已终止</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="min-h-0 flex-1 overflow-auto">
              {filteredBeacons.length === 0 && (
                <p className="p-4 text-muted-foreground text-xs">
                  {loading ? "加载中…" : "暂无会话。用构建好的 implant 连接监听器后会出现在这里。"}
                </p>
              )}
              {filteredBeacons.map((b) => {
                const meta = BEACON_STATE[b.state] ?? {
                  label: b.state,
                  dot: "bg-muted",
                  text: "text-muted-foreground",
                };
                const selected = selectedBeacon === b.beacon_id;
                return (
                  <div
                    key={b.beacon_id}
                    className={cn(
                      "flex items-start gap-2 border-b px-3 py-2.5 text-xs last:border-0",
                      selected && "bg-primary/5 ring-1 ring-primary/30 ring-inset",
                    )}
                  >
                    <button
                      type="button"
                      className="flex min-w-0 flex-1 flex-col items-start gap-1 text-left"
                      onClick={() => setSelectedBeacon(selected ? "" : b.beacon_id)}
                    >
                      <span className="flex w-full min-w-0 items-center gap-1.5">
                        <span className={cn("size-1.5 shrink-0 rounded-full", meta.dot)} />
                        <span className={cn("shrink-0 text-[12px]", meta.text)}>{meta.label}</span>
                        <span className="min-w-0 truncate font-medium font-mono">{b.beacon_id}</span>
                      </span>
                      <span className="w-full truncate text-muted-foreground">
                        {b.username || "—"}@{b.hostname || "—"} · {b.os}/{b.arch} · {b.privilege || "unknown"}
                      </span>
                      <span className="text-[12px] text-muted-foreground">心跳 {fmtTime(b.last_checkin)}</span>
                    </button>
                    <div className="flex shrink-0 gap-0.5">
                      {b.state === "pending" && (
                        <>
                          <Button
                            size="sm"
                            className="h-6 px-1.5"
                            disabled={busy === b.beacon_id}
                            title="批准上线"
                            onClick={() => void approve(b.beacon_id, true)}
                          >
                            ✓
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-6 px-1.5 text-destructive"
                            disabled={busy === b.beacon_id}
                            title="拒绝（终态）"
                            onClick={() => void approve(b.beacon_id, false)}
                          >
                            <XIcon className="size-3" />
                          </Button>
                        </>
                      )}
                      {b.state !== "rejected" && b.state !== "killed" && (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-6 px-1.5 text-destructive"
                          disabled={busy === b.beacon_id}
                          title="终止会话"
                          onClick={() => setKillTarget(b.beacon_id)}
                        >
                          ■
                        </Button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
            <button
              type="button"
              className="flex shrink-0 items-center gap-1.5 border-t px-3 py-2 text-left text-[12px] text-muted-foreground transition-colors hover:bg-muted/50 hover:text-foreground"
              onClick={() => setListenersOpen(!listenersOpen)}
            >
              {listenersOpen ? <ChevronDownIcon className="size-3.5" /> : <ChevronRightIcon className="size-3.5" />}
              监听器（{listeners.length}）· 低频配置
            </button>
            {listenersOpen && (
              <div className="max-h-64 shrink-0 overflow-auto border-t">
                <Table className="w-full table-fixed">
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-12">ID</TableHead>
                      <TableHead>地址</TableHead>
                      <TableHead className="w-14 text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {listeners.length === 0 && (
                      <TableRow>
                        <TableCell colSpan={3} className="py-4 text-center text-[12px] text-muted-foreground">
                          还没有监听器
                        </TableCell>
                      </TableRow>
                    )}
                    {listeners.map((l) => (
                      <TableRow key={l.id}>
                        <TableCell className="font-mono text-[12px]">#{l.id}</TableCell>
                        <TableCell className="truncate font-mono text-[12px]" title={l.bind_addr}>
                          {l.bind_addr}
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-6 px-1.5 text-destructive"
                            title="删除监听器"
                            onClick={() => setPendingDelete(l)}
                          >
                            <Trash2Icon className="size-3" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
                {created && (
                  <div className="space-y-2 border-amber-500/50 border-t bg-amber-500/5 p-2">
                    <p className="font-medium text-[12px] text-amber-600 dark:text-amber-400">
                      监听器 #{created.id} 密钥只显示这一次
                    </p>
                    <SecretBlock label="master_key" value={created.master_key} />
                    <SecretBlock label="pair_code" value={created.pair_code} />
                    <Button
                      variant="secondary"
                      size="sm"
                      className="w-full"
                      onClick={() => void showBuild()}
                      disabled={building}
                    >
                      <TerminalIcon className="size-3" /> {building ? "生成中…" : "生成 implant 构建命令"}
                    </Button>
                  </div>
                )}
              </div>
            )}
          </section>

          <section className="flex h-[560px] min-h-0 min-w-0 flex-col overflow-hidden rounded-xl border bg-card">
            <SectionTitle
              icon={<TerminalIcon className="size-4 text-muted-foreground" />}
              title="命令控制台"
              suffix={
                current ? (
                  <span className="ml-1 text-[12px] text-muted-foreground">
                    <span className="font-mono text-foreground">{current.beacon_id}</span> ·{" "}
                    {BEACON_STATE[current.state]?.label ?? current.state}
                    {!canDispatch && " · 仅在线会话可下发"}
                  </span>
                ) : (
                  <span className="ml-1 text-[12px] text-muted-foreground">未选择会话</span>
                )
              }
              action={
                <div className="flex items-center gap-1">
                  <StatChip label="在线" value={activeCount} tone="emerald" />
                  <StatChip label="待审批" value={pendingCount} tone="amber" />
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-7 px-2"
                    onClick={() => void loadTasks()}
                    title="刷新命令"
                  >
                    <RefreshCwIcon className="size-3.5" />
                  </Button>
                </div>
              }
            />
            <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-auto p-3 font-mono text-xs">
              {tasks.length === 0 && (
                <p className="py-8 text-center text-muted-foreground text-xs">
                  {selectedBeacon ? "该会话暂无命令记录" : "先在左侧选择一条会话，然后下发命令"}
                </p>
              )}
              {[...tasks].reverse().map((t) => {
                const r = resultByTask.get(t.id);
                const expanded = openBody === r?.id;
                return (
                  <div key={t.id} className="rounded-lg border bg-muted/10">
                    <button
                      type="button"
                      className="flex w-full items-center gap-2 px-3 py-2 text-left"
                      onClick={() => (r ? void toggleBody(r) : undefined)}
                    >
                      <Badge variant="outline" className="font-mono text-[12px]">
                        #{t.id}
                      </Badge>
                      <Badge variant={taskStateVariant(t.state)} className="text-[12px]">
                        {t.state}
                      </Badge>
                      <code className="min-w-0 flex-1 truncate text-xs">{t.cmd}</code>
                      <span className="text-[12px] text-muted-foreground">{fmtTime(t.created_at)}</span>
                      {r && (
                        <ShieldCheckIcon
                          className={cn("size-3.5", r.hash_verified ? "text-emerald-500" : "text-destructive")}
                        />
                      )}
                      {r &&
                        (expanded ? (
                          <ChevronDownIcon className="size-3 text-muted-foreground" />
                        ) : (
                          <ChevronRightIcon className="size-3 text-muted-foreground" />
                        ))}
                    </button>
                    {expanded && r && (
                      <div className="border-t px-3 py-2">
                        {bodies[r.id] ? (
                          <>
                            <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all text-[12px]">
                              {bodies[r.id].body || "（空回显）"}
                              {bodies[r.id].truncated && "\n\n… 正文已截断，仅显示前 256KB"}
                            </pre>
                            <div className="mt-2 flex items-center justify-between">
                              <span className="text-[12px] text-muted-foreground">
                                sha256={shortHash(r.output_sha256)} · exit={r.exit_code} · {r.output_size} bytes
                              </span>
                              <Button variant="ghost" size="sm" className="h-6 px-2" onClick={() => downloadBody(r)}>
                                <DownloadIcon className="size-3" /> 下载全文
                              </Button>
                            </div>
                          </>
                        ) : (
                          <p className="text-[12px] text-muted-foreground">加载回显…</p>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
            <div className="shrink-0 border-t p-3">
              <div className="flex gap-2">
                <div className="flex items-center font-mono text-muted-foreground text-xs">$</div>
                <Input
                  value={cmd}
                  onChange={(e) => setCmd(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !e.shiftKey) {
                      e.preventDefault();
                      void dispatch();
                    }
                  }}
                  placeholder={canDispatch ? "id / whoami / uname -a" : "选择一条在线会话"}
                  disabled={!canDispatch}
                  className="font-mono text-xs"
                />
                <Button onClick={() => void dispatch()} disabled={!canDispatch || !cmd.trim() || busy === "dispatch"}>
                  <SendIcon className="size-4" /> {busy === "dispatch" ? "下发中…" : "下发"}
                </Button>
              </div>
            </div>
          </section>
        </div>

        {/* 底部工具条：载荷 / 审计按需展开，降噪 */}
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-t pt-3">
          <span className="text-[12px] text-muted-foreground">工具 · 按需展开</span>
          <div className="grow" />
          <Button variant="outline" size="sm" onClick={() => setAuditOpen(!auditOpen)}>
            <ShieldCheckIcon className="size-3.5" /> 命令执行审计链
            {chainVerify && (
              <Badge variant={chainVerify.broken ? "destructive" : "default"} className="text-[12px]">
                {chainVerify.broken ? "✗ 断链" : "✓ 链完整"}
              </Badge>
            )}
          </Button>
          <Button variant="outline" size="sm" onClick={() => setPayloadOpen(!payloadOpen)}>
            <TerminalIcon className="size-3.5" /> 载荷生成
            <span className="text-[12px] text-muted-foreground">只渲染不执行</span>
          </Button>
        </div>

        {auditOpen && (
          <div className="max-h-48 shrink-0 overflow-auto rounded-lg border bg-card p-3 font-mono text-[12px]">
            {auditLog.length === 0 ? (
              <p className="text-muted-foreground">暂无审计记录</p>
            ) : (
              [...auditLog].reverse().map((e) => (
                <div key={e.id} className="flex flex-wrap items-center gap-2 border-b py-1 last:border-0">
                  <span className="text-muted-foreground">{fmtTime(e.ts)}</span>
                  <Badge variant={e.kind === "dispatch" ? "default" : "secondary"} className="text-[12px]">
                    {e.kind}
                  </Badge>
                  <span className="min-w-0 flex-1 truncate">{e.cmd || `sha=${shortHash(e.output_sha256, 16)}`}</span>
                  <button
                    type="button"
                    className="text-sky-600 hover:underline dark:text-sky-400"
                    title="查同源命令"
                    onClick={() => void findSameCommand(e.cmd)}
                  >
                    {shortHash(e.command_sha256, 10)}
                  </button>
                </div>
              ))
            )}
            {sameCommand && (
              <div className="mt-2 rounded border border-sky-500/50 bg-sky-500/5 p-2">
                <div className="mb-1 flex items-center justify-between">
                  <span className="text-sky-600 dark:text-sky-400">同源命令（{sameCommand.items.length}）</span>
                  <Button variant="ghost" size="sm" className="h-5 px-1" onClick={() => setSameCommand(null)}>
                    <XIcon className="size-3" />
                  </Button>
                </div>
                {sameCommand.items.map((e) => (
                  <div key={e.id} className="flex justify-between py-0.5 text-muted-foreground">
                    <span>
                      {e.beacon_id} · {e.operator || "—"}
                    </span>
                    <span>{fmtTime(e.ts)}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {payloadOpen && (
          <div className="shrink-0">
            <PostexPayload />
          </div>
        )}

        {/* 删除监听器确认 */}
        <AlertDialog
          open={!!pendingDelete}
          onOpenChange={(o) => {
            if (!o) setPendingDelete(null);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>删除监听器「{pendingDelete?.name}」？</AlertDialogTitle>
              <AlertDialogDescription>
                该监听器下的所有会话、任务、回传结果会被一并删除，主密钥也会清除。已注册的 implant 将无法连回。
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
              <AlertDialogAction
                disabled={deleting}
                className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
                onClick={(e) => {
                  e.preventDefault();
                  void deleteListener();
                }}
              >
                {deleting ? "删除中…" : "确认删除"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>

        {/* 新建监听器 */}
        <Dialog open={createOpen} onOpenChange={setCreateOpen}>
          <DialogContent className="sm:max-w-lg">
            <DialogHeader>
              <DialogTitle>新建监听器</DialogTitle>
              <DialogDescription>
                监听地址是 implant 实际回连的端点。创建后立即返回 master_key 与 pair_code，只显示一次。
              </DialogDescription>
            </DialogHeader>
            <div className="grid gap-3">
              <div className="space-y-1.5">
                <Label>名称（可空，留空自动生成）</Label>
                <Input
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder="listener-main"
                />
              </div>
              <div className="space-y-1.5">
                <Label>监听地址（必填）</Label>
                <Input
                  value={form.bind_addr}
                  onChange={(e) => setForm({ ...form, bind_addr: e.target.value })}
                  placeholder="http://127.0.0.1:8091"
                  className="font-mono text-xs"
                />
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setCreateOpen(false)}>
                取消
              </Button>
              <Button onClick={() => void createListener()} disabled={creating}>
                {creating ? "创建中…" : "创建"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* implant 构建命令 */}
        <Dialog open={!!build} onOpenChange={(o) => !o && setBuild(null)}>
          <DialogContent className="sm:max-w-3xl">
            <DialogHeader>
              <DialogTitle>implant 构建命令</DialogTitle>
              <DialogDescription>在仓库根目录执行以下交叉编译命令。</DialogDescription>
            </DialogHeader>
            {build && (
              <div className="space-y-3">
                {build.ldflags && (
                  <div className="space-y-1">
                    <Label className="text-xs">ldflags</Label>
                    <pre className="max-h-24 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-2 font-mono text-[12px]">
                      {build.ldflags}
                    </pre>
                  </div>
                )}
                {(build.targets ?? []).map((t) => (
                  <div key={t.goos + t.goarch} className="space-y-1">
                    <div className="flex items-center justify-between">
                      <Label className="font-mono text-xs">
                        {t.goos}/{t.goarch}
                      </Label>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-6 px-2"
                        onClick={() => void navigator.clipboard.writeText(t.cmd).then(() => toast.success("已复制"))}
                      >
                        <CopyIcon className="size-3" /> 复制
                      </Button>
                    </div>
                    <pre className="max-h-32 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-2 font-mono text-[12px]">
                      {t.cmd}
                    </pre>
                  </div>
                ))}
                {(build.targets ?? []).length === 0 && (
                  <p className="text-muted-foreground text-xs">服务端未返回构建目标。</p>
                )}
              </div>
            )}
            <DialogFooter>
              <Button variant="outline" onClick={() => setBuild(null)}>
                关闭
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
        <ConfirmDialog
          open={killTarget !== null}
          onOpenChange={(open) => {
            if (!open) setKillTarget(null);
          }}
          title="终止会话"
          description={`终止会话「${killTarget ?? ""}」？不可撤销。`}
          confirmLabel="终止"
          busy={busy === killTarget}
          onConfirm={async () => {
            if (killTarget) await kill(killTarget);
          }}
        />
      </div>
    </PageShell>
  );
}
