"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import {
  ArchiveIcon,
  ArrowLeftIcon,
  CheckIcon,
  FileTextIcon,
  PauseIcon,
  PlayIcon,
  RotateCcwIcon,
  ShieldAlertIcon,
  TargetIcon,
} from "lucide-react";
import { toast } from "sonner";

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
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

import { MethodologyPanel } from "./_components/methodology-panel";
import { AssetsTab } from "./_tabs/assets-tab";
import { BroadcastTab } from "./_tabs/broadcast-tab";
import { FindingsTab } from "./_tabs/findings-tab";
import { FrontierTab } from "./_tabs/frontier-tab";
import { GraphTab } from "./_tabs/graph-tab";
import { InterceptTab } from "./_tabs/intercept-tab";
import { OverviewTab } from "./_tabs/overview-tab";
import { PostexTab } from "./_tabs/postex-tab";
import { ReportTab } from "./_tabs/report-tab";
import { RetestsTab } from "./_tabs/retests-tab";
import { SessionsTab } from "./_tabs/sessions-tab";

type MainView = "sessions" | "explore" | "findings" | "assets" | "report";
type ExploreSub = "overview" | "graph" | "broadcast" | "frontier" | "methodology";
type FindingsSub = "findings" | "retests";
type AssetsSub = "assets" | "postex" | "intercept";

const MAIN_VIEWS: { value: MainView; label: string }[] = [
  { value: "sessions", label: "实时会话" },
  { value: "explore", label: "探索与目标" },
  { value: "findings", label: "漏洞与复测" },
  { value: "assets", label: "资产与证据" },
  { value: "report", label: "治理与报告" },
];

// 旧 12 页签深链（?tab=xxx）映射到 5 主视图 + 子视角，旧书签仍能落到同一屏。
const LEGACY_TAB_MAP: Record<string, { view: MainView; sub?: string }> = {
  sessions: { view: "sessions" },
  overview: { view: "explore", sub: "overview" },
  graph: { view: "explore", sub: "graph" },
  broadcast: { view: "explore", sub: "broadcast" },
  frontier: { view: "explore", sub: "frontier" },
  methodology: { view: "explore", sub: "methodology" },
  findings: { view: "findings", sub: "findings" },
  retests: { view: "findings", sub: "retests" },
  assets: { view: "assets", sub: "assets" },
  postex: { view: "assets", sub: "postex" },
  intercept: { view: "assets", sub: "intercept" },
  report: { view: "report" },
};

function isMainView(v: string): v is MainView {
  return MAIN_VIEWS.some((item) => item.value === v);
}

function parseInitialRoute(searchParams: URLSearchParams): { view: MainView; sub: string } {
  const legacy = searchParams.get("tab");
  if (legacy && LEGACY_TAB_MAP[legacy]) {
    const m = LEGACY_TAB_MAP[legacy];
    return { view: m.view, sub: m.sub ?? "" };
  }
  const rawView = searchParams.get("view") ?? "";
  const view: MainView = isMainView(rawView) ? rawView : "sessions";
  const sub = searchParams.get("sub") ?? "";
  return { view, sub };
}

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

const EXEC_MODE_LABEL: Record<string, string> = {
  safe: "安全模式",
  scan: "扫描评估",
  active: "主动验证",
  full: "完整模式",
};

function TaskDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [task, setTask] = React.useState<Task | null>(null);
  const [paused, setPaused] = React.useState(false);
  const [pauseBusy, setPauseBusy] = React.useState(false);
  const [resumeOpen, setResumeOpen] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const initialRoute = React.useMemo(
    () => parseInitialRoute(new URLSearchParams(searchParams.toString())),
    [searchParams],
  );
  const [view, setView] = React.useState<MainView>(initialRoute.view);
  const [sub, setSub] = React.useState(initialRoute.sub);
  const [interceptPendingCount, setInterceptPendingCount] = React.useState(0);
  const [archiving, setArchiving] = React.useState(false);

  const coverage = task?.objective_mode === "coverage";

  const exploreSubs = React.useMemo(
    () =>
      coverage
        ? [
            { value: "overview", label: "总览" },
            { value: "graph", label: "探索链路" },
            { value: "broadcast", label: "播报板" },
            { value: "frontier", label: "探索前沿" },
            { value: "methodology", label: "手法覆盖度" },
          ]
        : [
            { value: "overview", label: "总览" },
            { value: "graph", label: "探索链路" },
            { value: "broadcast", label: "播报板" },
            { value: "methodology", label: "手法覆盖度" },
          ],
    [coverage],
  );
  const findingsSubs = React.useMemo(
    () => [
      { value: "findings", label: "漏洞" },
      { value: "retests", label: "复测" },
    ],
    [],
  );
  const assetsSubs = React.useMemo(
    () => [
      { value: "assets", label: "资产" },
      { value: "postex", label: "后渗透" },
      { value: "intercept", label: "拦截审批" },
    ],
    [],
  );

  const subsFor = React.useCallback(
    (v: MainView) => {
      if (v === "explore") return exploreSubs;
      if (v === "findings") return findingsSubs;
      if (v === "assets") return assetsSubs;
      return [];
    },
    [exploreSubs, findingsSubs, assetsSubs],
  );

  // 当前子视角：未指定或不在该主视图合法列表内时回落到第一个。
  const activeSub = React.useMemo(() => {
    const list = subsFor(view);
    if (list.length === 0) return "";
    return list.some((item) => item.value === sub) ? sub : list[0].value;
  }, [sub, view, subsFor]);

  // 路由写回 URL（view/sub），刷新不丢当前视图；保留 id / approval 等既有参数。
  const writeRoute = React.useCallback((nextView: MainView, nextSub: string) => {
    if (typeof window === "undefined") return;
    const params = new URLSearchParams(window.location.search);
    params.delete("tab");
    if (nextView === "sessions") params.delete("view");
    else params.set("view", nextView);
    if (nextSub) params.set("sub", nextSub);
    else params.delete("sub");
    const qs = params.toString();
    window.history.replaceState(null, "", `${window.location.pathname}${qs ? `?${qs}` : ""}`);
  }, []);

  const changeView = React.useCallback(
    (next: MainView) => {
      setView(next);
      const list = subsFor(next);
      const nextSub = list.length > 0 ? list[0].value : "";
      setSub(nextSub);
      writeRoute(next, nextSub);
    },
    [subsFor, writeRoute],
  );

  const changeSub = React.useCallback(
    (next: string) => {
      setSub(next);
      writeRoute(view, next);
    },
    [view, writeRoute],
  );

  // URL 与视图状态双向同步：旧 ?tab= 深链首帧转换成 view/sub 并清掉 tab；
  // 其余情况由 URL 里的 view/sub 驱动 state。这样从详情/报告页返回时，即使
  // 组件实例被复用（浏览器 back / bfcache），也会落到 URL 指定的主视图，
  // 而不是停在返回前的旧 view（例如仍停在实时会话而非治理与报告）。
  React.useEffect(() => {
    const legacy = searchParams.get("tab");
    if (legacy && LEGACY_TAB_MAP[legacy]) {
      const mapped = LEGACY_TAB_MAP[legacy];
      setView(mapped.view);
      setSub(mapped.sub ?? "");
      writeRoute(mapped.view, mapped.sub ?? "");
      return;
    }
    const route = parseInitialRoute(new URLSearchParams(searchParams.toString()));
    setView(route.view);
    setSub(route.sub);
  }, [searchParams, writeRoute]);

  // 审批待办计数：visibility-aware 轮询，切回前台立即补一次。
  usePolling(
    () => {
      if (!id) return;
      api
        .interceptTask(id)
        .then((rows) => setInterceptPendingCount(rows.filter((r) => r.status === "pending").length))
        .catch(() => {
          // 轮询失败保留上一次计数。
        });
    },
    5000,
    [id],
    Boolean(id),
  );

  const taskLoadInFlight = React.useRef<string | null>(null);
  const load = React.useCallback(() => {
    // 裸访问 /function/tasks/detail 没有 id：不发出必然 404 的 /api/tasks/ 请求。
    if (!id) {
      setLoaded(true);
      return;
    }
    if (taskLoadInFlight.current === id) return;
    taskLoadInFlight.current = id;
    Promise.all([api.task(id), api.stats(id).catch(() => null)])
      .then(([task, s]) => {
        if (taskLoadInFlight.current !== id) return;
        const base = { ...task };
        const at = s?.active_task;
        if (at) {
          base.in_flight = at.in_flight;
          base.goals_total = at.goals_total;
          base.goals_met = at.goals_met;
          base.engine_mode = s?.engine_mode ?? at.engine_mode;
          base.paused = at.paused;
        }
        setTask(base);
        setPaused(at?.paused ?? base.paused ?? false);
      })
      .catch(() => {
        // Keep the last rendered task state during a transient poll failure.
      })
      .finally(() => {
        if (taskLoadInFlight.current === id) {
          taskLoadInFlight.current = null;
          setLoaded(true);
        }
      });
  }, [id]);

  usePolling(load, 5000, [load], Boolean(id));

  // 控制动作由调用点按按钮当前语义显式传入，绝不用 `!paused` 现场反推：
  // paused 由 5 秒轮询回填，连点或轮询竞态会让 `!paused` 翻转，把一次"暂停"
  // 误变成"恢复"。pauseBusy 同时吞掉 in-flight 期间的重复点击。
  const controlTaskAction = React.useCallback(
    async (action: "pause" | "resume") => {
      if (pauseBusy) return;
      if (task && ["done", "failed", "timeout"].includes(task.status)) return;
      setPauseBusy(true);
      try {
        await api.controlTask(id, action);
        // 以服务端结果为准重拉，不本地 setPaused(next)——避免乐观值与轮询打架。
        load();
        toast.success(action === "pause" ? "已暂停探索" : "已恢复探索");
      } catch (e) {
        toast.error(`操作失败：${(e as Error).message}`);
      } finally {
        setPauseBusy(false);
      }
    },
    [pauseBusy, task, id, load],
  );

  function onControlClick() {
    if (terminal || pauseBusy) return;
    // 按钮当前是"恢复"才走确认；"暂停"立即执行。按钮语义来自 paused 的渲染快照，
    // 与 controlTaskAction 收到的 action 一一对应，不受轮询回填影响。
    if (paused) {
      setResumeOpen(true);
    } else {
      void controlTaskAction("pause");
    }
  }

  async function archiveTask() {
    if (!task || archiving) return;
    setArchiving(true);
    try {
      await api.archiveTask(task.id);
      toast.success("任务已加入归档队列");
      router.push("/function/tasks");
    } catch (error) {
      toast.error(`归档失败：${(error as Error).message}`);
      setArchiving(false);
    }
  }

  if (!task) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">
          {!id ? "请从任务列表选择要查看的任务" : loaded ? `任务 ${id} 已被删除、归档或不存在` : "加载中…"}
        </p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/tasks">
              <ArrowLeftIcon /> 返回任务列表
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const completed = task.status === "done";
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  const archiveLifecycleEligible = terminal || paused || task.status === "paused";
  const canArchive = archiveLifecycleEligible && !task.archive_blocked_by_task_id;
  let archiveDisabledReason = task.queued ? "排队中的任务必须先暂停" : "运行中的任务必须先暂停";
  if (archiveLifecycleEligible && task.archive_blocked_by_task_id) {
    archiveDisabledReason = `任务被未归档任务 #${task.archive_blocked_by_task_id} 直接继承，请先归档依赖任务`;
  }
  const engineMode = paused ? "paused" : (task.engine_mode ?? "idle");
  let controlVariant: "default" | "secondary" | "outline" = "outline";
  let controlIcon = <PauseIcon data-icon="inline-start" />;
  let controlLabel = "暂停";
  if (terminal) {
    controlVariant = "secondary";
    controlIcon = <CheckIcon data-icon="inline-start" />;
    controlLabel = completed ? "已完成" : "已结束";
  } else if (paused) {
    controlVariant = "default";
    controlIcon = <PlayIcon data-icon="inline-start" />;
    controlLabel = "恢复";
  }
  const archiveTrigger = (
    <Button
      size="icon-sm"
      variant="ghost"
      disabled={!canArchive || archiving}
      aria-label={canArchive ? "归档任务" : archiveDisabledReason}
    >
      {archiving ? <Spinner /> : <ArchiveIcon />}
    </Button>
  );

  const findingsTotal = task.findings
    ? task.findings.critical + task.findings.high + task.findings.medium + task.findings.low
    : 0;
  const goalsTotal = task.goals_total ?? 0;
  const goalsMet = task.goals_met ?? 0;
  const uncovered = Math.max(0, goalsTotal - goalsMet);
  const totalTokens = task.tokens
    ? task.tokens.input_tokens + task.tokens.output_tokens + task.tokens.cache_read_tokens
    : 0;
  const activeSubs = subsFor(view);

  return (
    <Tabs
      value={view}
      onValueChange={(v) => changeView(v as MainView)}
      className="flex h-full min-h-0 flex-1 flex-col gap-0"
    >
      {/* Top fixed area */}
      <header className="bg-background/95 sticky top-0 z-10 flex flex-col gap-2 border-b px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex items-center gap-2">
          {/* 桌面端侧栏品牌行已有折叠开关，这里再放一个就是第二个汉堡（DESIGN-SPEC §六#11）。
              本页是 fullBleed，MainContent 不渲染移动端 app-topbar，所以移动端必须留这一个
              作为打开侧栏 Sheet 的唯一入口。md 以上隐藏，消除桌面双开关。 */}
          <SidebarTrigger className="md:hidden -ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/tasks">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <h1 className="min-w-0 flex-1 truncate text-sm font-semibold" title={task.name || task.description}>
            {task.name || task.description}
          </h1>
          <code className="bg-muted text-muted-foreground hidden rounded px-1.5 py-0.5 font-mono text-xs sm:inline">
            #{task.id}
          </code>
          <Separator orientation="vertical" className="mx-1 hidden h-4 sm:block" />
          <StatusBadge
            domain={terminal ? "task" : "engine"}
            value={terminal ? task.status : engineMode}
            dot
            title={
              task.pause_reason === "paused_by_llm_exhausted"
                ? "LLM 额度或凭据耗尽，系统自动暂停；额度恢复或修改 LLM 配置后自动继续"
                : undefined
            }
          />
          {canArchive ? (
            <AlertDialog>
              <AlertDialogTrigger asChild>{archiveTrigger}</AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>归档任务 #{task.id}？</AlertDialogTitle>
                  <AlertDialogDescription>
                    任务图谱、关联记录、独占资产与流量、工作文件和 LLM
                    历史将压缩到冷存储。归档完成后可在任务列表的“已归档”页还原。
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>取消</AlertDialogCancel>
                  <AlertDialogAction onClick={() => void archiveTask()}>确认归档</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="inline-flex">{archiveTrigger}</span>
              </TooltipTrigger>
              <TooltipContent>{archiveDisabledReason}</TooltipContent>
            </Tooltip>
          )}
          <Button size="sm" variant={controlVariant} onClick={onControlClick} disabled={terminal || pauseBusy}>
            {controlIcon}
            {controlLabel}
          </Button>
          <AlertDialog open={resumeOpen} onOpenChange={setResumeOpen}>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>恢复任务 #{task.id}？</AlertDialogTitle>
                <AlertDialogDescription>
                  恢复后 Worker
                  将重新领取意图、继续向目标发起请求。若目标已封禁或正在限流，继续执行可能触发更严格的拦截或封禁。请确认封禁情况已解除后再恢复。
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>取消</AlertDialogCancel>
                <AlertDialogAction
                  onClick={() => {
                    setResumeOpen(false);
                    void controlTaskAction("resume");
                  }}
                >
                  确认恢复
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </div>

        {/* 详情元信息条：目标 / 进度 / 审批阻塞 / 运行态，一眼看全 */}
        <div className="text-muted-foreground flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-xs">
          <span className="min-w-0 max-w-full truncate" title={task.goal || task.description}>
            {task.goal || task.description}
          </span>
          <span className="tabular-nums">
            进度 {goalsMet}/{goalsTotal || "—"}
          </span>
          {interceptPendingCount > 0 ? (
            <button
              type="button"
              onClick={() => {
                changeView("assets");
                changeSub("intercept");
              }}
              className="text-tone-amber inline-flex items-center gap-1 hover:underline"
            >
              <ShieldAlertIcon className="size-3" /> {interceptPendingCount} 项待审批
            </button>
          ) : null}
          <span className="font-mono">{EXEC_MODE_LABEL[task.exec_mode ?? "full"] ?? "完整模式"}</span>
          {typeof task.worker_count === "number" && task.worker_count > 0 ? (
            <span className="tabular-nums">Workers {task.worker_count}</span>
          ) : null}
        </div>

        {/* 5 主视图页签 */}
        <div className="no-scrollbar min-w-0 overflow-x-auto">
          <div className="bg-muted inline-flex h-8 w-fit min-w-max items-center justify-center rounded-lg p-[3px]">
            {MAIN_VIEWS.map((item) => {
              const active = view === item.value;
              return (
                <button
                  key={item.value}
                  type="button"
                  onClick={() => changeView(item.value)}
                  className={cn(
                    "inline-flex h-[calc(100%-1px)] items-center justify-center gap-1.5 rounded-md border border-transparent px-2.5 text-sm font-medium whitespace-nowrap transition-all",
                    active ? "bg-background text-foreground shadow-sm" : "text-foreground/60 hover:text-foreground",
                  )}
                >
                  {item.label}
                  {item.value === "assets" && interceptPendingCount > 0 && (
                    <span className="inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-amber-500 px-1 text-[12px] leading-none font-semibold text-white">
                      {interceptPendingCount > 99 ? "99+" : interceptPendingCount}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>
      </header>

      <div className="flex min-h-0 flex-1">
        {/* 主区：子视角 Segmented + 内容 */}
        <div className="flex min-h-0 min-w-0 flex-1 flex-col p-4 lg:p-6">
          {activeSubs.length > 1 && (
            <div className="mb-3 flex shrink-0 flex-wrap items-center gap-1.5">
              {activeSubs.map((item) => {
                const active = activeSub === item.value;
                return (
                  <button
                    key={item.value}
                    type="button"
                    onClick={() => changeSub(item.value)}
                    aria-pressed={active}
                    className={cn(
                      "rounded-md border px-2.5 py-1 text-xs font-medium transition-colors",
                      active
                        ? "border-primary/50 bg-primary/10 text-primary"
                        : "border-border bg-card text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {item.label}
                  </button>
                );
              })}
            </div>
          )}

          {view === "sessions" && (
            <div className="flex min-h-0 flex-1 flex-col">
              <SessionsTab taskId={id} />
            </div>
          )}

          {view === "explore" && (
            <div className="min-h-0 flex-1 overflow-y-auto pr-1">
              {activeSub === "overview" && <OverviewTab taskId={id} />}
              {activeSub === "graph" && <GraphTab taskId={id} />}
              {activeSub === "broadcast" && <BroadcastTab taskId={id} />}
              {activeSub === "frontier" && coverage && <FrontierTab taskId={id} />}
              {activeSub === "methodology" && <MethodologyPanel taskId={id} />}
            </div>
          )}

          {view === "findings" && (
            <div className="min-h-0 flex-1 overflow-y-auto pr-1">
              {activeSub === "findings" && <FindingsTab taskId={id} />}
              {activeSub === "retests" && <RetestsTab key={id} taskId={id} />}
            </div>
          )}

          {view === "assets" && (
            <div className="min-h-0 flex-1 overflow-y-auto pr-1">
              {activeSub === "assets" && <AssetsTab taskId={id} />}
              {activeSub === "postex" && <PostexTab key={id} taskId={id} />}
              {activeSub === "intercept" && <InterceptTab taskId={id} />}
            </div>
          )}

          {view === "report" && (
            <div className="min-h-0 flex-1 overflow-y-auto pr-1">
              <ReportTab taskId={id} />
            </div>
          )}
        </div>

        {/* 右侧任务态势栏（xl 起常驻） */}
        <aside className="hidden w-72 shrink-0 flex-col gap-3 overflow-y-auto border-l p-4 xl:flex">
          <section className="rounded-lg border bg-card p-3">
            <h2 className="text-muted-foreground mb-2 text-xs font-semibold">任务上下文</h2>
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-xs">
              <dt className="text-muted-foreground">目标</dt>
              <dd className="min-w-0 truncate font-mono" title={task.goal || task.description}>
                {task.goal || task.description || "—"}
              </dd>
              <dt className="text-muted-foreground">执行模式</dt>
              <dd>{EXEC_MODE_LABEL[task.exec_mode ?? "full"] ?? "完整模式"}</dd>
              <dt className="text-muted-foreground">目标进度</dt>
              <dd className="tabular-nums">
                {goalsMet}/{goalsTotal || "—"}
              </dd>
              <dt className="text-muted-foreground">在途 Worker</dt>
              <dd className="tabular-nums">{task.in_flight ?? 0}</dd>
              <dt className="text-muted-foreground">Token</dt>
              <dd className="tabular-nums" title={task.tokens ? "输入 + 输出 + 缓存读取" : undefined}>
                {task.tokens ? fmtTokens(totalTokens) : "—"}
              </dd>
            </dl>
          </section>

          <section className="rounded-lg border bg-card p-3">
            <h2 className="text-muted-foreground mb-2 text-xs font-semibold">红旗待办</h2>
            <ul className="space-y-1.5 text-xs">
              <li>
                <button
                  type="button"
                  onClick={() => {
                    changeView("assets");
                    changeSub("intercept");
                  }}
                  className="flex w-full items-center justify-between gap-2 rounded px-1.5 py-1 text-left hover:bg-muted"
                >
                  <span className="flex items-center gap-1.5">
                    <ShieldAlertIcon className="size-3.5" /> 待审批阻塞
                  </span>
                  <span
                    className={cn(
                      "font-semibold tabular-nums",
                      interceptPendingCount > 0 ? "text-tone-amber" : "text-muted-foreground",
                    )}
                  >
                    {interceptPendingCount}
                  </span>
                </button>
              </li>
              <li className="flex items-center justify-between gap-2 px-1.5 py-1">
                <span className="flex items-center gap-1.5">
                  <TargetIcon className="size-3.5" /> 未覆盖目标
                </span>
                <span
                  className={cn(
                    "font-semibold tabular-nums",
                    uncovered > 0 ? "text-tone-amber" : "text-muted-foreground",
                  )}
                >
                  {uncovered}
                </span>
              </li>
              <li className="flex items-center justify-between gap-2 px-1.5 py-1">
                <span className="flex items-center gap-1.5">
                  <RotateCcwIcon className="size-3.5" /> 待复测
                </span>
                <button
                  type="button"
                  onClick={() => {
                    changeView("findings");
                    changeSub("retests");
                  }}
                  className="text-primary hover:underline"
                >
                  查看
                </button>
              </li>
            </ul>
          </section>

          <section className="rounded-lg border bg-card p-3">
            <h2 className="text-muted-foreground mb-2 text-xs font-semibold">复现与报告</h2>
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-xs">
              <dt className="text-muted-foreground">已登记漏洞</dt>
              <dd className="tabular-nums">{findingsTotal}</dd>
              <dt className="text-muted-foreground">严重 / 高危</dt>
              <dd className="tabular-nums">
                <span className="text-tone-red">{task.findings?.critical ?? 0}</span> /{" "}
                <span className="text-tone-red">{task.findings?.high ?? 0}</span>
              </dd>
            </dl>
            <Button size="sm" variant="outline" className="mt-2 w-full" onClick={() => changeView("report")}>
              <FileTextIcon className="size-3.5" /> 生成初稿 / 查看报告
            </Button>
          </section>

          <section className="rounded-lg border bg-card p-3">
            <h2 className="text-muted-foreground mb-2 text-xs font-semibold">快捷操作</h2>
            <div className="flex flex-col gap-1.5">
              <Button
                size="sm"
                variant={controlVariant}
                onClick={onControlClick}
                disabled={terminal || pauseBusy}
                className="w-full"
              >
                {controlIcon}
                {controlLabel}
              </Button>
              <Button asChild size="sm" variant="outline" className="w-full">
                <Link href={`/function/findings?task=${encodeURIComponent(task.id)}`}>查看任务漏洞</Link>
              </Button>
            </div>
          </section>
        </aside>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
