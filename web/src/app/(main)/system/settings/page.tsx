"use client";

import * as React from "react";

import {
  BotIcon,
  CheckCircle2Icon,
  CoinsIcon,
  CpuIcon,
  DatabaseIcon,
  FileCheck2Icon,
  FootprintsIcon,
  GaugeIcon,
  HardDriveIcon,
  InfoIcon,
  LinkIcon,
  Minimize2Icon,
  NetworkIcon,
  PaletteIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { AppearanceSettings } from "@/components/appearance-settings";
import { SettingsCard, SettingsInputRow, SettingsSection, SettingsTabs } from "@/components/settings-kit";
import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type {
  AuditChainResult,
  AuditOrphanReport,
  AuditVerifyResult,
  GlobalGuardStatus,
  NoaCompactionSession,
  NoaCompactionStats,
  Settings,
  Task,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { UpdateCard } from "./_components/update-card";

/** 顶部分段 Tab，与下方各 SettingsSection 的 id 一一对应。 */
const SETTINGS_SECTIONS = [
  { id: "appearance", label: "外观与主题", icon: PaletteIcon },
  { id: "network", label: "出网与网络", icon: NetworkIcon },
  { id: "agent-behavior", label: "Agent 行为", icon: BotIcon },
  { id: "run-params", label: "运行参数", icon: GaugeIcon },
  { id: "storage", label: "数据与存储", icon: DatabaseIcon },
  { id: "compaction-board", label: "压缩看板", icon: CpuIcon },
  { id: "overview", label: "版本更新", icon: InfoIcon },
];

/** 卡片内的一行「标签 + 控件」，把来源 / 代理 / Key / 测试压成紧凑子行。 */
function SettingLine({ label, children, hint }: { label: string; children: React.ReactNode; hint?: React.ReactNode }) {
  return (
    <div className="border-border/50 flex flex-col gap-1 border-b py-1.5 last:border-0">
      <div className="flex items-center justify-between gap-3">
        <span className="text-muted-foreground shrink-0 text-[12px]">{label}</span>
        <div className="flex min-w-0 items-center justify-end gap-2">{children}</div>
      </div>
      {hint && <p className="text-muted-foreground text-[12px] leading-snug">{hint}</p>}
    </div>
  );
}

export default function SystemSettingsPage() {
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [postexEnabled, setPostexEnabled] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [reloadToken, setReloadToken] = React.useState(0);
  // 最近一次成功读取的时间：读取失败时显式标注数据新鲜度，不把缓存伪装成实时值。
  const [lastOkAt, setLastOkAt] = React.useState<number | null>(null);
  const [nowTick, setNowTick] = React.useState(() => Date.now());
  React.useEffect(() => {
    const t = setInterval(() => {
      if (!document.hidden) setNowTick(Date.now());
    }, 5000);
    return () => clearInterval(t);
  }, []);
  const [patchSaving, setPatchSaving] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // 任务级 token 预算（input+output 合计，0=不限；不依赖价格表）。
  const [tokenLimit, setTokenLimit] = React.useState("0");
  const [savingTokenLimit, setSavingTokenLimit] = React.useState(false);
  // 收工宽限数（0=全查清才停）。只放宽「何时停」，不改结论等级。
  const [coverageTolerance, setCoverageTolerance] = React.useState("0");
  const [savingCoverageTolerance, setSavingCoverageTolerance] = React.useState(false);
  // 实验功能:noa 上下文压缩(默认关)。
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // 展示层：按 session 摊开压缩账本与归档体积。
  const [noaDays, setNoaDays] = React.useState(30);
  const [noaStats, setNoaStats] = React.useState<NoaCompactionStats | null>(null);
  const [noaStatsLoading, setNoaStatsLoading] = React.useState(false);
  // 加载失败要能说出来：只留 null 的话，面板会永远停在「加载中…」，把「取不到」
  // 显示成「还在取」。
  const [noaStatsError, setNoaStatsError] = React.useState<string | null>(null);
  // 归档保留天数（0=不自动清）。只清「宿主已删且过期」的孤儿，活会话不动。
  const [noaTTL, setNoaTTL] = React.useState(0);
  // 已压缩原文的保留窗口（0=永久）。作用于**活着的**会话：超过窗口的非活跃块
  // 只留摘要、回收原文。这是唯一能让「任务一直不删」的归档停止增长的一环。
  const [noaKeep, setNoaKeep] = React.useState(14);
  const [noaSweeping, setNoaSweeping] = React.useState(false);
  // 存储保留窗口（天，0=永久保留）。三项都只收可再生的调试数据，改完下一轮
  // 自动清理生效（最多 6 小时），也可以点「立即清理」马上跑。
  const [llmBodyDays, setLlmBodyDays] = React.useState(7);
  const [trafficIndexDays, setTrafficIndexDays] = React.useState(30);
  const [activityDays, setActivityDays] = React.useState(30);
  const [storageSweeping, setStorageSweeping] = React.useState(false);
  // P0-2 全局护栏：开关与预算走 settings patch；熔断/解除走独立 API，
  // 因为它们会改持久状态并暂停在途任务，不能用普通保存的形状表达。
  const [killSwitchOn, setKillSwitchOn] = React.useState(false);
  const [blastHighRisk, setBlastHighRisk] = React.useState("0");
  const [blastOutbound, setBlastOutbound] = React.useState("0");
  const [blastSeconds, setBlastSeconds] = React.useState("0");
  const [savingGuard, setSavingGuard] = React.useState(false);
  const [guard, setGuard] = React.useState<GlobalGuardStatus | null>(null);
  // P1-1 审计关联链：纯开关，落 settings；开启后新 run 才写链，存量数据不受影响。
  const [auditChainOn, setAuditChainOn] = React.useState(false);
  const [savingAuditChain, setSavingAuditChain] = React.useState(false);
  // 审计链只读核验：任务选择 + 链校验 / 孤儿对账 / 事件表（并入本卡片，不独立成页）。
  const [auditTasks, setAuditTasks] = React.useState<Task[]>([]);
  const [auditTaskID, setAuditTaskID] = React.useState("");
  const [auditWindow, setAuditWindow] = React.useState(300);
  const [auditVerify, setAuditVerify] = React.useState<AuditVerifyResult | null>(null);
  const [auditOrphans, setAuditOrphans] = React.useState<AuditOrphanReport | null>(null);
  const [auditChainResult, setAuditChainResult] = React.useState<AuditChainResult | null>(null);
  const [auditRunning, setAuditRunning] = React.useState(false);

  // 版式层状态：顶部 Tab 切换分组面板；各卡片就地保存，不再有全局搜索/保存全部。
  const [activeTab, setActiveTab] = React.useState<string>(() => {
    if (typeof window !== "undefined") {
      const h = window.location.hash.replace(/^#/, "");
      if (SETTINGS_SECTIONS.some((s) => s.id === h)) return h;
    }
    return "appearance";
  });
  const [query, setQuery] = React.useState("");

  // 锚点直达：/system/settings#appearance 等 hash 变化时切到对应分组。
  React.useEffect(() => {
    const sync = () => {
      const h = window.location.hash.replace(/^#/, "");
      if (SETTINGS_SECTIONS.some((s) => s.id === h)) setActiveTab(h);
    };
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);

  const apply = React.useCallback((s: Settings) => {
    setLoadError(null);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setPostexEnabled(!!s.postex_enabled);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setProxyInput(s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setWorkers(String(s.workers ?? 3));
    setTokenLimit(String(s.task_token_limit ?? 0));
    setCoverageTolerance(String(s.coverage_unknown_tolerance ?? 0));
    setKillSwitchOn(!!s.kill_switch_enabled);
    setBlastHighRisk(String(s.blast_high_risk_calls ?? 0));
    setBlastOutbound(String(s.blast_outbound_requests ?? 0));
    setBlastSeconds(String(s.blast_outbound_seconds ?? 0));
    setAuditChainOn(!!s.audit_chain_enabled);
    setNoaCompaction(!!s.noa_compaction);
    setNoaTTL(s.noa_archive_ttl_days ?? 0);
    setNoaKeep(s.noa_archive_keep_days ?? 14);
    setLlmBodyDays(s.llm_record_retention_days ?? 14);
    setTrafficIndexDays(s.traffic_index_retention_days ?? 30);
    setActivityDays(s.activity_retention_days ?? 30);
  }, []);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("并发数必须是大于 0 的整数");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success("已保存并发工作 agent 数（对之后启动的任务生效）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingWorkers(false));
  };

  const saveTokenLimit = () => {
    const n = Number(tokenLimit);
    if (!Number.isInteger(n) || n < 0) {
      toast.error("token 预算必须是非负整数（0 表示不限）");
      return;
    }
    setSavingTokenLimit(true);
    api
      .setSettings({ task_token_limit: n })
      .then((s) => {
        apply(s);
        toast.success(n > 0 ? "已保存 token 预算（对之后启动的任务生效）" : "已关闭 token 预算");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingTokenLimit(false));
  };

  const saveCoverageTolerance = () => {
    const n = Number(coverageTolerance);
    if (!Number.isInteger(n) || n < 0 || n > 50) {
        toast.error("宽限数须是 0–50 的整数（0=全查清）");
      return;
    }
    setSavingCoverageTolerance(true);
    api
      .setSettings({ coverage_unknown_tolerance: n })
      .then((s) => {
        apply(s);
        toast.success(n > 0 ? `已保存：剩 ${n} 个没查清也能收工` : "已恢复：全部查清才收工");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingCoverageTolerance(false));
  };

  const refreshGuard = React.useCallback(() => {
    api
      .globalGuard()
      .then(setGuard)
      .catch(() => setGuard(null));
  }, []);

  React.useEffect(() => {
    refreshGuard();
  }, [refreshGuard]);

  const saveGuard = () => {
    const high = Number(blastHighRisk);
    const out = Number(blastOutbound);
    const sec = Number(blastSeconds);
    if (![high, out].every((n) => Number.isInteger(n) && n >= 0) || !Number.isFinite(sec) || sec < 0) {
      toast.error("三项上限都必须是非负数（0 表示不限）");
      return;
    }
    setSavingGuard(true);
    api
      .setSettings({
        kill_switch_enabled: killSwitchOn,
        blast_high_risk_calls: high,
        blast_outbound_requests: out,
        blast_outbound_seconds: sec,
      })
      .then((s) => {
        apply(s);
        refreshGuard();
        toast.success(killSwitchOn ? "已保存全局护栏配置" : "已关闭全局护栏");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingGuard(false));
  };

  const saveAuditChain = () => {
    setSavingAuditChain(true);
    api
      .setSettings({ audit_chain_enabled: auditChainOn })
      .then((s) => {
        apply(s);
        toast.success(auditChainOn ? "已开启审计关联链（对之后启动的 run 生效）" : "已关闭审计关联链");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingAuditChain(false));
  };

  // 审计核验：任务列表按需装载；三个只读端点并发查询。
  React.useEffect(() => {
    api
      .tasks()
      .then((r) => {
        setAuditTasks(r.tasks);
        setAuditTaskID((cur) => cur || (r.tasks[0] ? String(r.tasks[0].id) : ""));
      })
      .catch(() => {
        // 审计核验是次要功能，任务列表装载失败不打扰主配置流程。
      });
  }, []);

  const runAudit = React.useCallback(async () => {
    if (!auditTaskID) {
      toast.error("请先选择一个任务");
      return;
    }
    setAuditRunning(true);
    setAuditVerify(null);
    setAuditOrphans(null);
    setAuditChainResult(null);
    // 三个只读端点彼此独立：一个失败不该把另外两项也抹掉（原来用 Promise.all，
    // 任一 reject 就全丢，排查时看不到已成功返回的链完整性/事件）。
    const [v, o, c] = await Promise.allSettled([
      api.auditVerify(auditTaskID),
      api.auditOrphans(auditTaskID, auditWindow),
      api.auditChain(auditTaskID, 200),
    ]);
    if (v.status === "fulfilled") setAuditVerify(v.value);
    if (o.status === "fulfilled") setAuditOrphans(o.value);
    if (c.status === "fulfilled") setAuditChainResult(c.value);
    const results = [
      { name: "链完整性", r: v },
      { name: "孤儿对账", r: o },
      { name: "链事件", r: c },
    ] as const;
    const failed = results.filter((x) => x.r.status === "rejected");
    if (failed.length) {
      const detail = failed
        .map(
          (x) =>
            `${x.name}: ${(x.r as PromiseRejectedResult).reason instanceof Error ? (x.r as PromiseRejectedResult).reason.message : "未知错误"}`,
        )
        .join("；");
      toast.error(`审计核验部分失败：${detail}`);
    }
    setAuditRunning(false);
  }, [auditTaskID, auditWindow]);

  const changeGuard = (trip: boolean) => {
    setSavingGuard(true);
    const call = trip ? api.tripGlobalGuard("管理员手动熔断") : api.resetGlobalGuard();
    call
      .then((g) => {
        setGuard(g);
        toast.success(trip ? "已熔断：所有新动作被拒，在途任务已暂停" : "已解除熔断并清零计数；任务需手动恢复");
      })
      .catch((e) => toast.error("操作失败：" + (e as Error).message))
      .finally(() => setSavingGuard(false));
  };

  const ready = !loading && !loadError;

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadToken 专门用于触发重新读取
  React.useEffect(() => {
    let alive = true;
    setLoading(true);
    setLoadError(null);
    api
      .settings()
      .then((s) => {
        if (!alive) return;
        apply(s);
        setLastOkAt(Date.now());
      })
      .catch((e: unknown) => {
        if (alive) setLoadError(e instanceof Error ? e.message : "读取配置失败");
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [apply, reloadToken]);

  const loadNoaStats = React.useCallback((days: number) => {
    setNoaStatsLoading(true);
    setNoaStatsError(null);
    api
      .noaCompactionStats(days)
      .then((s) => {
        // 缺 totals/sessions 说明拿到的不是统计结构（mock 兜底、网关错误页等）。
        // 这种半截数据直接当失败处理：整页不该因为一块看板挂了就白屏。
        if (!s?.totals || !Array.isArray(s.sessions)) throw new Error("统计接口返回结构不完整");
        setNoaStats(s);
        setNoaStatsError(null);
      })
      .catch((e) => {
        setNoaStats(null);
        setNoaStatsError((e as Error).message || "请求失败");
      })
      .finally(() => setNoaStatsLoading(false));
  }, []);
  React.useEffect(() => {
    loadNoaStats(noaDays);
  }, [loadNoaStats, noaDays]);

  const fmtBytes = (n: number) => {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(1)} MB`;
  };
  // 每次压缩平均释放了窗口的几成 —— 这是判断 noa 值不值得常开的分母。limit 为 0
  // 表示事件里没有窗口（旧记录或当时拿不到），此时宁可不给百分比，也不除一个假窗口。
  const noaReclaimShare = (row: NoaCompactionSession): string | null => {
    if (row.limit <= 0 || row.compressions <= 0) return null;
    const share = row.tokens_reclaimed / row.compressions / row.limit;
    if (!Number.isFinite(share) || share <= 0) return null;
    const pct = share * 100;
    return `${pct < 10 ? pct.toFixed(1) : Math.round(pct)}%`;
  };
  const stat = (label: string, value: string) => (
    <div className="bg-card px-3 py-2">
      <div className="text-muted-foreground text-[12px]">{label}</div>
      <div className="text-sm font-medium tabular-nums">{value}</div>
    </div>
  );

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启 Agent 自动绑定流量" : "已关闭 Agent 自动绑定流量");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const togglePostexEnabled = (v: boolean) => {
    setPostexEnabled(v);
    setSaving(true);
    api
      .setSettings({ postex_enabled: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启后渗透能力" : "已关闭后渗透能力");
      })
      .catch((e) => {
        setPostexEnabled(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    setPatchSaving(true);
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启长对话智能压缩（对之后启动的运行生效）" : "已关闭长对话智能压缩（恢复内置压缩）");
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setPatchSaving(false));
  };

  const saveNoaTTL = (days: number) => {
    const prev = noaTTL;
    setNoaTTL(days); // optimistic
    setPatchSaving(true);
    api
      .setSettings({ noa_archive_ttl_days: days })
      .then((s) => {
        apply(s);
        toast.success(days > 0 ? `已设为保留 ${days} 天（下一轮清理生效）` : "已关闭归档自动清理");
      })
      .catch((e) => {
        setNoaTTL(prev); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setPatchSaving(false));
  };

  const saveNoaKeep = (days: number) => {
    const prev = noaKeep;
    setNoaKeep(days); // optimistic
    setPatchSaving(true);
    api
      .setSettings({ noa_archive_keep_days: days })
      .then((s) => {
        apply(s);
        toast.success(days > 0 ? `原文保留 ${days} 天（下一轮清理生效）` : "已改为永久保留原文");
      })
      .catch((e) => {
        setNoaKeep(prev); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setPatchSaving(false));
  };

  const sweepNoaArchives = () => {
    setNoaSweeping(true);
    api
      .noaArchiveSweep()
      .then((sum) => {
        // 一轮清理可能同时做两件事：删整目录孤儿(removed)，回收活会话原文块
        // (pruned_blocks)。两者都为 0 才是「没回收到空间」，并把保留原因讲清楚，
        // 避免「过期了为什么不删」的困惑——宿主仍在的按设计就是不能删。
        const parts: string[] = [];
        if (sum.removed > 0) parts.push(`清理孤儿归档 ${sum.removed} 个（${fmtBytes(sum.bytes)}）`);
        if (sum.pruned_blocks > 0) parts.push(`回收原文 ${sum.pruned_blocks} 块（${fmtBytes(sum.pruned_bytes)}）`);
        if (parts.length) {
          const kept: string[] = [];
          if (sum.kept_live > 0) kept.push(`宿主仍在 ${sum.kept_live} 个`);
          if (sum.fresh > 0) kept.push(`未到期 ${sum.fresh} 个`);
          toast.success(`${parts.join("，")}${kept.length ? `；保留 ${kept.join("、")}` : ""}`);
        } else {
          const reasons: string[] = [];
          if (sum.kept_live > 0) reasons.push(`${sum.kept_live} 个宿主仍在（按设计保留）`);
          if (sum.fresh > 0) reasons.push(`${sum.fresh} 个未到保留期`);
          if (sum.failed > 0) reasons.push(`${sum.failed} 个判定失败未动`);
          if (sum.busy > 0) reasons.push(`${sum.busy} 个会话正在活动`);
          toast.success(
            reasons.length ? `无需回收：${reasons.join("、")}` : "无需回收：当前没有过期归档，原文也都在保留窗口内",
          );
        }
        loadNoaStats(noaDays);
      })
      .catch((e) => toast.error(`清理失败：${(e as Error).message}`))
      .finally(() => setNoaSweeping(false));
  };

  // 三个保留窗口的保存逻辑一样：乐观更新，失败回滚。分开写而不是抽一个带 key
  // 参数的通用函数，是为了让 setSettings 的入参保持字面量——计算属性名会让
  // Partial<Settings> 失去类型检查，改错 key 时编译期发现不了。
  const saveLlmBodyDays = (days: number) => {
    const prev = llmBodyDays;
    setLlmBodyDays(days);
    setPatchSaving(true);
    api
      .setSettings({ llm_record_retention_days: days })
      .then((s) => {
        apply(s);
        toast.success(days > 0 ? `记录正文保留 ${days} 天（下一轮清理生效）` : "记录正文改为永久保留");
      })
      .catch((e) => {
        setLlmBodyDays(prev);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setPatchSaving(false));
  };

  const saveTrafficIndexDays = (days: number) => {
    const prev = trafficIndexDays;
    setTrafficIndexDays(days);
    setPatchSaving(true);
    api
      .setSettings({ traffic_index_retention_days: days })
      .then((s) => {
        apply(s);
        toast.success(days > 0 ? `全文索引保留 ${days} 天（下一轮清理生效）` : "全文索引改为永久保留");
      })
      .catch((e) => {
        setTrafficIndexDays(prev);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setPatchSaving(false));
  };

  const saveActivityDays = (days: number) => {
    const prev = activityDays;
    setActivityDays(days);
    setPatchSaving(true);
    api
      .setSettings({ activity_retention_days: days })
      .then((s) => {
        apply(s);
        toast.success(days > 0 ? `活动流保留 ${days} 天（下一轮清理生效）` : "活动流改为永久保留");
      })
      .catch((e) => {
        setActivityDays(prev);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setPatchSaving(false));
  };

  const sweepStorage = () => {
    setStorageSweeping(true);
    api
      .storageSweep()
      .then((sum) => {
        const total = sum.llm_bodies_pruned + sum.traffic_index_pruned + sum.activity_deleted;
        toast.success(
          total > 0
            ? `已回收：记录正文 ${sum.llm_bodies_pruned} 条、流量索引 ${sum.traffic_index_pruned} 条、事件 ${sum.activity_deleted} 行`
            : "没有超出保留窗口的数据",
        );
      })
      .catch((e) => toast.error(`清理失败：${(e as Error).message}`))
      .finally(() => setStorageSweeping(false));
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success("已保存网络搜索配置");
      })
      .catch((e) => {
        toast.error("保存失败：" + (e as Error).message);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success("已保存 Brave API Key");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success("已保存 Tavily API Key");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? "已保存出口代理" : "已清除出口代理（改为直连）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? "已保存全局代理" : "已清除全局代理（改为直连）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingGlobalProxy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`搜索测试成功 · ${r.backend} 返回 ${r.count} 条结果`);
        else toast.error("搜索测试失败：" + (r.error || "未知错误"));
      })
      .catch((e) => toast.error("搜索测试失败：" + (e as Error).message))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  const q = query.trim().toLowerCase();
  const match = (...words: string[]) => !q || words.join(" ").toLowerCase().includes(q);

  return (
    <PageShell mode="scroll">
      <div className="flex min-w-0 flex-1 flex-col gap-4">
        <PageHeader
          icon={<ShieldIcon />}
          title="系统配置"
          scope="全局"
          description="按功能分组管理 · 每项就地保存"
          actions={
            <span
              className={cn(
                "inline-flex items-center gap-1.5 text-[12px]",
                loadError ? "text-destructive" : loading ? "text-muted-foreground" : "text-tone-green",
              )}
            >
              <span
                className={cn(
                  "size-1.5 rounded-full",
                  loadError ? "bg-destructive" : loading ? "animate-pulse bg-muted-foreground/50" : "bg-emerald-500",
                )}
              />
              {loadError
                ? lastOkAt
                  ? `读取失败 · 显示 ${Math.max(0, Math.round((nowTick - lastOkAt) / 1000))}s 前的最近成功配置`
                  : "读取失败 · 尚无成功配置"
                : loading
                  ? "读取中"
                  : "已读取"}
              {loadError && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="ml-1 h-6 text-[12px]"
                  onClick={() => setReloadToken((v) => v + 1)}
                >
                  重试
                </Button>
              )}
            </span>
          }
        />

        <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-4 md:flex-row md:gap-5">
          {/* 左侧竖版分组导航（移动端退化为顶部横排） */}
          <div className="md:w-48 md:shrink-0">
            <SettingsTabs
              tabs={SETTINGS_SECTIONS}
              active={activeTab}
              onChange={(id) => {
                setActiveTab(id);
                if (typeof window !== "undefined") {
                  window.history.replaceState(null, "", `${window.location.pathname}#${id}`);
                }
              }}
              variant="vertical"
            />
          </div>

          {/* 右侧内容区：当前分组的卡片，单列堆叠 */}
          <div className="flex min-w-0 flex-1 flex-col">
            {activeTab === "appearance" && <AppearanceSettings platform="pentest" />}

            {activeTab === "network" && (
              <SettingsSection id="network" title="出网与网络" description="代理 · 搜索来源" stack>
                {match("全局代理 代理 出网") && (
                  <SettingsCard
                    icon={NetworkIcon}
                    title="全局代理"
                    status={
                      ready
                        ? { on: !!globalProxyInput.trim(), text: globalProxyInput.trim() ? "已配置" : "直连" }
                        : undefined
                    }
                    summary="给所有 Agent 的目标流量设一个统一出口（跳板机 / 隐藏源 IP）。留空就是直连。"
                    meta={
                      <span>
                        当前：
                        <span className="text-foreground/80">
                          {globalProxyInput.trim() ? "已配置代理" : "直连（未配置）"}
                        </span>
                      </span>
                    }
                    effective="下次工具调用"
                    details={
                      <>
                        <p>
                          <b>是什么</b>：所有 Agent 访问目标时都走这个代理，支持 http / https / socks5，可带{" "}
                          <code>user:pass</code> 认证。留空=直连。
                        </p>
                        <p>
                          <b>怎么生效</b>：保存后，下一次工具调用就走新出口；网络搜索代理、LLM
                          代理是各自独立的，不受这里影响。
                        </p>
                        <p>
                          <b>注意</b>：开启流量捕获时，它作为记录代理的<b>上游</b>
                          （流量仍全量落库，再经此代理出网）；关闭捕获时直接注入 Agent 的 bash / WebFetch。
                        </p>
                        <p>
                          <b>建议</b>：主要用 socks5 时，建议在流量页开启「流量捕获」——由 MITM
                          亲自拨号，工具无感知、比依赖各工具的 <code>ALL_PROXY</code> 支持更稳。
                        </p>
                      </>
                    }
                  >
                    <SettingsInputRow
                      id="global-proxy"
                      placeholder="socks5://user:pass@host:1080 或 http://host:port（留空=直连）"
                      value={globalProxyInput}
                      onValueChange={setGlobalProxyInput}
                      onSave={saveGlobalProxy}
                      saving={savingGlobalProxy}
                      disabled={!ready || savingGlobalProxy}
                    />
                  </SettingsCard>
                )}

                {match("网络搜索 搜索 来源 出口 key") && (
                  <SettingsCard
                    icon={SearchIcon}
                    title="网络搜索"
                    status={
                      ready
                        ? { on: webSearch, tone: webSearch ? "on" : "off", text: webSearch ? "已开启" : "已关闭" }
                        : undefined
                    }
                    summary="让 Agent 能联网查资料的总开关。开启后还要在每个 Agent 里单独打开 web_search 才生效。"
                    meta={
                      <span>
                        当前：<span className="text-foreground/80">{webSearch ? "已开启" : "已关闭"}</span>
                        {webSearch && (
                          <>
                            {" "}
                            · 来源：<span className="text-foreground/80">{backend}</span>
                          </>
                        )}
                      </span>
                    }
                    effective="即时生效"
                    details={
                      <>
                        <p>
                          <b>是什么</b>：网络搜索的总开关 + 来源配置。搜索只返回标题 / 链接 / 摘要，不抓正文（抓正文由
                          WebFetch 负责）。
                        </p>
                        <p>
                          <b>怎么生效</b>：这里开总闸后，还要去<b>每个 Agent 的配置</b>里单独勾选 web_search，那个 Agent
                          才会真的搜索。
                        </p>
                        <p>
                          <b>注意</b>：网络搜索<b>不走</b>记录代理，也不进流量留痕，独立于流量捕获。总开关关闭时，各
                          Agent 的搜索开关不可用。
                        </p>
                        <p>
                          <b>建议</b>：来源优先用 DuckDuckGo（免费、无需 Key）；要更稳定的结果再配 Brave / Tavily 的
                          Key。DeepSeek 来源每次会额外消耗一次模型调用。
                        </p>
                      </>
                    }
                    contentClassName="gap-1"
                    action={
                      <Switch
                        id="web-search"
                        checked={webSearch}
                        disabled={!ready || saving}
                        onCheckedChange={(v) => {
                          setWebSearch(v); // optimistic
                          saveWebSearch({ web_search_enabled: v });
                        }}
                        aria-label="网络搜索总开关"
                      />
                    }
                  >
                    {!webSearch && (
                      <p className="text-muted-foreground text-[12px]">
                        开启后可选择搜索来源，并在各 Agent 配置里单独启用。
                      </p>
                    )}
                    {webSearch && (
                      <div className="flex flex-col">
                        <SettingLine label="搜索来源">
                          <Select
                            value={backend}
                            disabled={!ready || saving}
                            onValueChange={(v) => {
                              setBackend(v); // optimistic
                              saveWebSearch({ web_search_backend: v });
                            }}
                          >
                            <SelectTrigger className="h-7 w-48 shrink-0 text-xs">
                              <SelectValue placeholder="选择来源" />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="ddgs">DuckDuckGo（ddgs · 免费无 Key）</SelectItem>
                              <SelectItem value="brave-free">Brave（免费版 · 需 Key）</SelectItem>
                              <SelectItem value="tavily">Tavily（需 Key）</SelectItem>
                              <SelectItem value="deepseek">DeepSeek（官方）</SelectItem>
                            </SelectContent>
                          </Select>
                        </SettingLine>

                        {backend === "deepseek" && (
                          <p className="text-muted-foreground py-2 text-[12px] leading-relaxed">
                            复用当前激活的 LLM 配置，仅支持 DeepSeek 官方模型且须用 anthropic 协议；搜索由服务端执行，
                            每次额外消耗一次模型调用，不经过出口代理也不计入流量留痕，返回只有标题和链接。
                          </p>
                        )}

                        {backend === "brave-free" && (
                          <SettingLine
                            label="Brave API Key"
                            hint={
                              braveNeedsKey ? "已选择 Brave 但尚未配置 Key —— 保存 Key 前搜索工具不会启用。" : undefined
                            }
                          >
                            {braveKeySet && <span className="text-tone-green shrink-0 text-[12px]">已配置</span>}
                            <Input
                              id="brave-key"
                              type="password"
                              autoComplete="off"
                              placeholder={braveKeySet ? "已配置（留空则不变）" : "输入 Brave API Key"}
                              value={braveKeyInput}
                              disabled={!ready || savingKey}
                              onChange={(e) => setBraveKeyInput(e.target.value)}
                              className="h-7 w-52 text-xs"
                            />
                            <Button
                              type="button"
                              size="sm"
                              className="h-7 text-xs"
                              onClick={saveBraveKey}
                              disabled={!ready || savingKey || braveKeyInput.trim() === ""}
                            >
                              保存
                            </Button>
                          </SettingLine>
                        )}

                        {backend === "tavily" && (
                          <SettingLine
                            label="Tavily API Key"
                            hint={
                              !tavilyKeySet
                                ? "已选择 Tavily 但尚未配置 Key —— 保存 Key 前搜索工具不会启用。"
                                : undefined
                            }
                          >
                            {tavilyKeySet && <span className="text-tone-green shrink-0 text-[12px]">已配置</span>}
                            <Input
                              id="tavily-key"
                              type="password"
                              autoComplete="off"
                              placeholder={tavilyKeySet ? "已配置（留空则不变）" : "输入 Tavily API Key（tvly-…）"}
                              value={tavilyKeyInput}
                              disabled={!ready || savingTavilyKey}
                              onChange={(e) => setTavilyKeyInput(e.target.value)}
                              className="h-7 w-52 text-xs"
                            />
                            <Button
                              type="button"
                              size="sm"
                              className="h-7 text-xs"
                              onClick={saveTavilyKey}
                              disabled={!ready || savingTavilyKey || tavilyKeyInput.trim() === ""}
                            >
                              保存
                            </Button>
                          </SettingLine>
                        )}

                        <SettingLine
                          label="出口代理"
                          hint="仅用于访问搜索端点（VPN/SOCKS 等）；留空=直连，与记录流量的 MITM 代理无关。"
                        >
                          <Input
                            id="ws-proxy"
                            autoComplete="off"
                            placeholder="http://host:port 或 socks5://host:port"
                            value={proxyInput}
                            disabled={!ready || savingProxy}
                            onChange={(e) => setProxyInput(e.target.value)}
                            className="h-7 w-52 text-xs"
                          />
                          <Button
                            type="button"
                            size="sm"
                            className="h-7 text-xs"
                            onClick={saveProxy}
                            disabled={!ready || savingProxy}
                          >
                            保存
                          </Button>
                        </SettingLine>

                        <SettingLine label="测试搜索">
                          <span className="text-muted-foreground hidden text-[12px] sm:inline">
                            用当前配置实际搜索一次「test」
                          </span>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            className="h-7 text-xs"
                            onClick={runTest}
                            disabled={!ready || testing}
                          >
                            {testing ? "测试中…" : "测试搜索"}
                          </Button>
                        </SettingLine>
                      </div>
                    )}
                  </SettingsCard>
                )}
              </SettingsSection>
            )}

            {activeTab === "agent-behavior" && (
              <SettingsSection
                id="agent-behavior"
                title="Agent 行为"
                description={patchSaving ? "保存中…" : "自动绑定 · 实验开关"}
                stack
              >
                {match("Agent 自动绑定 流量") && (
                  <SettingsCard
                    icon={LinkIcon}
                    title="Agent 自动绑定流量"
                    status={
                      ready ? { on: agentTrafficBinding, text: agentTrafficBinding ? "已开启" : "已关闭" } : undefined
                    }
                    summary="漏洞入库时，让报告 Agent 自动把已有的请求/响应关联成证据。更省事，但更费 Token。"
                    meta={
                      <span>
                        当前：<span className="text-foreground/80">{agentTrafficBinding ? "已开启" : "已关闭"}</span>
                      </span>
                    }
                    effective="下一轮 Agent"
                    details={
                      <>
                        <p>
                          <b>是什么</b>：漏洞写报告时，报告 Agent 自动核对已有 HTTP 请求/响应，把对应流量关联为证据。
                        </p>
                        <p>
                          <b>怎么生效</b>：保存后对下一轮 Agent 生效；关闭则立即拒绝新的自动绑定。
                        </p>
                        <p>
                          <b>注意</b>：查阅数据包和额外工具调用会<b>增加 Token 消耗</b>
                          。TCP、未抓包或没匹配到流量时仍能正常上报。
                        </p>
                        <p>
                          <b>建议</b>：流量证据对你重要、且额度充足时开启；纯快速摸底阶段可关掉省
                          Token。不影响流量捕获、人工绑定和已存证据查看。
                        </p>
                      </>
                    }
                    action={
                      <Switch
                        id="agent-traffic-binding"
                        checked={agentTrafficBinding}
                        disabled={!ready || saving}
                        onCheckedChange={toggleAgentTrafficBinding}
                        aria-label="Agent 自动绑定流量"
                      />
                    }
                  />
                )}
                {match("后渗透 能力") && (
                  <SettingsCard
                    icon={FootprintsIcon}
                    title="后渗透能力"
                    status={ready ? { on: postexEnabled, text: postexEnabled ? "已开启" : "已关闭" } : undefined}
                    summary="任务详情页新增「后渗透」Tab：登记会话/立足点/凭据/外带工件。平台不自建 C2，不执行命令，默认关闭。"
                    meta={
                      <span>
                        当前：<span className="text-foreground/80">{postexEnabled ? "已开启" : "已关闭"}</span>
                      </span>
                    }
                    effective="下一轮 Agent"
                    details={
                      <>
                        <p>
                          <b>是什么</b>：为任务启用后渗透账本——会话、立足点、凭据指纹、外带回执与证据工件。 命令由外部
                          CLI / MCP / Bash 产生，平台只登记句柄与回显哈希。
                        </p>
                        <p>
                          <b>怎么生效</b>：开启后 worker 才拿到 postex_* 工具；凭据原文不入库、不回显，只留 SHA-256
                          指纹与引用。
                        </p>
                        <p>
                          <b>注意</b>：需要配合完整/主动执行档位与 postex
                          工作流阶段才会真正放行工具；关闭时存量任务行为不变。
                        </p>
                      </>
                    }
                    action={
                      <Switch
                        id="postex-enabled"
                        checked={postexEnabled}
                        disabled={!ready || saving}
                        onCheckedChange={togglePostexEnabled}
                        aria-label="后渗透能力"
                      />
                    }
                  />
                )}
              </SettingsSection>
            )}

            {activeTab === "compaction-board" && (
              <SettingsSection id="noa-compaction" title="长对话智能压缩" description="开启开关 · 清理策略" stack>
                {match("noa 上下文 压缩 归档") && (
                  <SettingsCard
                    icon={Minimize2Icon}
                    title="长对话智能压缩"
                    status={ready ? { on: noaCompaction, text: noaCompaction ? "已开启" : "已关闭" } : undefined}
                    summary="长任务跑久了对话历史会撑爆上下文。开启后让模型自动归纳压缩历史，省 token、让任务跑得更久。默认关闭。"
                    meta={
                      <span>
                        当前：<span className="text-foreground/80">{noaCompaction ? "已开启" : "已关闭"}</span>
                      </span>
                    }
                    effective="之后启动的运行"
                    details={
                      <>
                        <p>
                          <b>是什么</b>：由模型主动归纳压缩长对话历史，开启后<b>规划者 / 执行者 / 主 Agent / 对话</b>
                          四类 Agent 统一启用，取代内置压缩。实测投入产出约 1:33（花少量 token 压缩，省下大量上下文）。
                        </p>
                        <p>
                          <b>怎么生效</b>：对之后启动的运行生效，已运行的会话沿用旧设置，无需重建
                          Agent；关闭后新运行即恢复内置压缩。
                        </p>
                        <p>
                          <b>注意</b>：每次压缩消耗一次模型调用（约一两千 token），压缩会丢失细节，但原文归档在{" "}
                          <code>noa/&lt;会话名&gt;/</code> 保留 14 天可回溯。接入失败会自动回退内置压缩，不影响任务。
                        </p>
                        <p>
                          <b>建议</b>：长时间、多 Worker 的重任务建议开启——当前环境已累计回收约 733 万
                          token，运行稳定。短任务保持默认关闭即可。
                        </p>
                      </>
                    }
                    contentClassName="gap-2"
                    action={
                      <Switch
                        id="noa-compaction"
                        checked={noaCompaction}
                        disabled={!ready || patchSaving}
                        onCheckedChange={toggleNoaCompaction}
                        aria-label="noa 上下文压缩"
                      />
                    }
                  >
                    {/* 归档清理策略：两条保留窗口，各自只说自己的作用域。 */}
                    <div className="border-border/60 flex flex-col gap-2 border-b pb-3">
                      <div className="text-xs font-medium">归档清理</div>
                      <div className="grid gap-3 sm:grid-cols-2">
                        <div className="flex flex-col gap-1.5">
                          <span className="text-muted-foreground text-[12px]">孤儿归档 · 任务/会话已删除</span>
                          <div className="flex flex-wrap items-center gap-2">
                            <Select
                              value={String(noaTTL)}
                              disabled={!ready || patchSaving}
                              onValueChange={(v) => saveNoaTTL(Number(v))}
                            >
                              <SelectTrigger className="h-7 w-28 text-xs" aria-label="孤儿归档保留天数">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="0">不自动清</SelectItem>
                                <SelectItem value="1">1 天</SelectItem>
                                <SelectItem value="3">3 天</SelectItem>
                                <SelectItem value="7">7 天</SelectItem>
                                <SelectItem value="14">14 天</SelectItem>
                                <SelectItem value="30">30 天</SelectItem>
                              </SelectContent>
                            </Select>
                            <Button
                              variant="destructive"
                              size="sm"
                              className="h-7 text-xs"
                              onClick={sweepNoaArchives}
                              disabled={noaSweeping || (noaTTL === 0 && noaKeep === 0)}
                              title={
                                noaTTL === 0 && noaKeep === 0 ? "先开一项保留策略" : "立即跑一轮清理，不用等自动那一轮"
                              }
                            >
                              立即清理
                            </Button>
                          </div>
                          <p className="text-muted-foreground text-[12px] leading-relaxed">
                            只清任务/会话已删除的孤儿；还活着的一律不动（删了它续跑要重新压一遍）。
                          </p>
                        </div>

                        <div className="flex flex-col gap-1.5">
                          <span className="text-muted-foreground text-[12px]">原文保留 · 活着的会话</span>
                          <Select
                            value={String(noaKeep)}
                            disabled={!ready || patchSaving}
                            onValueChange={(v) => saveNoaKeep(Number(v))}
                          >
                            <SelectTrigger className="h-7 w-28 text-xs" aria-label="压缩原文保留天数">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="0">永久保留</SelectItem>
                              <SelectItem value="7">7 天</SelectItem>
                              <SelectItem value="14">14 天</SelectItem>
                              <SelectItem value="30">30 天</SelectItem>
                              <SelectItem value="90">90 天</SelectItem>
                            </SelectContent>
                          </Select>
                          <p className="text-muted-foreground text-[12px] leading-relaxed">
                            超过窗口且已不在当前视图的块，只留摘要、删除原文；摘要里会标
                            pruned，模型据此知道原文已清理， 而不是去读一个失效路径。
                          </p>
                        </div>
                      </div>
                    </div>
                    {/* 压缩效果看板：与开关整合在同一张卡内，常驻展示不折叠 */}
                    <div
                      id="compaction-board"
                      className="border-border/60 flex flex-col gap-2 rounded-md border px-2.5 py-2 scroll-mt-40 md:scroll-mt-32"
                    >
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold">压缩效果看板</span>
                        <span className="text-muted-foreground text-[12px]">按会话统计</span>
                      </div>
                      <div className="flex flex-col gap-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-baseline gap-2">
                            <span className="text-xs font-medium">压缩数据</span>
                            <span className="text-muted-foreground text-[12px]">按会话</span>
                          </div>
                          <div className="flex items-center gap-2">
                            <Select value={String(noaDays)} onValueChange={(v) => setNoaDays(Number(v))}>
                              <SelectTrigger className="h-7 w-24 text-xs" aria-label="统计范围">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="7">近 7 天</SelectItem>
                                <SelectItem value="30">近 30 天</SelectItem>
                                <SelectItem value="0">全部</SelectItem>
                              </SelectContent>
                            </Select>
                            <Button
                              variant="outline"
                              size="sm"
                              className="h-7 text-xs"
                              onClick={() => loadNoaStats(noaDays)}
                              disabled={noaStatsLoading}
                            >
                              <RefreshCwIcon className={noaStatsLoading ? "mr-1 size-3 animate-spin" : "mr-1 size-3"} />
                              刷新
                            </Button>
                          </div>
                        </div>

                        {noaStatsError ? (
                          <div className="flex flex-wrap items-center gap-2 py-2">
                            <p className="text-destructive text-xs">压缩数据加载失败：{noaStatsError}</p>
                            <Button
                              variant="outline"
                              size="sm"
                              className="h-7 text-xs"
                              onClick={() => loadNoaStats(noaDays)}
                              disabled={noaStatsLoading}
                            >
                              重试
                            </Button>
                          </div>
                        ) : noaStats ? (
                          <>
                            {noaStats.ledger_error ? (
                              <p className="text-xs text-tone-amber">
                                压缩账本读取失败，下表只剩磁盘归档（次数与回收 token 记 0）：{noaStats.ledger_error}
                              </p>
                            ) : null}
                            <div className="border-border/60 bg-border/60 grid grid-cols-2 gap-px overflow-hidden rounded-lg border sm:grid-cols-4">
                              {stat("会话", String(noaStats.totals.sessions))}
                              {stat("压缩次数", noaStats.totals.compressions.toLocaleString("zh-CN"))}
                              {stat("回收 token", noaStats.totals.tokens_reclaimed.toLocaleString("zh-CN"))}
                              {stat("归档体积", fmtBytes(noaStats.totals.archive_bytes))}
                            </div>
                            {noaStats.quota.exceeded ? (
                              <p className="text-xs text-tone-amber">
                                归档已超 {fmtBytes(noaStats.quota.bytes)}（当前{" "}
                                {fmtBytes(noaStats.totals.archive_bytes)}
                                ）。 删任务/会话会连带清掉它自己的归档；剩下的孤儿用上面的「归档保留 + 立即清理」回收——
                                不要手工只删原文（摘要里引用的是磁盘路径，删了就是死指针），也不要只删
                                state（等于放弃已建的分层）。
                              </p>
                            ) : null}
                            {noaStats.gc?.last ? (
                              <p className="text-muted-foreground text-[12px] leading-relaxed">
                                上次清理 {new Date(noaStats.gc.last.at).toLocaleString("zh-CN", { hour12: false })}：
                                孤儿删 {noaStats.gc.last.removed} 个 / {fmtBytes(noaStats.gc.last.bytes)}， 保留{" "}
                                {noaStats.gc.last.kept_live} 个（已过期但宿主任务/会话仍在，按设计不删）、
                                {noaStats.gc.last.fresh} 个（未到保留期）； 原文回收 {noaStats.gc.last.pruned_blocks} 块
                                / {fmtBytes(noaStats.gc.last.pruned_bytes)}
                                （摘要保留）。
                                {noaStats.gc.last.failed > 0 ? ` ${noaStats.gc.last.failed} 项判定失败未动。` : ""}
                              </p>
                            ) : null}
                            {noaStats.sessions.length > 0 ? (
                              <div className="border-border/60 max-h-64 overflow-auto rounded-lg border">
                                <Table>
                                  <TableHeader>
                                    <TableRow>
                                      <TableHead>会话</TableHead>
                                      <TableHead className="text-right">压缩</TableHead>
                                      <TableHead className="text-right">Blocks</TableHead>
                                      <TableHead className="text-right">回收 token</TableHead>
                                      <TableHead className="text-right">占窗口</TableHead>
                                      <TableHead className="text-right">归档</TableHead>
                                      <TableHead className="text-right">最近</TableHead>
                                    </TableRow>
                                  </TableHeader>
                                  <TableBody>
                                    {noaStats.sessions.map((row) => (
                                      <TableRow key={row.session}>
                                        <TableCell className="max-w-56">
                                          <div className="flex items-center gap-1.5">
                                            <span className="truncate font-mono text-[12px]">{row.session}</span>
                                            {row.compressions === 0 && row.archive_bytes > 0 ? (
                                              <span className="text-muted-foreground shrink-0 rounded border px-1 text-[12px]">
                                                仅归档
                                              </span>
                                            ) : null}
                                          </div>
                                        </TableCell>
                                        <TableCell className="text-right tabular-nums">{row.compressions}</TableCell>
                                        <TableCell className="text-right tabular-nums">{row.blocks}</TableCell>
                                        <TableCell className="text-right tabular-nums">
                                          {row.tokens_reclaimed}
                                        </TableCell>
                                        <TableCell
                                          className="text-muted-foreground text-right tabular-nums"
                                          title={
                                            row.limit > 0
                                              ? `窗口 ${row.limit.toLocaleString("zh-CN")} token`
                                              : "该会话未记录窗口"
                                          }
                                        >
                                          {noaReclaimShare(row) ?? "—"}
                                        </TableCell>
                                        <TableCell className="text-right tabular-nums">
                                          {fmtBytes(row.archive_bytes)}
                                        </TableCell>
                                        <TableCell className="text-right text-[12px] whitespace-nowrap">
                                          {row.last_at && !row.last_at.startsWith("0001")
                                            ? new Date(row.last_at).toLocaleString("zh-CN", { hour12: false })
                                            : "—"}
                                        </TableCell>
                                      </TableRow>
                                    ))}
                                  </TableBody>
                                </Table>
                              </div>
                            ) : (
                              <p className="text-muted-foreground py-2 text-xs">
                                {noaDays === 0
                                  ? "暂无压缩记录"
                                  : `近 ${noaDays} 天暂无压缩记录，可切到「全部」查看历史。`}
                              </p>
                            )}
                            <p className="text-muted-foreground text-[12px] leading-relaxed">
                              次数与 token 来自运行事件账本（仅统计 model-driven 压缩，内置压缩不计入）；归档体积是
                              <code> noa/&lt;会话名&gt;/ </code>
                              下文件的实际占用。账本缺失但归档存在时仍会列出，回收 token 记 0。「占窗口」是每次压缩平均
                              回收量与记录的模型窗口之比，只有带窗口字段的新事件才算得出（旧记录显示 —）。
                            </p>
                          </>
                        ) : (
                          <p className="text-muted-foreground py-2 text-xs">压缩数据加载中…</p>
                        )}
                      </div>
                    </div>
                  </SettingsCard>
                )}
              </SettingsSection>
            )}

            {activeTab === "run-params" && (
              <SettingsSection id="run-params" title="运行参数" description="并发 · 解释器" stack={false}>
                {match("并发 工作 agent 运行参数") && (
                  <SettingsCard
                    icon={CpuIcon}
                    title="工作并发 · Work Agent 数"
                    summary="单个任务同时派几个 Worker 并行干活（默认 3）。调大更快，但 LLM 消耗也更高。"
                    meta={
                      <span>
                        当前：<span className="text-foreground/80">{workers || "3"} 个 Worker</span>
                      </span>
                    }
                    effective="之后启动的任务"
                    details={
                      <>
                        <p>
                          <b>是什么</b>：每个任务并发运行的工作 Agent 数量，默认 3。
                        </p>
                        <p>
                          <b>怎么生效</b>：保存后对之后启动的任务生效，正在跑的任务不受影响。
                        </p>
                        <p>
                          <b>注意</b>：数值越大，并发探测越多，Token 和目标请求都更高。
                        </p>
                        <p>
                          <b>建议</b>：一般保持 3；目标扛得住、额度充足时可适当调大加速。
                        </p>
                      </>
                    }
                  >
                    <SettingsInputRow
                      id="workers"
                      type="number"
                      value={workers}
                      onValueChange={setWorkers}
                      onSave={saveWorkers}
                      saving={savingWorkers}
                      disabled={!ready || savingWorkers}
                      placeholder="3"
                      inputClassName="w-28 flex-none tabular-nums"
                      hint="对之后启动的任务生效；数值越大并发探测越多，消耗也越高。"
                    />
                  </SettingsCard>
                )}

                {match("token 预算 运行参数") && (
                  <SettingsCard
                    icon={CoinsIcon}
                    title="任务级 token 预算"
                    summary="给单个任务设 token 上限（输入+输出合计），到点自动收尾。0 = 不限。"
                    meta={
                      <span>
                        当前：
                        <span className="text-foreground/80">
                          {Number(tokenLimit) > 0 ? `${Number(tokenLimit).toLocaleString("zh-CN")} token` : "不限"}
                        </span>
                      </span>
                    }
                    effective="之后启动的任务"
                    details={
                      <>
                        <p>
                          <b>是什么</b>：单任务累计 token 上限，按任务累计、跨多次 run 生效；不依赖模型定价表。
                        </p>
                        <p>
                          <b>怎么生效</b>：保存后对之后启动的任务生效；到点后 Agent 只做收尾，不再发起新探测。
                        </p>
                        <p>
                          <b>注意</b>：金额预算与 token 预算<b>任一到点即触发收尾</b>。
                        </p>
                        <p>
                          <b>建议</b>：想控制单次任务成本时设一个值（如 200 万）；默认不限。
                        </p>
                      </>
                    }
                  >
                    <SettingsInputRow
                      id="token-limit"
                      type="number"
                      value={tokenLimit}
                      onValueChange={setTokenLimit}
                      onSave={saveTokenLimit}
                      saving={savingTokenLimit}
                      disabled={!ready || savingTokenLimit}
                      placeholder="0（不限）"
                      inputClassName="w-32 flex-none tabular-nums"
                      hint="例如 2000000（200 万 token）；0 表示不限。"
                    />
                  </SettingsCard>
                )}

                {match("收工宽限 未查清 遗留 cell coverage 收敛 容差 探索前沿") && (
                  <SettingsCard
                    icon={GaugeIcon}
                    title="收工宽限"
                    summary="覆盖任务允许剩几个没查清的点就收工。0=全查清才停；N=剩 N 个以内就能停。"
                    meta={
                      <span>
                        当前：
                        <span className="text-foreground/80">
                          {Number(coverageTolerance) > 0 ? `最多遗留 ${coverageTolerance} 个` : "全部查清（0）"}
                        </span>
                      </span>
                    }
                    effective="实时生效，改完立刻算"
                    details={
                      <>
                        <p>
                          <b>是什么</b>：覆盖型任务收工时，允许多少个没查清的点留在那儿。默认 0，必须全查清才停。
                        </p>
                        <p>
                          <b>只管何时停</b>：留下的点仍是「没查清」，不会当成查过；没留证据的否定结论、高价值手法一次没试过，
                          照样不能收工，都不受这个数影响。
                        </p>
                        <p>
                          <b>建议</b>：默认 0；任务老卡在最后几个点上就设 1–3；最多 50。对所有任务实时生效，reach 模式不受影响。
                        </p>
                      </>
                    }
                  >
                    <SettingsInputRow
                      id="coverage-tolerance"
                      type="number"
                      value={coverageTolerance}
                      onValueChange={setCoverageTolerance}
                      onSave={saveCoverageTolerance}
                      saving={savingCoverageTolerance}
                      disabled={!ready || savingCoverageTolerance}
                      placeholder="0（全查清）"
                      inputClassName="w-28 flex-none tabular-nums"
                      hint="0–50 的整数；剩 N 个没查清就收工。"
                    />
                  </SettingsCard>
                )}

                {match("全局 熔断 Kill Switch 爆炸半径 护栏") && (
                  <SettingsCard
                    className="lg:col-span-2"
                    icon={ShieldIcon}
                    title="全局紧急熔断 · 动作预算"
                    danger
                    summary="给 AI 代理装一个总闸：可一键叫停所有自动执行，也能设额度，超了自动停。默认关闭，不影响现有任务。"
                    meta={
                      <span>
                        当前：
                        <span className="text-foreground/80">
                          {guard?.tripped ? "已熔断" : killSwitchOn ? "护栏已启用" : "关闭"}
                        </span>
                        {" · "}额度：
                        <span className="text-foreground/80">
                          {blastHighRisk || "0"}/{blastOutbound || "0"}/{blastSeconds || "0"}
                        </span>
                      </span>
                    }
                    effective="即时生效"
                    details={
                      <div className="space-y-1.5">
                        <p>
                          自主代理一旦陷入死循环或反复试探，可能瞬间打出成千上万次调用。这里给它装一个
                          <b>总闸</b>和一张<b>额度表</b>，避免一次任务跑飞。
                        </p>
                        <p>
                          <b>怎么停</b>：① 点右上角「立即熔断」手动叫停；② 下面三项额度任一触顶，自动熔断。
                        </p>
                        <p>
                          <b>停了之后</b>：所有工具调用在真正执行前被拦下（本次不执行），全部在途任务一起暂停。
                        </p>
                        <p>
                          <b>熔断是持久的</b>：重启后端也不会自己恢复，必须手动点「解除熔断」；解除后任务仍需逐个恢复，
                          不会自动重跑——防止一解封又立刻冲出去。
                        </p>
                        <p>
                          <b>关闭时</b>：所有判定直接放行，等同于没有这个总闸，存量任务行为不变。
                        </p>
                      </div>
                    }
                    action={
                      guard?.tripped ? (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={!ready || savingGuard}
                          onClick={() => changeGuard(false)}
                        >
                          解除熔断
                        </Button>
                      ) : (
                        <Button
                          size="sm"
                          variant="destructive"
                          disabled={!ready || savingGuard || !killSwitchOn}
                          onClick={() => changeGuard(true)}
                        >
                          立即熔断
                        </Button>
                      )
                    }
                  >
                    <div className="space-y-3">
                      <div className="flex items-center justify-between gap-3">
                        <div>
                          <div className="text-sm font-medium">启用全局护栏</div>
                          <div className="text-muted-foreground text-[12px]">
                            打开后总闸和额度才生效；默认关闭，不影响任何任务
                          </div>
                        </div>
                        <Switch
                          id="kill-switch-enabled"
                          checked={killSwitchOn}
                          disabled={!ready || savingGuard}
                          onCheckedChange={setKillSwitchOn}
                          aria-label="启用全局护栏"
                        />
                      </div>
                      {guard?.tripped && (
                        <p className="text-[12px]">
                          当前状态：已熔断 — {guard.reason || "未注明原因"}；高风险 {guard.high_risk_calls ?? 0}/
                          {guard.high_risk_limit ?? 0}，出站 {guard.outbound_requests ?? 0}/{guard.outbound_limit ?? 0}
                          。
                        </p>
                      )}
                      <div className="grid gap-2 sm:grid-cols-3">
                        <label htmlFor="blast-high-risk" className="flex flex-col gap-1">
                          <span className="text-muted-foreground text-[12px]">高风险调用次数</span>
                          <Input
                            id="blast-high-risk"
                            type="number"
                            value={blastHighRisk}
                            onChange={(e) => setBlastHighRisk(e.target.value)}
                            disabled={!ready || savingGuard}
                            placeholder="0（不限）"
                            className="h-8 font-mono text-xs tabular-nums"
                          />
                        </label>
                        <label htmlFor="blast-outbound" className="flex flex-col gap-1">
                          <span className="text-muted-foreground text-[12px]">出站请求数</span>
                          <Input
                            id="blast-outbound"
                            type="number"
                            value={blastOutbound}
                            onChange={(e) => setBlastOutbound(e.target.value)}
                            disabled={!ready || savingGuard}
                            placeholder="0（不限）"
                            className="h-8 font-mono text-xs tabular-nums"
                          />
                        </label>
                        <label htmlFor="blast-seconds" className="flex flex-col gap-1">
                          <span className="text-muted-foreground text-[12px]">时长窗口（秒）</span>
                          <Input
                            id="blast-seconds"
                            type="number"
                            value={blastSeconds}
                            onChange={(e) => setBlastSeconds(e.target.value)}
                            disabled={!ready || savingGuard}
                            placeholder="0（不限）"
                            className="h-8 font-mono text-xs tabular-nums"
                          />
                        </label>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <p className="text-muted-foreground min-w-0 flex-1 text-[12px] leading-snug">
                          Shell / 利用 / MCP
                          等“动静大”的操作、发往目标的请求数、以及从首次访问起的时长，任一触顶即自动熔断；0 = 不限。
                        </p>
                        <Button size="sm" variant="outline" onClick={saveGuard} disabled={!ready || savingGuard}>
                          {savingGuard ? "保存中…" : "保存额度"}
                        </Button>
                      </div>
                    </div>
                  </SettingsCard>
                )}

                {match("审计 关联链 追溯 篡改 audit chain") && (
                  <SettingsCard
                    className="lg:col-span-2"
                    icon={FileCheck2Icon}
                    title="审计关联链 · 孤儿请求对账"
                    summary="默认关闭。开启后把每次模型/工具调用串成可校验的哈希链，能追查「这个结果是怎么来的」和发现记录被改。"
                    meta={
                      <span>
                        当前：<span className="text-foreground/80">{auditChainOn ? "已开启" : "已关闭"}</span>
                      </span>
                    }
                    effective="之后启动的 run"
                    details={
                      <>
                        <p>
                          <b>是什么</b>：按 task/intent
                          关联号，把模型调用、工具调用与结果、审批、出站请求串成一条可追溯的链。
                        </p>
                        <p>
                          <b>怎么生效</b>：保存后对之后启动的 run
                          生效；存量任务与旧接口行为不变。关闭即停止写入，历史链仍可查询校验。
                        </p>
                        <p>
                          <b>注意</b>：链表 append-only、逐条哈希串联，只会<b>发现</b>
                          改动，不宣称绝对不可篡改。孤儿对账只认带 <code>X-Rapier-Correlation</code> 头的流量。
                        </p>
                        <p>
                          <b>建议</b>：需要复核报告结论来源、或做合规留痕时开启。运维接口：<code>/api/audit/chain</code>
                          、<code>/api/audit/verify</code>、<code>/api/audit/orphans</code>。
                        </p>
                      </>
                    }
                    action={
                      <Switch
                        id="audit-chain-enabled"
                        checked={auditChainOn}
                        disabled={!ready || savingAuditChain}
                        onCheckedChange={setAuditChainOn}
                        aria-label="审计关联链"
                      />
                    }
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="text-sm font-medium">当前：{auditChainOn ? "已开启" : "已关闭"}</div>
                        <div className="text-muted-foreground text-[12px]">
                          开启后新 run 写链；关闭即停止写入，历史链仍可查询校验。
                        </div>
                      </div>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={!ready || savingAuditChain}
                        onClick={saveAuditChain}
                      >
                        保存
                      </Button>
                    </div>

                    {/* 审计核验：并入本卡片，避免独立成页。只读，不做删改。 */}
                    <div className="mt-4 space-y-3 border-t pt-3">
                      <div className="text-sm font-medium">链核验与孤儿对账</div>
                      <p className="text-muted-foreground text-[12px]">
                        选任务后并发查询三个只读端点：链完整性、孤儿请求、链事件。审计链默认关闭，开启后对新 run 生效。
                      </p>
                      <div className="flex min-w-0 flex-wrap items-end gap-2">
                        <div className="flex min-w-0 flex-1 flex-col gap-1 sm:max-w-76">
                          <span className="text-muted-foreground text-[12px]">任务</span>
                          <Select value={auditTaskID || "__none__"} onValueChange={setAuditTaskID}>
                            <SelectTrigger className="h-8 w-full">
                              <SelectValue placeholder="选择任务" />
                            </SelectTrigger>
                            <SelectContent>
                              {auditTasks.length === 0 && (
                                <SelectItem value="__none__" disabled>
                                  无任务
                                </SelectItem>
                              )}
                              {auditTasks.map((t) => (
                                <SelectItem key={t.id} value={String(t.id)}>
                                  <span className="flex min-w-0 items-center gap-2">
                                    <Badge variant="outline" className="shrink-0 font-mono text-[12px]">
                                      #{t.id}
                                    </Badge>
                                    <span className="truncate">{t.name || t.description || "未命名"}</span>
                                  </span>
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        </div>
                        <div className="flex w-36 shrink-0 flex-col gap-1">
                          <span className="text-muted-foreground text-[12px]">对账窗口（秒）</span>
                          <Input
                            type="number"
                            min={1}
                            max={86400}
                            className="h-8 w-full"
                            value={auditWindow}
                            onChange={(e) =>
                              setAuditWindow(Math.max(1, Math.min(86400, Number(e.target.value) || 300)))
                            }
                          />
                        </div>
                        <div className="flex shrink-0 flex-col gap-1">
                          <span className="text-muted-foreground text-[12px]">核验</span>
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-8 whitespace-nowrap"
                            onClick={() => void runAudit()}
                            disabled={auditRunning}
                          >
                            {auditRunning ? (
                              <RefreshCwIcon className="mr-1.5 size-3.5 animate-spin" />
                            ) : (
                              <SearchIcon className="mr-1.5 size-3.5" />
                            )}
                            {auditRunning ? "校验中…" : "校验"}
                          </Button>
                        </div>
                      </div>
                      {!auditChainOn && (
                        <p className="text-[12px] text-amber-600 dark:text-amber-400">
                          审计链当前未开启：历史链仍可查询，但不会有新事件，孤儿对账会跳过。
                        </p>
                      )}

                      {auditVerify && auditOrphans && (
                        <div className="grid gap-2 sm:grid-cols-2">
                          <div className="rounded-md border p-2.5">
                            <div className="mb-1 flex items-center gap-2 text-sm font-medium">
                              <LinkIcon className="size-4" /> 链完整性
                            </div>
                            <div className="flex items-center gap-2 text-xs">
                              {auditVerify.ok ? (
                                <>
                                  <CheckCircle2Icon className="size-4 text-emerald-500" /> 完整，未发现篡改或断链
                                </>
                              ) : (
                                <>
                                  <XCircleIcon className="size-4 text-destructive" /> 断链于事件 #
                                  {auditVerify.broken_at}
                                </>
                              )}
                            </div>
                            <p className="text-muted-foreground mt-1 text-[12px]">
                              只承诺「篡改与断链可发现」：无签名、尾部截断不可发现。
                            </p>
                          </div>
                          <div className="rounded-md border p-2.5">
                            <div className="mb-1 flex items-center gap-2 text-sm font-medium">
                              <ShieldAlertIcon className="size-4" /> 孤儿请求
                            </div>
                            <div className="flex items-center gap-2 text-xs">
                              <span className="text-lg font-semibold tabular-nums">{auditOrphans.orphan_count}</span>
                              <span className="text-muted-foreground">条（窗口 {auditOrphans.window_seconds}s）</span>
                            </div>
                            <p className="text-muted-foreground mt-1 text-[12px]">
                              {auditOrphans.note
                                ? auditOrphans.note
                                : `流量有 X-Rapier-Correlation 头、审计无对应调用即记为孤儿。流量侧 ${auditOrphans.traffic_correlations?.length ?? 0} 条关联、审计侧 ${auditOrphans.audit_correlations?.length ?? 0} 条关联已比对。`}
                            </p>
                            {auditOrphans.orphans?.length > 0 && (
                              <div className="mt-1 flex flex-wrap gap-1">
                                {auditOrphans.orphans.slice(0, 8).map((o) => (
                                  <Badge key={o} variant="destructive" className="font-mono text-[12px]">
                                    {o}
                                  </Badge>
                                ))}
                              </div>
                            )}
                          </div>
                        </div>
                      )}

                      {auditChainResult && (
                        <div>
                          <div className="mb-1 text-xs font-medium">
                            链事件（共 {auditChainResult.count} 条，最多 200）
                          </div>
                          {auditChainResult.events?.length > 0 ? (
                            <div className="max-h-64 overflow-auto rounded-md border">
                              <Table>
                                <TableHeader className="sticky top-0 bg-muted/70">
                                  <TableRow>
                                    <TableHead>时间</TableHead>
                                    <TableHead>关联号</TableHead>
                                    <TableHead>类型</TableHead>
                                    <TableHead>详情</TableHead>
                                  </TableRow>
                                </TableHeader>
                                <TableBody>
                                  {auditChainResult.events.map((e) => (
                                    <TableRow key={e.id}>
                                      <TableCell className="text-[12px] tabular-nums">
                                        {e.ts ? new Date(e.ts).toLocaleString("zh-CN", { hour12: false }) : "—"}
                                      </TableCell>
                                      <TableCell
                                        className="max-w-40 truncate font-mono text-[12px]"
                                        title={e.correlation_id}
                                      >
                                        {e.correlation_id || "—"}
                                      </TableCell>
                                      <TableCell className="text-[12px]">{e.kind}</TableCell>
                                      <TableCell
                                        className="max-w-56 truncate text-[12px] text-muted-foreground"
                                        title={e.detail}
                                      >
                                        {e.detail || "—"}
                                      </TableCell>
                                    </TableRow>
                                  ))}
                                </TableBody>
                              </Table>
                            </div>
                          ) : (
                            <p className="text-muted-foreground text-[12px]">
                              无链事件。审计链开启后新 run 才会写链，历史任务可能没有数据。
                            </p>
                          )}
                        </div>
                      )}
                    </div>
                  </SettingsCard>
                )}
              </SettingsSection>
            )}

            {activeTab === "storage" && (
              <SettingsSection
                id="storage"
                title="数据与存储"
                description={patchSaving ? "保存中…" : "保留窗口 · 空间回收"}
              >
                <SettingsCard
                  icon={HardDriveIcon}
                  title="调试数据保留窗口"
                  summary="三类调试数据留多少天就清理，防止磁盘无限涨。只清可再生的部分，不动任务和证据。"
                  meta={
                    <span>
                      当前：正文{" "}
                      <span className="text-foreground/80">{llmBodyDays === 0 ? "永久" : `${llmBodyDays}天`}</span>
                      {" · "}流量索引{" "}
                      <span className="text-foreground/80">
                        {trafficIndexDays === 0 ? "永久" : `${trafficIndexDays}天`}
                      </span>
                      {" · "}活动{" "}
                      <span className="text-foreground/80">{activityDays === 0 ? "永久" : `${activityDays}天`}</span>
                    </span>
                  }
                  effective="下一轮清理（约6小时）"
                  details={
                    <>
                      <p>
                        <b>是什么</b>：控制 LLM 记录正文、流量全文索引、活动事件流各保留多少天；后台每 6 小时清一轮。
                      </p>
                      <p>
                        <b>怎么生效</b>：改完下一轮清理生效，不等手动。选「永久保留」即关闭该项清理。
                      </p>
                      <p>
                        <b>注意</b>：只清<strong>可再生的调试数据</strong>——记录正文清空但行与 token
                        账本保留（成本与命中率不受影响）；老流量只移出全文索引，正文与元数据全留（按 id
                        回放、截图不经过索引）；活动流删行不影响任务、图与漏洞。
                      </p>
                      <p>
                        <b>建议</b>：磁盘紧张就用默认值（14/30/30 天）；要长期留证可把流量索引调长或设永久。
                      </p>
                    </>
                  }
                >
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="flex flex-col gap-1.5">
                      <span className="text-muted-foreground text-[12px]">LLM 记录正文</span>
                      <Select
                        value={String(llmBodyDays)}
                        disabled={!ready || patchSaving}
                        onValueChange={(v) => saveLlmBodyDays(Number(v))}
                      >
                        <SelectTrigger className="h-7 w-full text-xs" aria-label="LLM 记录正文保留天数">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="0">永久保留</SelectItem>
                          <SelectItem value="3">3 天</SelectItem>
                          <SelectItem value="7">7 天</SelectItem>
                          <SelectItem value="14">14 天</SelectItem>
                          <SelectItem value="30">30 天</SelectItem>
                        </SelectContent>
                      </Select>
                      <p className="text-muted-foreground text-[12px] leading-relaxed">
                        只清请求/响应正文；行与 token、延迟、缓存命中统计保留。
                      </p>
                    </div>

                    <div className="flex flex-col gap-1.5">
                      <span className="text-muted-foreground text-[12px]">流量全文索引</span>
                      <Select
                        value={String(trafficIndexDays)}
                        disabled={!ready || patchSaving}
                        onValueChange={(v) => saveTrafficIndexDays(Number(v))}
                      >
                        <SelectTrigger className="h-7 w-full text-xs" aria-label="流量全文索引保留天数">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="0">永久保留</SelectItem>
                          <SelectItem value="7">7 天</SelectItem>
                          <SelectItem value="30">30 天</SelectItem>
                          <SelectItem value="90">90 天</SelectItem>
                        </SelectContent>
                      </Select>
                      <p className="text-muted-foreground text-[12px] leading-relaxed">
                        老流量仍可按 host/时间浏览、可取正文；只是搜不到。
                      </p>
                    </div>

                    <div className="flex flex-col gap-1.5">
                      <span className="text-muted-foreground text-[12px]">活动事件流</span>
                      <Select
                        value={String(activityDays)}
                        disabled={!ready || patchSaving}
                        onValueChange={(v) => saveActivityDays(Number(v))}
                      >
                        <SelectTrigger className="h-7 w-full text-xs" aria-label="活动事件流保留天数">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="0">永久保留</SelectItem>
                          <SelectItem value="7">7 天</SelectItem>
                          <SelectItem value="30">30 天</SelectItem>
                          <SelectItem value="90">90 天</SelectItem>
                        </SelectContent>
                      </Select>
                      <p className="text-muted-foreground text-[12px] leading-relaxed">
                        只影响活动流的时间跨度；任务、探索图与漏洞都在别的表。
                      </p>
                    </div>
                  </div>

                  <div className="border-border/60 flex flex-wrap items-center justify-between gap-2 border-t pt-2">
                    <span className="text-muted-foreground text-[12px]">
                      自动清理每 6 小时一轮；开启任意一项后，这里可立刻回收。
                    </span>
                    <Button
                      variant="destructive"
                      size="sm"
                      className="h-7 text-xs"
                      onClick={sweepStorage}
                      disabled={storageSweeping || (llmBodyDays === 0 && trafficIndexDays === 0 && activityDays === 0)}
                      title={
                        llmBodyDays === 0 && trafficIndexDays === 0 && activityDays === 0
                          ? "三项都是永久保留，先开一项窗口"
                          : "立即跑一轮清理，不用等自动那一轮"
                      }
                    >
                      立即清理
                    </Button>
                  </div>
                </SettingsCard>
              </SettingsSection>
            )}

            {activeTab === "overview" && (
              <SettingsSection id="overview" title="版本更新" description="版本 · 更新" stack>
                <UpdateCard />
              </SettingsSection>
            )}
          </div>
        </div>
      </div>
    </PageShell>
  );
}
