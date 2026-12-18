"use client";

import * as React from "react";

import {
  CoinsIcon,
  CpuIcon,
  DatabaseIcon,
  GaugeIcon,
  HardDriveIcon,
  InfoIcon,
  Minimize2Icon,
  NetworkIcon,
  PaletteIcon,
  RefreshCwIcon,
  ShieldIcon,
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
import type { NoaCompactionSession, NoaCompactionStats, Settings } from "@/lib/types";
import { cn } from "@/lib/utils";

import { UpdateCard } from "./_components/update-card";

/** 顶部分段 Tab，与下方各 SettingsSection 的 id 一一对应。 */
const SETTINGS_SECTIONS = [
  { id: "appearance", label: "外观与主题", icon: PaletteIcon },
  { id: "network", label: "出网与网络", icon: NetworkIcon },
  { id: "run-params", label: "运行参数", icon: GaugeIcon },
  { id: "storage", label: "数据与存储", icon: DatabaseIcon },
  { id: "compaction-board", label: "压缩看板", icon: CpuIcon },
  { id: "overview", label: "版本更新", icon: InfoIcon },
];

/** 代理地址是否带 user:pass 认证（用于状态摘要，不解析口令本身）。 */
function hasProxyAuth(value: string): boolean {
  try {
    return !!new URL(value).username;
  } catch {
    return value.includes("@");
  }
}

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
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [globalProxyEnabled, setGlobalProxyEnabled] = React.useState(true);
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [savingGlobalProxyEnabled, setSavingGlobalProxyEnabled] = React.useState(false);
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
    // 输入框回填已保存的地址（不受开关影响），开关状态单独读。
    setGlobalProxyInput(s.global_proxy_configured ?? s.global_proxy ?? "");
    setGlobalProxyEnabled(s.global_proxy_enabled ?? true);
    setWorkers(String(s.workers ?? 3));
    setTokenLimit(String(s.task_token_limit ?? 0));
    setCoverageTolerance(String(s.coverage_unknown_tolerance ?? 0));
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
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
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
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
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
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingCoverageTolerance(false));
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

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? "已保存全局代理地址" : "已清除全局代理地址（改为直连）");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingGlobalProxy(false));
  };

  const toggleGlobalProxy = (on: boolean) => {
    setGlobalProxyEnabled(on); // optimistic
    setSavingGlobalProxyEnabled(true);
    api
      .setSettings({ global_proxy_enabled: on })
      .then((s) => {
        apply(s);
        const hasAddr = !!(s.global_proxy_configured ?? s.global_proxy ?? "").trim();
        let msg = "已关闭全局代理（地址已保留，出口改为直连）";
        if (on) {
          msg = hasAddr ? "已开启全局代理" : "已开启全局代理开关（尚未配置地址，当前仍为直连）";
        }
        toast.success(msg);
      })
      .catch((e) => {
        setGlobalProxyEnabled(!on); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSavingGlobalProxyEnabled(false));
  };

  const q = query.trim().toLowerCase();
  const match = (...words: string[]) => !q || words.join(" ").toLowerCase().includes(q);

  // 全局代理卡片的派生状态，提前算好，避免在 JSX 里堆嵌套三元。
  const proxyHasAddr = !!globalProxyInput.trim();
  let proxyBadge: { on: boolean; text: string } | undefined;
  if (ready) {
    proxyBadge = globalProxyEnabled
      ? { on: proxyHasAddr, text: proxyHasAddr ? "已启用" : "已开启·未配置地址" }
      : { on: false, text: "已关闭（直连）" };
  }
  let proxyStatusText = "开关关闭 · 直连";
  if (globalProxyEnabled) {
    proxyStatusText = proxyHasAddr
      ? `已启用 · ${hasProxyAuth(globalProxyInput) ? "带认证代理" : "代理"}`
      : "开关开启 · 未配置地址（直连）";
  }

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
                    status={proxyBadge}
                    summary="给所有 Agent 的目标流量设一个统一出口（跳板机 / 隐藏源 IP）。开关独立于地址：关掉只回直连，不丢已保存的地址。"
                    meta={
                      <span>
                        当前：<span className="text-foreground/80">{proxyStatusText}</span>
                      </span>
                    }
                    effective="即时生效"
                    details={
                      <>
                        <p>
                          <b>开关</b>：<code>已开启</code> 且填了地址才走代理；<code>已关闭</code> 时不管有没有地址，
                          所有出口（Agent 的 bash / WebFetch、流量捕获的 MITM 上游、更新、情报抓取）一律直连。
                          关闭只切状态，地址原样保留，再打开无需重填。
                        </p>
                        <p>
                          <b>是什么</b>：所有 Agent 访问目标时都走这个代理，支持 http / https / socks5，可带{" "}
                          <code>user:pass</code> 认证。地址留空=直连。
                        </p>
                        <p>
                          <b>怎么生效</b>：开关即时生效；地址保存后，下一次工具调用就走新出口；网络搜索代理、LLM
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
                    action={
                      <Switch
                        id="global-proxy-enabled"
                        checked={globalProxyEnabled}
                        disabled={!ready || savingGlobalProxyEnabled}
                        onCheckedChange={toggleGlobalProxy}
                        aria-label="全局代理开关"
                      />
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
                                      <TableHead className="text-center">压缩</TableHead>
                                      <TableHead className="text-center">Blocks</TableHead>
                                      <TableHead className="text-center">回收 token</TableHead>
                                      <TableHead className="text-center">占窗口</TableHead>
                                      <TableHead className="text-center">归档</TableHead>
                                      <TableHead className="text-center">最近</TableHead>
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
                                        <TableCell className="text-center tabular-nums">{row.compressions}</TableCell>
                                        <TableCell className="text-center tabular-nums">{row.blocks}</TableCell>
                                        <TableCell className="text-center tabular-nums">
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
                                        <TableCell className="text-center tabular-nums">
                                          {fmtBytes(row.archive_bytes)}
                                        </TableCell>
                                        <TableCell className="text-center text-[12px] whitespace-nowrap">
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
                          <b>只管何时停</b>
                          ：留下的点仍是「没查清」，不会当成查过；没留证据的否定结论、高价值手法一次没试过，
                          照样不能收工，都不受这个数影响。
                        </p>
                        <p>
                          <b>建议</b>：默认 0；任务老卡在最后几个点上就设 1–3；最多 50。对所有任务实时生效，reach
                          模式不受影响。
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
                      自动清理基准 6 小时一轮；回收量大时缩到 1 小时，空闲时拉到 12 小时。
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
