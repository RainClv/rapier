"use client";

import * as React from "react";

import {
  CheckIcon,
  ClockIcon,
  DatabaseIcon,
  DownloadIcon,
  Loader2Icon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldCheckIcon,
  Trash2Icon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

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
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { fmtStamp, fmtStampSec } from "@/lib/time";
import type { KBDetail, KBImpact, KBIntelItem, KBQueryResult, KBRefGroup, KBStats } from "@/lib/types";

type QueryKind = "cve_product" | "cve_detail" | "osv";

const STATE_LABEL: Record<number, { text: string; tone: "ok" | "warn" | "muted" }> = {
  0: { text: "未尝试", tone: "muted" },
  1: { text: "加载中", tone: "warn" },
  2: { text: "可用", tone: "ok" },
  3: { text: "不可用", tone: "warn" },
};

function StateBadge({ state }: { state: number }) {
  const s = STATE_LABEL[state] ?? STATE_LABEL[3];
  return (
    <Badge variant={s.tone === "ok" ? "default" : s.tone === "warn" ? "destructive" : "secondary"}>{s.text}</Badge>
  );
}

function fmtNum(n?: number) {
  return n == null ? "—" : n.toLocaleString("en-US");
}

function severityTone(sev?: string): "default" | "secondary" | "destructive" | "outline" {
  switch ((sev ?? "").toUpperCase()) {
    case "CRITICAL":
      return "destructive";
    case "HIGH":
      return "destructive";
    case "MEDIUM":
      return "secondary";
    case "LOW":
      return "outline";
    default:
      return "outline";
  }
}

// 影响面聚合展示（复用 agent/kb 的聚合口径：厂商分组 + 产品清单）。
function ImpactView({ impact }: { impact: KBImpact }) {
  if (!impact || impact.cpe_total === 0) {
    return <p className="text-sm text-muted-foreground">无影响面数据。</p>;
  }
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2 text-sm">
        <Badge variant="outline">受影响产品 {fmtNum(impact.product_count)}</Badge>
        <Badge variant="outline">厂商 {fmtNum(impact.vendor_count)}</Badge>
        <Badge variant="outline">CPE 条目 {fmtNum(impact.cpe_total)}</Badge>
        {impact.truncated && <Badge variant="secondary">产品清单已截断</Badge>}
      </div>
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {impact.by_vendor?.map((g) => (
          <div key={g.vendor} className="rounded-md border bg-muted/30 p-2.5">
            <div className="mb-1 flex items-center justify-between">
              <span className="text-sm font-medium">{g.vendor}</span>
              <span className="text-xs text-muted-foreground">{g.count}</span>
            </div>
            <div className="flex flex-wrap gap-1">
              {g.products?.map((p) => (
                <span key={p} className="rounded bg-background px-1.5 py-0.5 text-xs text-muted-foreground">
                  {p}
                </span>
              ))}
              {g.count > (g.products?.length ?? 0) && (
                <span className="text-xs text-muted-foreground">+{g.count - (g.products?.length ?? 0)}</span>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function RefsView({ refs, total }: { refs?: KBRefGroup[]; total?: number }) {
  if (!refs?.length) return null;
  return (
    <div className="space-y-2">
      <div className="text-sm font-medium">参考链接（按来源聚类，共 {fmtNum(total)} 条）</div>
      {refs.map((g) => (
        <div key={g.source} className="rounded-md border p-2.5 text-sm">
          <div className="mb-1 flex items-center gap-2">
            <span className="font-medium">{g.source}</span>
            <Badge variant="secondary">{g.count}</Badge>
          </div>
          <ul className="space-y-0.5">
            {g.urls?.map((u, i) => (
              <li key={i} className="truncate text-xs text-muted-foreground" title={u}>
                <a href={u} target="_blank" rel="noreferrer" className="hover:underline">
                  {u}
                </a>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

// CVE 详情卡：底座 corpus ⊕ 增量层合并的字段。
function DetailView({ detail }: { detail?: KBDetail }) {
  if (!detail) return null;
  const fields = [
    ["严重度", detail.severity],
    ["CVSS 评分", detail.cvss_score ? String(detail.cvss_score) : undefined],
    ["CVSS 向量", detail.cvss_vector],
    ["CWE", detail.cwe],
    ["攻击向量", detail.attack_vector],
    ["Scope", detail.scope],
    ["发布日期", detail.published],
    ["来源", detail.source ?? (detail.source_base ? "离线语料" : undefined)],
    ["更新于", detail.updated_at],
  ].filter(([, v]) => v);
  return (
    <div className="space-y-3 rounded-md border bg-muted/20 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-base font-semibold">{detail.cve}</span>
        {detail.severity && <Badge variant={severityTone(detail.severity)}>{detail.severity}</Badge>}
        {detail.source_intel && <Badge variant="default">增量情报</Badge>}
      </div>
      {detail.summary && <p className="text-sm leading-relaxed">{detail.summary}</p>}
      <div className="grid gap-x-6 gap-y-1.5 sm:grid-cols-2">
        {fields.map(([k, v]) => (
          <div key={k} className="flex gap-2 text-sm">
            <span className="w-20 shrink-0 text-muted-foreground">{k}</span>
            <span className="break-all">{v}</span>
          </div>
        ))}
      </div>
      {!!detail.products?.length && (
        <div className="text-sm">
          <span className="text-muted-foreground">影响产品：</span>
          <span className="break-all">{detail.products.slice(0, 20).join(", ")}</span>
          {detail.products.length > 20 && (
            <span className="text-muted-foreground"> …共 {detail.products.length} 项</span>
          )}
        </div>
      )}
      {!!detail.refs?.length && (
        <div className="space-y-0.5">
          <div className="text-sm font-medium">详情参考链接（{detail.refs.length}）</div>
          <ul className="space-y-0.5">
            {detail.refs.slice(0, 12).map((u, i) => (
              <li key={i} className="truncate text-xs text-muted-foreground" title={u}>
                <a href={u} target="_blank" rel="noreferrer" className="hover:underline">
                  {u}
                </a>
              </li>
            ))}
            {detail.refs.length > 12 && (
              <li className="text-xs text-muted-foreground">…其余 {detail.refs.length - 12} 条</li>
            )}
          </ul>
        </div>
      )}
    </div>
  );
}

const EMPTY_INTEL: KBIntelItem = {
  cve: "",
  summary: "",
  severity: "",
  cvss_vector: "",
  cvss_score: undefined,
  cwe: "",
  attack_vector: "",
  products: [],
  vendors: [],
  references: [],
  published: "",
  source: "manual",
};

// 单条情报编辑对话框（新增 + 编辑共用）。
function IntelFormDialog({
  open,
  onOpenChange,
  initial,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  initial: KBIntelItem | null;
  onSaved: () => void;
}) {
  const [form, setForm] = React.useState<KBIntelItem>(initial ?? EMPTY_INTEL);
  const [saving, setSaving] = React.useState(false);
  React.useEffect(() => {
    if (open) setForm(initial ?? EMPTY_INTEL);
  }, [open, initial]);

  const set = (k: keyof KBIntelItem, v: unknown) => setForm((f) => ({ ...f, [k]: v }));
  const listField = (k: "products" | "vendors" | "references") => (form[k] ?? []).join("\n");

  async function save() {
    if (!form.cve.trim()) {
      toast.error("CVE 编号必填");
      return;
    }
    setSaving(true);
    try {
      await api.kbIntelUpsert({ ...form, cve: form.cve.trim().toUpperCase() });
      toast.success(`已保存 ${form.cve.trim().toUpperCase()}`);
      onSaved();
      onOpenChange(false);
    } catch (e) {
      toast.error(`保存失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{initial ? "编辑情报" : "新增情报"}</DialogTitle>
          <DialogDescription>一条 CVE 的完整详情，保存后立即覆盖查询中的同编号条目。留空字段不写入。</DialogDescription>
        </DialogHeader>
        <div className="grid gap-3 py-2">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="if-cve">CVE 编号 *</Label>
              <Input
                id="if-cve"
                placeholder="CVE-2024-XXXX"
                value={form.cve}
                onChange={(e) => set("cve", e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="if-sev">严重度</Label>
              <Input
                id="if-sev"
                placeholder="CRITICAL / HIGH / MEDIUM / LOW"
                value={form.severity ?? ""}
                onChange={(e) => set("severity", e.target.value)}
              />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="if-summary">摘要</Label>
            <Textarea
              id="if-summary"
              rows={2}
              placeholder="漏洞描述"
              value={form.summary ?? ""}
              onChange={(e) => set("summary", e.target.value)}
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="if-cvss">CVSS 评分</Label>
              <Input
                id="if-cvss"
                type="number"
                step="0.1"
                value={form.cvss_score ?? ""}
                onChange={(e) => set("cvss_score", e.target.value ? Number(e.target.value) : undefined)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="if-cwe">CWE</Label>
              <Input
                id="if-cwe"
                placeholder="CWE-89"
                value={form.cwe ?? ""}
                onChange={(e) => set("cwe", e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="if-av">攻击向量</Label>
              <Input
                id="if-av"
                placeholder="NETWORK"
                value={form.attack_vector ?? ""}
                onChange={(e) => set("attack_vector", e.target.value)}
              />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="if-cvssv">CVSS 向量</Label>
            <Input
              id="if-cvssv"
              placeholder="CVSS:3.1/AV:N/..."
              value={form.cvss_vector ?? ""}
              onChange={(e) => set("cvss_vector", e.target.value)}
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="if-products">影响产品（每行一个）</Label>
              <Textarea
                id="if-products"
                rows={3}
                value={listField("products")}
                onChange={(e) =>
                  set(
                    "products",
                    e.target.value
                      .split("\n")
                      .map((s) => s.trim())
                      .filter(Boolean),
                  )
                }
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="if-vendors">厂商（每行一个）</Label>
              <Textarea
                id="if-vendors"
                rows={3}
                value={listField("vendors")}
                onChange={(e) =>
                  set(
                    "vendors",
                    e.target.value
                      .split("\n")
                      .map((s) => s.trim())
                      .filter(Boolean),
                  )
                }
              />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="if-refs">参考链接（每行一个）</Label>
            <Textarea
              id="if-refs"
              rows={3}
              value={listField("references")}
              onChange={(e) =>
                set(
                  "references",
                  e.target.value
                    .split("\n")
                    .map((s) => s.trim())
                    .filter(Boolean),
                )
              }
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="if-pub">发布日期</Label>
              <Input
                id="if-pub"
                placeholder="2024-01-15"
                value={form.published ?? ""}
                onChange={(e) => set("published", e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="if-src">来源标识</Label>
              <Input
                id="if-src"
                placeholder="manual / nvd / osv"
                value={form.source ?? ""}
                onChange={(e) => set("source", e.target.value)}
              />
            </div>
          </div>
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button onClick={() => void save()} disabled={saving}>
            {saving && <Loader2Icon className="mr-2 size-4 animate-spin" />}
            保存
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// 批量同步对话框：粘贴 JSON 数组，一次导入/更新多条并保持最新。
function SyncDialog({
  open,
  onOpenChange,
  onSynced,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  onSynced: () => void;
}) {
  const [text, setText] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  async function sync() {
    let items: KBIntelItem[];
    try {
      items = JSON.parse(text) as KBIntelItem[];
      if (!Array.isArray(items)) throw new Error("顶层必须是数组");
    } catch (e) {
      toast.error(`JSON 解析失败：${e instanceof Error ? e.message : String(e)}`);
      return;
    }
    setBusy(true);
    try {
      const r = await api.kbIntelSync(items);
      toast.success(`已同步 ${r.upserted} 条，时间 ${r.last_sync}`);
      onSynced();
      onOpenChange(false);
      setText("");
    } catch (e) {
      toast.error(`同步失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>批量同步情报</DialogTitle>
          <DialogDescription>
            粘贴情报对象数组（字段同单条编辑），一次导入或更新全部，并写入同步时间标。可用 scripts/intel_sync.py
            生成这份 JSON。
          </DialogDescription>
        </DialogHeader>
        <Textarea
          className="font-mono text-xs"
          rows={14}
          placeholder={'[{"cve":"CVE-2024-XXXX","severity":"HIGH","summary":"...","source":"nvd"}]'}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button onClick={() => void sync()} disabled={busy || !text.trim()}>
            {busy && <Loader2Icon className="mr-2 size-4 animate-spin" />}
            <DownloadIcon className="mr-2 size-4" />
            同步
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default function IntelPage() {
  const [stats, setStats] = React.useState<KBStats | null>(null);
  const [result, setResult] = React.useState<KBQueryResult | null>(null);
  const [loading, setLoading] = React.useState(false);

  const [intelItems, setIntelItems] = React.useState<KBIntelItem[]>([]);
  const [intelQ, setIntelQ] = React.useState("");
  // 严重度扫描轨：对增量情报按严重度分档，点击筛选。
  const [sevFilter, setSevFilter] = React.useState<string>("all");
  const sevBuckets = React.useMemo(() => {
    const norm = (s?: string) => (s ?? "").toLowerCase();
    const b = { critical: 0, high: 0, medium: 0, low: 0, other: 0 };
    for (const it of intelItems) {
      const v = norm(it.severity);
      if (v === "critical" || v === "严重") b.critical++;
      else if (v === "high" || v === "高危") b.high++;
      else if (v === "medium" || v === "中危") b.medium++;
      else if (v === "low" || v === "低危") b.low++;
      else b.other++;
    }
    return b;
  }, [intelItems]);
  const sevFiltered = React.useMemo(() => {
    if (sevFilter === "all") return intelItems;
    const norm = (s?: string) => (s ?? "").toLowerCase();
    const match = (s?: string) => {
      const v = norm(s);
      if (sevFilter === "critical") return v === "critical" || v === "严重";
      if (sevFilter === "high") return v === "high" || v === "高危";
      if (sevFilter === "medium") return v === "medium" || v === "中危";
      if (sevFilter === "low") return v === "low" || v === "低危";
      return false;
    };
    return intelItems.filter((it) => match(it.severity));
  }, [intelItems, sevFilter]);
  const [intelLoading, setIntelLoading] = React.useState(false);
  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<KBIntelItem | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<string | null>(null);
  const [syncOpen, setSyncOpen] = React.useState(false);
  const [fetchDays, setFetchDays] = React.useState(7);
  const [fetching, setFetching] = React.useState(false);
  const [checking, setChecking] = React.useState(false);
  const [checkInfo, setCheckInfo] = React.useState<{ available: number; at: string } | null>(null);

  const loadStats = React.useCallback(async () => {
    try {
      setStats(await api.kb());
    } catch (e) {
      toast.error(`读取库状态失败：${e instanceof Error ? e.message : String(e)}`);
    }
  }, []);
  React.useEffect(() => {
    void loadStats();
  }, [loadStats]);

  const loadIntel = React.useCallback(async (q = "") => {
    setIntelLoading(true);
    try {
      const r = await api.kbQuery({ kind: "intel", q, limit: 200 });
      setIntelItems((r.entries ?? []) as KBIntelItem[]);
    } catch (e) {
      toast.error(`读取增量情报失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setIntelLoading(false);
    }
  }, []);

  async function runQuery(kind: QueryKind, params: { q?: string; cve?: string; ecosystem?: string }) {
    if (stats && stats.big.state !== 2) {
      toast.error("大库不可用，请先确认 RAPIER_KB_BIG_DIR 或 data/kb/big 已就位并重启服务");
      return;
    }
    setLoading(true);
    setResult(null);
    try {
      const r = await api.kbQuery({ kind, ...params });
      setResult(r);
      if (r.kind === "cve_detail" && r.total === 0 && !r.detail) toast.info("大库中无该 CVE 的 CPE 条目");
      else if (r.total === 0 && r.hint) toast.info(r.hint);
    } catch (e) {
      toast.error(`查询失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setLoading(false);
    }
  }

  function refreshAll() {
    void loadStats();
    void loadIntel(intelQ);
  }

  // 检查更新：拉窗口内 CVE 只比对不写入，告诉用户本地缺多少条。
  async function checkLatest() {
    if (checking || fetching) return;
    setChecking(true);
    const id = toast.loading(`正在检查最近 ${fetchDays} 天的更新…`, { id: "intel-check" });
    try {
      const r = await api.kbIntelFetch(fetchDays, "all", true);
      if (r.error) {
        toast.error(`检查失败：${r.error}`, { id });
      } else {
        setCheckInfo({ available: r.available, at: r.fetched_at });
        if (r.available > 0) {
          toast.success(`发现 ${r.available} 条新情报（窗口内共 ${r.fetched} 条），点「更新到最新」写入`, { id });
        } else {
          toast.success(r.hint ?? "已是最新", { id });
        }
      }
    } catch (e) {
      toast.error(`检查失败：${e instanceof Error ? e.message : String(e)}`, { id });
    } finally {
      setChecking(false);
    }
  }

  // 更新到最新：后端直接调 NVD/OSV 拉最近 N 天并写入增量层。
  async function fetchLatest() {
    if (fetching || checking) return;
    setFetching(true);
    const id = toast.loading(`正在从 NVD / OSV 更新最近 ${fetchDays} 天的 CVE…`, { id: "intel-fetch" });
    try {
      const r = await api.kbIntelFetch(fetchDays, "all", false);
      if (r.error) {
        toast.error(`更新失败：${r.error}`, { id });
      } else {
        toast.success(`更新完成：新增/更新 ${r.upserted} 条${r.hint ? ` · ${r.hint}` : ""}`, { id });
        setCheckInfo(null); // 更新后旧的检查结果作废
      }
      refreshAll();
    } catch (e) {
      toast.error(`更新失败：${e instanceof Error ? e.message : String(e)}`, { id });
    } finally {
      setFetching(false);
    }
  }

  const bigReady = stats?.big.state === 2;
  const intelReady = stats?.intel?.enabled;

  return (
    <PageShell mode="scroll">
      <div className="w-full space-y-6 px-4 pb-6 md:px-6">
        <PageHeader
          title="漏洞情报"
          description="离线大库（CVE×CPE / OSV）查询 + 可写增量情报层：按产品反查 CVE、查看 CVE 完整详情、手动新增/更新情报并保持最新。情报仅为线索，需实际触达验证，不代表目标存在该漏洞。"
          scope="GLOBAL"
        />

        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <DatabaseIcon className="size-4" />
                <CardTitle className="text-base">知识库状态</CardTitle>
                {stats && <StateBadge state={stats.big.state} />}
              </div>
              <Button variant="ghost" size="sm" onClick={refreshAll}>
                <RefreshCwIcon className="mr-2 size-4" />
                刷新
              </Button>
            </div>
            <CardDescription>{stats?.big.status ?? "加载中…"}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-6">
              {[
                ["武器库", stats?.embedded.weapons],
                ["Nuclei", stats?.embedded.nuclei],
                ["Payload", stats?.embedded.payloads],
                ["MSF", stats?.embedded.msf],
                ["CVE×CPE", stats?.big.stats.cve_cpe_rows],
                ["OSV", stats?.big.stats.osv_rows],
              ].map(([label, value]) => (
                <div key={label as string} className="rounded-md border bg-muted/30 p-3">
                  <div className="text-xs text-muted-foreground">{label}</div>
                  <div className="mt-1 text-lg font-semibold tabular-nums">{fmtNum(value as number | undefined)}</div>
                </div>
              ))}
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
              <span className="flex items-center gap-2">
                <span className="text-muted-foreground">增量情报层：</span>
                {intelReady ? (
                  <Badge variant="default">可用 · {fmtNum(stats?.intel?.rows)} 条</Badge>
                ) : (
                  <Badge variant="destructive">不可用</Badge>
                )}
              </span>
              {stats?.intel?.last_sync && (
                <span className="text-muted-foreground">上次同步：{stats.intel.last_sync}</span>
              )}
            </div>
            {(!bigReady || !intelReady) && stats && (
              <div className="mt-3 flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
                <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-amber-500" />
                <span>
                  {!bigReady && (
                    <>
                      外部大库未加载，基础查询不可用。设置{" "}
                      <code className="rounded bg-muted px-1">RAPIER_KB_BIG_DIR</code> 指向含 rapier-big.db
                      的目录后重启。
                    </>
                  )}
                  {!bigReady && !intelReady && <br />}
                  {!intelReady && (
                    <>
                      增量情报层不可用：确认 <code className="rounded bg-muted px-1">data/kb/big</code> 可写，或用{" "}
                      <code className="rounded bg-muted px-1">RAPIER_KB_INTEL_DB</code> 指定可写路径后重启。
                    </>
                  )}
                </span>
              </div>
            )}
          </CardContent>
        </Card>

        {/* 更新节点：上次更新时间 + 检查更新 + 更新到最新 */}
        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center gap-2">
              <RefreshCwIcon className="size-4" />
              <CardTitle className="text-base">情报更新</CardTitle>
            </div>
            <CardDescription>
              从 NVD / OSV 官方源拉取最新 CVE。先检查有多少新情报，再决定是否更新到最新。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
              <span className="flex items-center gap-2">
                <ClockIcon className="size-4 text-muted-foreground" />
                <span className="text-muted-foreground">上次更新：</span>
                <span className="font-medium">
                  {stats?.intel?.last_sync ? fmtStampSec(stats.intel.last_sync) : "从未更新"}
                </span>
              </span>
              <span className="text-muted-foreground">当前共 {fmtNum(stats?.intel?.rows)} 条增量情报</span>
            </div>

            {checkInfo && (
              <div className="flex items-center gap-2 rounded-md border bg-muted/30 p-3 text-sm">
                <CheckIcon className="size-4 text-muted-foreground" />
                {checkInfo.available > 0 ? (
                  <span>
                    检查于 {fmtStampSec(checkInfo.at)}：发现 <b>{checkInfo.available}</b> 条新情报尚未写入
                  </span>
                ) : (
                  <span>检查于 {fmtStampSec(checkInfo.at)}：已是最新，无新情报</span>
                )}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1.5">
                <Label htmlFor="update-days" className="text-xs text-muted-foreground">
                  检查范围
                </Label>
                <Input
                  id="update-days"
                  type="number"
                  min={1}
                  max={90}
                  className="h-8 w-16"
                  value={fetchDays}
                  onChange={(e) => setFetchDays(Math.max(1, Math.min(90, Number(e.target.value) || 7)))}
                  disabled={checking || fetching}
                />
                <Label htmlFor="update-days" className="text-xs text-muted-foreground">
                  天
                </Label>
              </div>
              <Button
                variant="outline"
                size="sm"
                onClick={() => void checkLatest()}
                disabled={checking || fetching || !intelReady}
              >
                {checking ? (
                  <Loader2Icon className="mr-2 size-4 animate-spin" />
                ) : (
                  <SearchIcon className="mr-2 size-4" />
                )}
                {checking ? "检查中…" : "检查更新"}
              </Button>
              <Button size="sm" onClick={() => void fetchLatest()} disabled={checking || fetching || !intelReady}>
                {fetching ? (
                  <Loader2Icon className="mr-2 size-4 animate-spin" />
                ) : (
                  <DownloadIcon className="mr-2 size-4" />
                )}
                {fetching ? "更新中…" : "更新到最新"}
              </Button>
              <span className="text-xs text-muted-foreground">检查不写入；更新会拉取并写入增量层</span>
            </div>
            {!intelReady && (
              <p className="text-xs text-amber-600">增量情报层不可用，无法检查或更新。请确认数据目录可写后重启服务。</p>
            )}
          </CardContent>
        </Card>

        <Tabs defaultValue="query">
          <TabsList>
            <TabsTrigger value="query">情报查询</TabsTrigger>
            <TabsTrigger value="intel">增量情报 · 手动更新</TabsTrigger>
          </TabsList>

          <TabsContent value="query" className="mt-4 space-y-6">
            <Card>
              <CardHeader className="pb-3">
                <div className="flex items-center gap-2">
                  <SearchIcon className="size-4" />
                  <CardTitle className="text-base">查询</CardTitle>
                </div>
                <CardDescription>三种查询复用一套精简输出；影响面按厂商聚合，详情展示完整字段。</CardDescription>
              </CardHeader>
              <CardContent>
                <Tabs defaultValue="cve_product">
                  <TabsList>
                    <TabsTrigger value="cve_product">产品反查 CVE</TabsTrigger>
                    <TabsTrigger value="cve_detail">CVE 详情</TabsTrigger>
                    <TabsTrigger value="osv">OSV 漏洞</TabsTrigger>
                  </TabsList>
                  <TabsContent value="cve_product" className="space-y-4 pt-4">
                    <ProductForm onSubmit={(q) => void runQuery("cve_product", { q })} loading={loading} />
                  </TabsContent>
                  <TabsContent value="cve_detail" className="space-y-4 pt-4">
                    <CVEForm onSubmit={(cve) => void runQuery("cve_detail", { cve })} loading={loading} />
                  </TabsContent>
                  <TabsContent value="osv" className="space-y-4 pt-4">
                    <OSVForm onSubmit={(p) => void runQuery("osv", p)} loading={loading} />
                  </TabsContent>
                </Tabs>
              </CardContent>
            </Card>

            {result && (
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-base">结果</CardTitle>
                  <CardDescription>
                    {result.kind === "osv" ? `共 ${fmtNum(result.total)} 条` : `命中 ${fmtNum(result.total)} 条`}
                    {result.hint && ` · ${result.hint}`}
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  {result.kind === "cve_detail" && <DetailView detail={result.detail} />}
                  {result.impact && <ImpactView impact={result.impact} />}
                  {result.refs && <RefsView refs={result.refs} total={result.ref_total} />}
                  {result.entries && (
                    <div className="space-y-2">
                      {(result.entries as KBIntelItem[]).map((e, i) => (
                        <div key={`${e.cve}-${i}`} className="rounded-md border p-3 text-sm">
                          <div className="mb-1 flex flex-wrap items-center gap-2">
                            <span className="font-medium">{e.cve}</span>
                            {e.severity && <Badge variant={severityTone(e.severity)}>{e.severity}</Badge>}
                          </div>
                          {e.summary && <p className="mt-1 text-sm">{e.summary}</p>}
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            )}
          </TabsContent>

          <TabsContent value="intel" className="mt-4 space-y-4">
            {/* 严重度扫描轨：点击档位筛选增量情报 */}
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
              {(
                [
                  { key: "all", label: "全部", value: intelItems.length, tone: "text-foreground" },
                  { key: "critical", label: "严重", value: sevBuckets.critical, tone: "text-tone-red" },
                  { key: "high", label: "高危", value: sevBuckets.high, tone: "text-tone-red" },
                  { key: "medium", label: "中危", value: sevBuckets.medium, tone: "text-tone-amber" },
                  { key: "low", label: "低危", value: sevBuckets.low, tone: "text-tone-blue" },
                ] as const
              ).map((cell) => {
                const active = sevFilter === cell.key;
                return (
                  <button
                    key={cell.key}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setSevFilter(cell.key)}
                    className={`rounded-lg border px-3 py-2 text-left transition-colors ${
                      active ? "border-primary/50 bg-primary/10" : "border-border bg-card hover:bg-muted/40"
                    }`}
                  >
                    <div className="text-muted-foreground text-[12px]">{cell.label}</div>
                    <div className={`text-lg font-semibold tabular-nums ${cell.tone}`}>{cell.value}</div>
                  </button>
                );
              })}
            </div>
            <Card>
              <CardHeader className="pb-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <CardTitle className="text-base">增量情报管理</CardTitle>
                    <CardDescription className="mt-1">
                      手动新增/编辑单条情报，或批量导入 JSON。自动更新请用上方「情报更新」节点。
                      此层叠加在只读底座之上，查询时增量优先，随时可重建不影响底座。
                    </CardDescription>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button variant="outline" size="sm" onClick={() => setSyncOpen(true)}>
                      批量同步
                    </Button>
                    <Button
                      size="sm"
                      onClick={() => {
                        setEditing(null);
                        setDialogOpen(true);
                      }}
                    >
                      <PlusIcon className="mr-2 size-4" />
                      新增情报
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <form
                  className="mb-4 flex flex-wrap items-end gap-3"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void loadIntel(intelQ);
                  }}
                >
                  <div className="min-w-56 flex-1 space-y-1.5">
                    <Label htmlFor="intel-q">筛选（CVE / 摘要 / CWE 子串，留空看全部）</Label>
                    <Input
                      id="intel-q"
                      placeholder="如 CVE-2024 或 SQL"
                      value={intelQ}
                      onChange={(e) => setIntelQ(e.target.value)}
                    />
                  </div>
                  <Button type="submit" variant="secondary" disabled={intelLoading}>
                    {intelLoading ? (
                      <Loader2Icon className="mr-2 size-4 animate-spin" />
                    ) : (
                      <SearchIcon className="mr-2 size-4" />
                    )}
                    查询
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={() => {
                      setIntelQ("");
                      void loadIntel("");
                    }}
                  >
                    全部
                  </Button>
                </form>

                {intelLoading ? (
                  <div className="flex items-center justify-center py-10 text-muted-foreground">
                    <Loader2Icon className="mr-2 size-4 animate-spin" />
                    加载中
                  </div>
                ) : sevFiltered.length === 0 ? (
                  <p className="py-10 text-center text-sm text-muted-foreground">
                    {intelItems.length === 0
                      ? "暂无增量情报。点「新增情报」手动录入，或用「批量同步」导入最新数据。"
                      : "当前严重度筛选无匹配结果，点击「全部」清除筛选。"}
                  </p>
                ) : (
                  <div className="space-y-2">
                    <div className="text-xs text-muted-foreground">
                      共 {sevFiltered.length} 条{sevFilter !== "all" ? "（已按严重度筛选）" : ""}
                    </div>
                    {sevFiltered.map((it) => (
                      <div key={it.cve} className="rounded-md border p-3 text-sm">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-medium">{it.cve}</span>
                            {it.severity && <Badge variant={severityTone(it.severity)}>{it.severity}</Badge>}
                            {it.cwe && <Badge variant="outline">{it.cwe}</Badge>}
                            {it.source && <Badge variant="secondary">{it.source}</Badge>}
                          </div>
                          <div className="flex gap-1">
                            <Button
                              variant="ghost"
                              size="icon"
                              title="编辑"
                              onClick={() => {
                                setEditing(it);
                                setDialogOpen(true);
                              }}
                            >
                              <PencilIcon className="size-4" />
                            </Button>
                            <Button variant="ghost" size="icon" title="删除" onClick={() => setDeleteTarget(it.cve)}>
                              <Trash2Icon className="size-4 text-destructive" />
                            </Button>
                          </div>
                        </div>
                        {it.summary && <p className="mt-1 line-clamp-2 text-sm text-muted-foreground">{it.summary}</p>}
                        <div className="mt-1 text-xs text-muted-foreground">
                          {it.updated_at && `更新于 ${fmtStamp(it.updated_at)}`}
                          {!!it.products?.length && ` · 影响产品 ${it.products.length} 项`}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>

        <IntelFormDialog
          open={dialogOpen}
          onOpenChange={setDialogOpen}
          initial={editing}
          onSaved={() => {
            refreshAll();
          }}
        />
        <SyncDialog open={syncOpen} onOpenChange={setSyncOpen} onSynced={refreshAll} />

        <AlertDialog
          open={!!deleteTarget}
          onOpenChange={(v) => {
            if (!v) setDeleteTarget(null);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>删除情报 {deleteTarget}？</AlertDialogTitle>
              <AlertDialogDescription>
                仅从增量层删除该条目，不影响只读底座。删除后查询将回退到底座数据。
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>取消</AlertDialogCancel>
              <AlertDialogAction
                onClick={() => {
                  const cve = deleteTarget;
                  if (!cve) return;
                  void api
                    .kbIntelDelete(cve)
                    .then(() => {
                      toast.success(`已删除 ${cve}`);
                      setDeleteTarget(null);
                      refreshAll();
                    })
                    .catch((e) => {
                      toast.error(`删除失败：${e instanceof Error ? e.message : String(e)}`);
                    });
                }}
              >
                删除
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>
    </PageShell>
  );
}

function ProductForm({ onSubmit, loading }: { onSubmit: (q: string) => void; loading: boolean }) {
  const [q, setQ] = React.useState("");
  return (
    <form
      className="flex flex-wrap items-end gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (q.trim()) onSubmit(q.trim());
      }}
    >
      <div className="min-w-56 flex-1 space-y-1.5">
        <Label htmlFor="kb-product">产品名（CPE product，英文小写）</Label>
        <Input
          id="kb-product"
          placeholder="如 weblogic / jenkins / spring_boot / ecology"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
      </div>
      <Button type="submit" disabled={loading || !q.trim()}>
        {loading ? <Loader2Icon className="mr-2 size-4 animate-spin" /> : <SearchIcon className="mr-2 size-4" />}
        查询
      </Button>
    </form>
  );
}

function CVEForm({ onSubmit, loading }: { onSubmit: (cve: string) => void; loading: boolean }) {
  const [cve, setCve] = React.useState("");
  return (
    <form
      className="flex flex-wrap items-end gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (cve.trim()) onSubmit(cve.trim());
      }}
    >
      <div className="min-w-56 flex-1 space-y-1.5">
        <Label htmlFor="kb-cve">CVE 编号</Label>
        <Input id="kb-cve" placeholder="如 CVE-2021-44228" value={cve} onChange={(e) => setCve(e.target.value)} />
      </div>
      <Button type="submit" disabled={loading || !cve.trim()}>
        {loading ? <Loader2Icon className="mr-2 size-4 animate-spin" /> : <SearchIcon className="mr-2 size-4" />}
        查询
      </Button>
    </form>
  );
}

function OSVForm({
  onSubmit,
  loading,
}: {
  onSubmit: (p: { q?: string; cve?: string; ecosystem?: string }) => void;
  loading: boolean;
}) {
  const [q, setQ] = React.useState("");
  const [eco, setEco] = React.useState("");
  return (
    <form
      className="flex flex-wrap items-end gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (q.trim() || eco.trim()) onSubmit({ q: q.trim() || undefined, ecosystem: eco.trim() || undefined });
      }}
    >
      <div className="min-w-56 flex-1 space-y-1.5">
        <Label htmlFor="kb-osv-q">包名（留空则按生态）</Label>
        <Input
          id="kb-osv-q"
          placeholder="如 gogs / django / openfga"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
      </div>
      <div className="w-36 space-y-1.5">
        <Label htmlFor="kb-osv-eco">生态</Label>
        <Input id="kb-osv-eco" placeholder="go / npm / PyPI" value={eco} onChange={(e) => setEco(e.target.value)} />
      </div>
      <Button type="submit" disabled={loading || (!q.trim() && !eco.trim())}>
        {loading ? <Loader2Icon className="mr-2 size-4 animate-spin" /> : <SearchIcon className="mr-2 size-4" />}
        查询
      </Button>
    </form>
  );
}
