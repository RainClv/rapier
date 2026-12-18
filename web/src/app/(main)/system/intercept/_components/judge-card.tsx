"use client";

// 模型兜底审批（judge）配置面板——精简版。
//
// 首屏只保留三件事：启用开关、三项核心策略（模型 / 推理强度 / 失败策略）、保存栏。
// 其余全部收进折叠区：
//   - 「审批提示词」折叠（默认收起，显示内置/自定义徽章 + 字数）
//   - 「高级：超时与人工审批」折叠
//   - 「用量统计」折叠（一行摘要 + 展开后 30 天柱图）
// 这样整个页面默认只占约一屏，需要调细节时再展开。

import * as React from "react";

import { BotIcon, ChevronDownIcon, CircleAlertIcon, Loader2Icon, RotateCcwIcon, SaveIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { JudgeConfig, JudgeDayUsage, JudgeInsights, JudgeLatencyStats, JudgeUsage, LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";

import { GrowthPanel } from "./growth-panel";
import { JudgeInsightsPanel } from "./judge-insights-panel";

const FOLLOW_ACTIVE = "0";

const defaultJudge = (): JudgeConfig => ({
  enabled: false,
  profile_id: 0,
  prompt: "",
  timeout_seconds: 15,
  fail_action: "allow",
  ask_timeout_seconds: 300,
  ask_timeout_action: "deny",
  reasoning_effort: "low",
  prompt_customized: false,
});

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

function JudgeSparkbars({ daily }: { daily: JudgeDayUsage[] }) {
  const max = Math.max(1, ...daily.map((d) => d.input_tokens + d.output_tokens));
  return (
    <div className="flex h-12 items-end gap-0.5">
      {daily.map((d) => {
        const total = d.input_tokens + d.output_tokens;
        const h = Math.max(2, Math.round((total / max) * 100));
        return (
          <div
            key={d.date}
            title={`${d.date} · ${d.calls} 次 · ${fmtTokens(total)} tokens`}
            className="min-w-[2px] flex-1 rounded-sm bg-violet-500/60 transition-colors hover:bg-violet-500"
            style={{ height: `${h}%` }}
          />
        );
      })}
    </div>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label className="text-muted-foreground text-xs font-medium">{label}</Label>
      {children}
      {hint ? <p className="text-muted-foreground text-[12px] leading-relaxed">{hint}</p> : null}
    </div>
  );
}

function cfgEqual(a: JudgeConfig, b: JudgeConfig): boolean {
  return (
    a.enabled === b.enabled &&
    a.profile_id === b.profile_id &&
    a.prompt === b.prompt &&
    a.timeout_seconds === b.timeout_seconds &&
    a.fail_action === b.fail_action &&
    a.ask_timeout_seconds === b.ask_timeout_seconds &&
    a.ask_timeout_action === b.ask_timeout_action &&
    (a.reasoning_effort ?? "low") === (b.reasoning_effort ?? "low")
  );
}

const EFFORT_LABEL: Record<string, string> = {
  off: "跟随配置",
  low: "low",
  medium: "medium",
  high: "high",
  xhigh: "xhigh",
  max: "max",
};

export function JudgeCard() {
  const [cfg, setCfg] = React.useState<JudgeConfig>(defaultJudge());
  const [savedCfg, setSavedCfg] = React.useState<JudgeConfig>(defaultJudge());
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [usage, setUsage] = React.useState<JudgeUsage | null>(null);
  const [insights, setInsights] = React.useState<{ insights: JudgeInsights; latency: JudgeLatencyStats } | null>(null);
  const [insightsLoading, setInsightsLoading] = React.useState(false);
  const [resetOpen, setResetOpen] = React.useState(false);
  const [resetting, setResetting] = React.useState(false);
  const [promptOpen, setPromptOpen] = React.useState(false);
  const [advancedOpen, setAdvancedOpen] = React.useState(false);

  const dirty = React.useMemo(() => !cfgEqual(cfg, savedCfg), [cfg, savedCfg]);

  React.useEffect(() => {
    if (!dirty) return;
    const handler = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", handler);
    return () => window.removeEventListener("beforeunload", handler);
  }, [dirty]);

  const loadUsage = React.useCallback(async () => {
    try {
      setUsage(await api.interceptJudgeUsage(30));
    } catch {
      // 统计不可用不影响配置编辑
    }
  }, []);

  const loadInsights = React.useCallback(async () => {
    setInsightsLoading(true);
    try {
      setInsights(await api.interceptJudgeInsights(7));
    } catch {
      // 诊断缺位不影响配置编辑
    } finally {
      setInsightsLoading(false);
    }
  }, []);

  async function resetUsage() {
    setResetting(true);
    try {
      const r = await api.interceptResetJudgeUsage();
      setResetOpen(false);
      toast.success(`已清空 ${r.deleted.toLocaleString()} 条审批消耗记录`);
      await loadUsage();
    } catch (e) {
      toast.error(`清空失败: ${(e as Error).message}`);
    } finally {
      setResetting(false);
    }
  }

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [j, ps] = await Promise.all([api.interceptGetJudgeConfig(), api.llmProfiles()]);
      const next = { ...defaultJudge(), ...j, prompt_customized: j.prompt_customized ?? false };
      setCfg(next);
      setSavedCfg(next);
      setProfiles(ps);
    } catch (e) {
      toast.error(`加载模型兜底配置失败: ${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    if (cfg.enabled) {
      void loadUsage();
      void loadInsights();
    }
  }, [cfg.enabled, loadUsage, loadInsights]);

  function patch(p: Partial<JudgeConfig>) {
    setCfg((c) => ({ ...c, ...p }));
  }

  async function save() {
    setSaving(true);
    try {
      await api.interceptSetJudgeConfig(cfg);
      toast.success("模型兜底配置已保存");
      await load();
      if (cfg.enabled) void loadInsights();
    } catch (e) {
      toast.error(`保存失败: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function toggleEnabled(v: boolean) {
    setSaving(true);
    setCfg((c) => ({ ...c, enabled: v }));
    try {
      const latest = await api.interceptGetJudgeConfig();
      await api.interceptSetJudgeConfig({ ...latest, enabled: v });
      toast.success(v ? "模型兜底审批已启用" : "模型兜底审批已关闭");
      const j = await api.interceptGetJudgeConfig();
      const next = { ...defaultJudge(), ...j, prompt_customized: j.prompt_customized ?? false };
      setCfg(next);
      setSavedCfg(next);
      if (v) {
        void loadUsage();
        void loadInsights();
      }
    } catch (e) {
      setCfg((c) => ({ ...c, enabled: !v }));
      toast.error(`切换失败: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function restorePrompt() {
    setSaving(true);
    try {
      await api.interceptSetJudgeConfig({ ...cfg, prompt: "" });
      const j = await api.interceptGetJudgeConfig();
      const next = { ...defaultJudge(), ...j, prompt_customized: j.prompt_customized ?? false };
      setCfg(next);
      setSavedCfg(next);
      toast.success("已恢复内置默认模板");
    } catch (e) {
      toast.error(`恢复失败: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  function discard() {
    setCfg(savedCfg);
    toast.info("已放弃未保存的修改");
  }

  const selectedProfile = profiles.find((p) => String(p.id) === String(cfg.profile_id));
  const promptIsCustom = Boolean(cfg.prompt_customized);

  return (
    <div className="space-y-3">
      {/* 头部：标题 + 启用开关（合并成一条） */}
      <div
        className={cn(
          "flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 transition-colors",
          cfg.enabled ? "border-violet-400/50 bg-violet-50/40 dark:bg-violet-950/20" : "bg-muted/40",
        )}
      >
        <div className="flex min-w-0 items-center gap-2.5">
          <BotIcon className={cn("h-4 w-4 shrink-0", cfg.enabled ? "text-tone-violet" : "text-muted-foreground")} />
          <div className="min-w-0">
            <p className="text-sm leading-tight font-semibold">模型兜底审批</p>
            <p className="text-muted-foreground mt-0.5 text-[12px]">
              规则都没命中的命令，才交给模型判放行 / 转人工 / 拦截
            </p>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <span className="text-muted-foreground text-xs">{cfg.enabled ? "已启用" : "未启用"}</span>
          <Switch
            checked={cfg.enabled}
            disabled={loading || saving}
            onCheckedChange={(v) => void toggleEnabled(v)}
            aria-label="启用模型兜底审批"
          />
        </div>
      </div>

      {cfg.enabled && (
        <JudgeInsightsPanel data={insights} loading={insightsLoading} onRefresh={() => void loadInsights()} />
      )}

      {cfg.enabled && <GrowthPanel />}

      {cfg.enabled && (
        <>
          {/* 核心策略：三个字段一行 */}
          <Card>
            <CardContent className="grid gap-3 p-4 sm:grid-cols-3">
              <Field
                label="审批模型"
                hint={
                  selectedProfile
                    ? `当前：${selectedProfile.name}（${selectedProfile.model}）`
                    : "跟随全局激活配置；建议单绑一个低 effort 配置"
                }
              >
                <Select value={String(cfg.profile_id || 0)} onValueChange={(v) => patch({ profile_id: Number(v) })}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={FOLLOW_ACTIVE}>跟随激活配置</SelectItem>
                    {profiles.map((p) => (
                      <SelectItem key={p.id} value={p.id}>
                        {p.name}（{p.model}）
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              <Field label="推理强度" hint="裁判只做分类；配了 max 会每次多等几秒">
                <Select
                  value={cfg.reasoning_effort || "low"}
                  onValueChange={(v) => patch({ reasoning_effort: v as JudgeConfig["reasoning_effort"] })}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="off">跟随配置（不下发）</SelectItem>
                    <SelectItem value="low">low（默认）</SelectItem>
                    <SelectItem value="medium">medium</SelectItem>
                    <SelectItem value="high">high</SelectItem>
                    <SelectItem value="xhigh">xhigh</SelectItem>
                    <SelectItem value="max">max（最慢）</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
              <Field label="模型失败时" hint="确定性高危命令即使选放行也会转人工">
                <Select
                  value={cfg.fail_action}
                  onValueChange={(v) => patch({ fail_action: v as JudgeConfig["fail_action"] })}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="allow">放行</SelectItem>
                    <SelectItem value="ask">转人工审批</SelectItem>
                    <SelectItem value="deny">拦截</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
            </CardContent>
          </Card>

          {/* 折叠 1：提示词 */}
          <Collapsible open={promptOpen} onOpenChange={setPromptOpen}>
            <Card>
              <CollapsibleTrigger className="group flex w-full items-center justify-between gap-2 px-4 py-3 text-left">
                <span className="flex min-w-0 items-center gap-2">
                  <span className="text-sm font-medium">审批提示词</span>
                  {promptIsCustom ? (
                    <Badge variant="outline" className="text-tone-amber border-tone-amber/40 text-[12px]">
                      自定义
                    </Badge>
                  ) : (
                    <Badge variant="outline" className="text-[12px]">
                      内置模板
                    </Badge>
                  )}
                  <span className="text-muted-foreground truncate text-[12px]">{cfg.prompt.length} 字</span>
                </span>
                <ChevronDownIcon className="text-muted-foreground size-4 shrink-0 transition-transform group-data-[state=open]:rotate-180" />
              </CollapsibleTrigger>
              <CollapsibleContent>
                <CardContent className="space-y-2 px-4 pt-0 pb-4">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-muted-foreground text-[12px]">
                      {promptIsCustom
                        ? "已自定义——内置模板更新不会覆盖；恢复默认可回到随版本更新的版本。"
                        : "直接编辑并保存即转为自定义版本。输入边界与输出协议由服务端自动追加。"}
                    </p>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-7 shrink-0 text-xs"
                      onClick={() => void restorePrompt()}
                      disabled={saving || loading || !promptIsCustom}
                    >
                      <RotateCcwIcon className="size-3.5" />
                      恢复默认
                    </Button>
                  </div>
                  <Textarea
                    className="min-h-[18rem] resize-y font-mono text-xs leading-relaxed"
                    value={cfg.prompt}
                    onChange={(e) => patch({ prompt: e.target.value })}
                    placeholder="留空使用内置模板"
                    spellCheck={false}
                    aria-label="审批提示词"
                  />
                </CardContent>
              </CollapsibleContent>
            </Card>
          </Collapsible>

          {/* 折叠 2：高级（超时 + 人工审批等待） */}
          <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
            <Card>
              <CollapsibleTrigger className="group flex w-full items-center justify-between gap-2 px-4 py-3 text-left">
                <span className="flex min-w-0 items-center gap-2">
                  <span className="text-sm font-medium">超时与人工审批</span>
                  <span className="text-muted-foreground truncate text-[12px] tabular-nums">
                    单次 {cfg.timeout_seconds}s · 最多 2 次 · 失败落 {cfg.fail_action} · 转人工等{" "}
                    {cfg.ask_timeout_seconds}s 后{cfg.ask_timeout_action === "deny" ? "拦截" : "放行"}
                  </span>
                </span>
                <ChevronDownIcon className="text-muted-foreground size-4 shrink-0 transition-transform group-data-[state=open]:rotate-180" />
              </CollapsibleTrigger>
              <CollapsibleContent>
                <CardContent className="grid gap-3 px-4 pt-0 pb-4 sm:grid-cols-2">
                  <Field label="模型判定超时（秒）" hint="单次尝试上限；超时后重试一次、每次独立预算">
                    <Input
                      type="number"
                      min={1}
                      value={cfg.timeout_seconds}
                      onChange={(e) => {
                        const n = parseInt(e.target.value, 10);
                        if (n > 0) patch({ timeout_seconds: n });
                      }}
                    />
                  </Field>
                  <Field label="人工审批等待超时（秒）">
                    <Input
                      type="number"
                      min={5}
                      value={cfg.ask_timeout_seconds}
                      onChange={(e) => {
                        const n = parseInt(e.target.value, 10);
                        if (n > 0) patch({ ask_timeout_seconds: n });
                      }}
                    />
                  </Field>
                  <Field label="审批超时后默认动作">
                    <Select
                      value={cfg.ask_timeout_action}
                      onValueChange={(v) => patch({ ask_timeout_action: v as JudgeConfig["ask_timeout_action"] })}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="deny">拦截</SelectItem>
                        <SelectItem value="allow">放行</SelectItem>
                      </SelectContent>
                    </Select>
                  </Field>
                  <div className="text-muted-foreground flex items-end pb-1 text-[12px]">
                    当前：推理强度 <span className="font-mono">{EFFORT_LABEL[cfg.reasoning_effort || "low"]}</span> ·
                    超时 {cfg.timeout_seconds}s（最多 2 次）
                  </div>
                </CardContent>
              </CollapsibleContent>
            </Card>
          </Collapsible>

          {/* 折叠 3：用量统计 */}
          {usage && (
            <Collapsible>
              <Card>
                <CollapsibleTrigger className="group flex w-full items-center justify-between gap-2 px-4 py-3 text-left">
                  <span className="flex min-w-0 items-center gap-2">
                    <span className="text-sm font-medium">审批 Token 消耗</span>
                    <span className="text-muted-foreground truncate text-[12px] tabular-nums">
                      {usage.calls} 次 · 输入 {fmtTokens(usage.input_tokens)} · 输出 {fmtTokens(usage.output_tokens)}
                      {usage.cache_read_tokens === 0 && usage.calls > 0
                        ? " · 缓存命中 0（网关未转发 cache_control）"
                        : ""}
                    </span>
                  </span>
                  <ChevronDownIcon className="text-muted-foreground size-4 shrink-0 transition-transform group-data-[state=open]:rotate-180" />
                </CollapsibleTrigger>
                <CollapsibleContent>
                  <CardContent className="space-y-3 px-4 pt-0 pb-4">
                    <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
                      {[
                        ["审批调用", usage.calls.toLocaleString()],
                        ["输入 Token", fmtTokens(usage.input_tokens)],
                        ["输出 Token", fmtTokens(usage.output_tokens)],
                        ["缓存读", fmtTokens(usage.cache_read_tokens)],
                        ["缓存写", fmtTokens(usage.cache_write_tokens)],
                      ].map(([k, v]) => (
                        <div key={k} className="bg-muted/20 rounded-md border px-2.5 py-1.5">
                          <div className="text-muted-foreground text-[12px]">{k}</div>
                          <div className="text-sm font-semibold tabular-nums">{v}</div>
                        </div>
                      ))}
                    </div>
                    {usage.daily.length > 0 && <JudgeSparkbars daily={usage.daily} />}
                    <div className="flex justify-end gap-1.5">
                      <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={() => void loadUsage()}>
                        刷新
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-destructive hover:text-destructive h-7 text-xs"
                        onClick={() => setResetOpen(true)}
                      >
                        重置
                      </Button>
                    </div>
                  </CardContent>
                </CollapsibleContent>
              </Card>
            </Collapsible>
          )}
        </>
      )}

      {/* 保存栏 */}
      <div className="bg-background/80 sticky bottom-0 z-10 flex items-center justify-between gap-3 rounded-lg border px-3 py-2 backdrop-blur">
        <div className="flex min-w-0 items-center gap-2 text-xs">
          {dirty ? (
            <>
              <CircleAlertIcon className="text-tone-amber size-3.5 shrink-0" />
              <span className="text-tone-amber">有未保存的修改</span>
            </>
          ) : (
            <span className="text-muted-foreground">配置已保存</span>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={discard} disabled={!dirty || saving}>
            放弃
          </Button>
          <Button size="sm" className="h-7 text-xs" onClick={() => void save()} disabled={saving || loading || !dirty}>
            {saving ? <Loader2Icon className="size-3.5 animate-spin" /> : <SaveIcon className="size-3.5" />}
            {saving ? "保存中…" : "保存配置"}
          </Button>
        </div>
      </div>

      {/* 清空审批消耗记录确认 */}
      <Dialog open={resetOpen} onOpenChange={setResetOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>清空审批消耗记录</DialogTitle>
            <DialogDescription className="text-xs">
              将删除全部模型兜底审批的 Token 消耗计量（worker=judge），累计用量和 30
              天图表都会归零。只清统计，不影响审批配置与历史记录。
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="outline" size="sm" onClick={() => setResetOpen(false)}>
              取消
            </Button>
            <Button variant="destructive" size="sm" onClick={() => void resetUsage()} disabled={resetting}>
              {resetting ? "清空中…" : "确认清空"}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default JudgeCard;
