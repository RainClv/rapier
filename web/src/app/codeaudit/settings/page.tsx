"use client";

import * as React from "react";

import { ContainerIcon, CpuIcon, PaletteIcon, Settings2Icon } from "lucide-react";
import { toast } from "sonner";

import { AppearanceSettings } from "@/components/appearance-settings";
import { SettingsCard, SettingsSection, SettingsTabs } from "@/components/settings-kit";
import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { Settings } from "@/lib/types";
import { cn } from "@/lib/utils";

/** 审计配置分组，与下方各 SettingsSection 的 id 一一对应。 */
const SETTINGS_SECTIONS = [
  { id: "codeaudit-engine", label: "扫描引擎", icon: CpuIcon },
  { id: "codeaudit-container", label: "容器与超时", icon: ContainerIcon },
  { id: "codeaudit-appearance", label: "外观与主题", icon: PaletteIcon },
];

/**
 * 审计配置：只保留扫描引擎的默认参数。
 * 源码范围由每个审计任务自带的路径决定，这里不再登记白名单、也没有总开关。
 *
 * 版式对齐渗透侧「系统配置」：页头带读取状态圆点，左侧竖版分组导航，
 * 右侧按分组堆叠 SettingsCard，每项就地保存。
 */
export default function CodeAuditSettingsPage() {
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [reloadToken, setReloadToken] = React.useState(0);
  const [lastOkAt, setLastOkAt] = React.useState<number | null>(null);
  const [nowTick, setNowTick] = React.useState(() => Date.now());
  React.useEffect(() => {
    const t = setInterval(() => {
      if (!document.hidden) setNowTick(Date.now());
    }, 5000);
    return () => clearInterval(t);
  }, []);
  const [backend, setBackend] = React.useState<"builtin" | "semgrep">("builtin");
  const [timeout, setTimeoutValue] = React.useState("120");
  const [image, setImage] = React.useState("");
  const [savingBackend, setSavingBackend] = React.useState(false);
  const [savingContainer, setSavingContainer] = React.useState(false);
  const [activeTab, setActiveTab] = React.useState<string>(() => {
    if (typeof window !== "undefined") {
      const h = window.location.hash.replace(/^#/, "");
      if (SETTINGS_SECTIONS.some((s) => s.id === h)) return h;
    }
    return "codeaudit-engine";
  });
  React.useEffect(() => {
    const sync = () => {
      const h = window.location.hash.replace(/^#/, "");
      if (SETTINGS_SECTIONS.some((s) => s.id === h)) setActiveTab(h);
    };
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);
  const changeTab = React.useCallback((id: string) => {
    setActiveTab(id);
    if (typeof window !== "undefined") {
      window.history.replaceState(null, "", `${window.location.pathname}#${id}`);
    }
  }, []);

  const apply = React.useCallback((s: Settings) => {
    setLoadError(null);
    setBackend(s.codeaudit_backend === "semgrep" ? "semgrep" : "builtin");
    setTimeoutValue(String(s.codeaudit_timeout_sec ?? 120));
    setImage(s.codeaudit_image ?? "");
  }, []);

  // reloadToken 是外部触发重新拉取设置的信号，必须保留为 effect 依赖。
  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadToken 是手动重载触发器，属于有意依赖
  React.useEffect(() => {
    let live = true;
    setLoading(true);
    setLoadError(null);
    api
      .settings()
      .then((s) => {
        if (!live) return;
        apply(s);
        setLastOkAt(Date.now());
      })
      .catch((e) => live && setLoadError((e as Error).message))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [apply, reloadToken]);

  const ready = !loading && !loadError;

  // 后端单独就地保存：切换即落 settings，失败回滚到服务端返回值。
  function saveBackend(next: "builtin" | "semgrep") {
    setSavingBackend(true);
    api
      .setSettings({ codeaudit_enabled: true, codeaudit_backend: next })
      .then((s) => {
        apply(s);
        toast.success(next === "semgrep" ? "默认后端已切到 Semgrep" : "默认后端已切到内置规则");
      })
      .catch((e) => {
        toast.error(`保存失败：${(e as Error).message}`);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSavingBackend(false));
  }

  // 超时 + 镜像一起保存（同属容器运行参数）。校验放在这里，避免落非法值。
  function saveContainer() {
    const secs = Number(timeout);
    if (!Number.isInteger(secs) || secs < 0 || secs > 3600) {
      toast.error("审计超时需在 0（默认 120 秒）到 3600 秒之间");
      return;
    }
    setSavingContainer(true);
    api
      .setSettings({
        codeaudit_enabled: true,
        codeaudit_timeout_sec: secs,
        codeaudit_image: image.trim(),
      })
      .then((s) => {
        apply(s);
        toast.success("容器运行参数已保存");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingContainer(false));
  }

  const readState = loadError
    ? lastOkAt
      ? `读取失败 · 显示 ${Math.max(0, Math.round((nowTick - lastOkAt) / 1000))}s 前的最近成功配置`
      : "读取失败 · 尚无成功配置"
    : loading
      ? "读取中"
      : "已读取";

  return (
    <PageShell mode="scroll">
      <PageHeader
        icon={<Settings2Icon />}
        title="审计配置"
        scope="审计作用域"
        description="扫描引擎默认参数 · 源码范围由各审计任务自带的路径决定"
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
            {readState}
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
        <div className="md:w-44 md:shrink-0">
          <SettingsTabs tabs={SETTINGS_SECTIONS} active={activeTab} onChange={changeTab} variant="vertical" />
        </div>

        {/* 右侧内容区：当前分组的卡片，单列堆叠 */}
        <div className="flex min-w-0 flex-1 flex-col">
          {activeTab === "codeaudit-engine" && (
            <SettingsSection id="codeaudit-engine" title="扫描引擎" description="后端选择" stack>
              <SettingsCard
                icon={Settings2Icon}
                title="默认扫描引擎"
                status={
                  ready
                    ? { on: backend === "semgrep", text: backend === "semgrep" ? "Semgrep" : "内置规则" }
                    : undefined
                }
                summary="审计任务可以各自指定后端；这里是没有指定时的默认值。"
                meta={
                  <span>
                    当前：
                    <span className="text-foreground/80">
                      {backend === "semgrep" ? "Semgrep（容器化）" : "内置规则（正则）"}
                    </span>
                  </span>
                }
                effective="之后发起的扫描"
                details={
                  <>
                    <p>
                      <b>是什么</b>：源码范围来自任务自带的路径，不需要在这里登记白名单。改完
                      <b>对之后发起的扫描生效</b>，已落库的候选不受影响。
                    </p>
                    <p>
                      <b>内置规则</b>：Go 进程内的正则规则，零外部依赖、毫秒级。只能匹配单行形态，
                      看不懂跨行、跨函数的数据流。
                    </p>
                    <p>
                      <b>Semgrep</b>：一次性容器里跑 AST 规则，能跨行、按语法结构匹配，误报更低。
                      规则包随二进制发布并只读挂载进容器，<b>不需要联网</b>，也不拉 Semgrep registry 的远程规则。
                    </p>
                    <p className="text-muted-foreground">两者都只是「候选生成器」：命中不等于漏洞，仍需人工复核。</p>
                  </>
                }
              >
                <div className="flex items-center justify-between gap-3">
                  <span className="text-muted-foreground shrink-0 text-[12px]">默认后端</span>
                  <Select
                    value={backend}
                    disabled={!ready || savingBackend}
                    onValueChange={(v) => {
                      const next = v === "semgrep" ? "semgrep" : "builtin";
                      setBackend(next); // optimistic
                      saveBackend(next);
                    }}
                  >
                    <SelectTrigger className="w-56 flex-none text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="builtin">内置规则（无需外部依赖）</SelectItem>
                      <SelectItem value="semgrep">Semgrep（容器化）</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </SettingsCard>
            </SettingsSection>
          )}

          {activeTab === "codeaudit-container" && (
            <SettingsSection id="codeaudit-container" title="容器与超时" description="超时 · 镜像" stack>
              <SettingsCard
                icon={ContainerIcon}
                title="扫描运行参数"
                status={ready ? { on: true, text: "已配置" } : undefined}
                summary="单次扫描超时与 Semgrep 容器镜像。内置规则后端不使用镜像字段。"
                meta={
                  <span>
                    超时：<span className="text-foreground/80 tabular-nums">{timeout || "120"} 秒</span>
                    {image.trim() && (
                      <>
                        {" "}
                        · 镜像：<span className="text-foreground/80 font-mono">{image.trim()}</span>
                      </>
                    )}
                  </span>
                }
                effective="之后发起的扫描"
                details={
                  <>
                    <p>
                      <b>超时</b>：0 表示使用默认 120 秒；Semgrep 后端走独立超时，不受这里限制。
                    </p>
                    <p>
                      <b>镜像</b>：留空使用 <code>semgrep/semgrep:latest</code>。容器以 <code>--network none</code>{" "}
                      启动、源码只读挂载，内置规则包以只读文件挂进去。 镜像需事先 <code>docker pull</code> 到本机。
                    </p>
                  </>
                }
              >
                <div className="flex flex-col gap-3">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="codeaudit-timeout" className="text-muted-foreground text-[12px]">
                      单次扫描超时（秒）
                    </Label>
                    <Input
                      id="codeaudit-timeout"
                      type="number"
                      value={timeout}
                      onChange={(e) => setTimeoutValue(e.target.value)}
                      disabled={!ready || savingContainer}
                      placeholder="120"
                      className="w-28 font-mono text-xs tabular-nums"
                    />
                    <p className="text-muted-foreground text-[12px]">0=默认 120；Semgrep 后端走独立超时。</p>
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="codeaudit-image" className="text-muted-foreground text-[12px]">
                      Semgrep 镜像
                    </Label>
                    <Input
                      id="codeaudit-image"
                      value={image}
                      onChange={(e) => setImage(e.target.value)}
                      disabled={!ready || savingContainer}
                      placeholder="semgrep/semgrep:latest"
                      className="font-mono text-xs"
                    />
                    <p className="text-muted-foreground text-[12px]">
                      留空使用默认镜像。容器无网络、源码只读挂载；镜像需事先 docker pull 到本机。
                    </p>
                  </div>
                  <div className="flex justify-end">
                    <Button size="sm" onClick={saveContainer} disabled={!ready || savingContainer}>
                      {savingContainer ? "保存中…" : "保存运行参数"}
                    </Button>
                  </div>
                </div>
              </SettingsCard>
            </SettingsSection>
          )}

          {activeTab === "codeaudit-appearance" && <AppearanceSettings platform="codeaudit" />}
        </div>
      </div>
    </PageShell>
  );
}
