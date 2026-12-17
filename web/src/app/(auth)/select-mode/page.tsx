"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { Check, ChevronRight, Code2, Radar, ShieldCheck, Terminal } from "lucide-react";

import { RapierLogo } from "@/components/rapier-logo";
import { auth } from "@/lib/auth";
import { setLocalStorageValue } from "@/lib/local-storage.client";
import { getWorkMode, WORK_MODE_KEY, type WorkMode, workModeDestination } from "@/lib/work-mode";

import { AuthShell } from "../_components/auth-aside";

const MODE_CARDS: {
  mode: WorkMode;
  title: string;
  en: string;
  desc: string;
  tags: string[];
  icon: typeof Radar;
}[] = [
  {
    mode: "pentest",
    title: "渗透测试平台",
    en: "PENTEST",
    desc: "指挥作战闭环：任务编排、多 Agent 实时会话、资产与证据、漏洞验证与人工审批。",
    tags: ["任务", "C2", "流量取证", "审批中心"],
    icon: Radar,
  },
  {
    mode: "codeaudit",
    title: "代码审计平台",
    en: "AUDIT",
    desc: "四步审计流水线：发起审计、任务与进度、漏洞复核、报告编排。人工确认才落库。",
    tags: ["发起审计", "漏洞复核", "审计报告"],
    icon: Code2,
  },
];

/**
 * 工作模式选择（设计稿 A1）——已前置到登录之前。
 *
 * 流程：进入应用 → 先选渗透测试 / 代码审计 → 记住选择 → 去登录 → 登录后直奔所选工作台。
 * 已登录用户走到这里（例如从侧栏切换器）则直接进当前所选工作台，
 * 仍在用出厂默认密码的先去改密。
 */
export default function SelectModePage() {
  const router = useRouter();
  const [current, setCurrent] = useState<WorkMode>("pentest");

  useEffect(() => {
    setCurrent(getWorkMode());
    const token = auth.getToken();
    if (!token || !auth.isTokenUsable(token)) {
      return;
    }
    if (auth.getCurrentUser()?.mustChange) {
      router.replace("/change-password");
      return;
    }
    router.replace(workModeDestination(getWorkMode()));
  }, [router]);

  function choose(mode: WorkMode) {
    setLocalStorageValue(WORK_MODE_KEY, mode);
    const token = auth.getToken();
    if (token && auth.isTokenUsable(token) && !auth.getCurrentUser()?.mustChange) {
      router.replace(workModeDestination(mode));
    } else {
      router.replace("/login");
    }
  }

  return (
    <AuthShell>
      <div className="authx-stage relative z-10 flex min-h-dvh w-full flex-col items-center justify-center px-5 py-10">
        <div className="authx-glass authx-corners w-full max-w-3xl overflow-hidden rounded-2xl">
          <div className="authx-term">
            <span className="min-w-0 flex-1 truncate">root@rapier:~# select --workspace</span>
            <span className="flex shrink-0 items-center gap-1.5">
              <span className="bg-primary/70 size-1.5 rounded-full" />
              <span className="bg-primary/50 size-1.5 rounded-full" />
              <span className="bg-primary/30 size-1.5 rounded-full" />
            </span>
          </div>

          <div className="flex flex-col items-center px-6 pt-8 pb-6 text-center sm:px-10">
            <div className="authx-lockup" role="img" aria-label="RAPIER">
              <RapierLogo variant="mark" size={72} label="" className="authx-lockup__mark" />
              <span aria-hidden className="authx-lockup__word">
                RAPIER
              </span>
            </div>
            <h1 className="mt-4 text-[20px] font-semibold tracking-tight">进入哪个平台？</h1>
            <p className="text-muted-foreground mt-1.5 text-[13.5px] leading-relaxed">
              两个平台相互独立：主题、导航与配置各自一套。登录后可在侧栏顶部切换平台，或随时退出重新选择。
            </p>
            <span className="authx-badge mt-3">
              <Terminal className="size-3" />
              workspace selector
            </span>
          </div>

          <div className="grid gap-4 border-t px-6 py-7 sm:grid-cols-2 sm:px-10">
            {MODE_CARDS.map((card) => {
              const Icon = card.icon;
              const active = current === card.mode;
              return (
                <button
                  key={card.mode}
                  type="button"
                  onClick={() => choose(card.mode)}
                  className={`group relative flex flex-col items-start gap-3 rounded-xl border bg-background/40 p-5 text-left transition-colors ${
                    active
                      ? "border-primary/60 bg-primary/5 hover:border-primary/80"
                      : "border-primary/20 hover:border-primary/60 hover:bg-primary/5"
                  }`}
                >
                  {active && (
                    <span className="text-primary absolute top-3 right-3 font-mono text-[12px] tracking-wide">
                      当前
                    </span>
                  )}
                  <span className="bg-primary/10 text-primary flex size-11 items-center justify-center rounded-lg">
                    <Icon className="size-5" />
                  </span>
                  <span className="flex flex-col gap-0.5">
                    <span className="text-base font-semibold">{card.title}</span>
                    <span className="text-muted-foreground font-mono text-[12px] tracking-wide">{card.en}</span>
                  </span>
                  <span className="text-muted-foreground text-xs leading-relaxed">{card.desc}</span>
                  <span className="flex flex-wrap gap-1.5">
                    {card.tags.map((t) => (
                      <span
                        key={t}
                        className="text-muted-foreground rounded border px-1.5 py-0.5 text-[12px] leading-none"
                      >
                        {t}
                      </span>
                    ))}
                  </span>
                  <span className="text-primary mt-auto inline-flex items-center gap-1 text-xs font-medium opacity-70 transition-opacity group-hover:opacity-100">
                    进入{card.mode === "pentest" ? "渗透测试" : "代码审计"}平台
                    <ChevronRight className="size-3" />
                  </span>
                </button>
              );
            })}
          </div>

          <div className="text-muted-foreground flex flex-wrap items-center justify-between gap-2 border-t px-6 py-3 font-mono text-[12px] tracking-[0.12em] sm:px-10">
            <span className="inline-flex items-center gap-1.5">
              <ShieldCheck className="size-3" />
              LOCAL ISOLATED ENVIRONMENT · NO TELEMETRY
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Check className="size-3" />
              选择后进入登录确认
            </span>
          </div>
        </div>
      </div>
    </AuthShell>
  );
}
