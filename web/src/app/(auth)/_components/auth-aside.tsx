import type { ReactNode } from "react";

import { RapierLogo } from "@/components/rapier-logo";
import { APP_CONFIG } from "@/config/app-config";

import { MatrixRain } from "./matrix-rain";

/**
 * 认证区统一外壳（登录 / 初始化 / 强制改密三页共用）。
 *
 * 三页原本各自写 `<div className="flex h-dvh">`，右栏是 `bg-background`：
 * 深色主题下还算统一，浅色主题下就变成"左黑右白"。这里把深空底提到最外层，
 * 三页只换中间内容，风格自然一致。
 */
export function AuthShell({ children }: { readonly children: ReactNode }) {
  return <div className="authx-shell flex min-h-dvh w-full min-w-0">{children}</div>;
}

/**
 * 左栏：品牌 HUD。
 *
 * 层次自下而上是：深空渐变底（.authx-shell）→ 数字雨 → 同心刻度环 → 标志。
 * 数字雨压到 15% 不透明度，只做"机器在跑"的暗示，不与标志抢注意力。
 */
export function AuthAside() {
  return (
    <aside className="authx-aside hidden shrink-0 flex-col justify-between p-10 lg:flex lg:w-[40%] xl:w-[38%]">
      <div aria-hidden className="pointer-events-none absolute inset-0 overflow-hidden opacity-30">
        <MatrixRain className="block size-full" />
      </div>

      <header className="relative z-10 flex items-start justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <span className="opacity-90">
            <RapierLogo variant="mark" size={26} label="" />
          </span>
          <div className="leading-tight">
            <div className="rapier-word font-mono text-[13px] font-semibold tracking-[0.3em]">RAPIER</div>
            <div className="mt-1 font-mono text-[12px] tracking-[0.24em] text-muted-foreground/70">
              AUTONOMOUS PENTEST
            </div>
          </div>
        </div>
        <span className="authx-badge mt-0.5">L0 · ISOLATED</span>
      </header>

      <div className="relative z-10 flex flex-1 flex-col items-center justify-center">
        <div className="authx-hud size-[19rem]">
          <span className="authx-ring authx-ring--dash size-[19rem]" />
          <span className="authx-ring authx-ring--slow size-[15rem]" />
          <span className="authx-ring authx-ring--glow size-[11.5rem]" />
          <RapierLogo
            variant="wordmark"
            size={128}
            label="RAPIER"
            className="relative drop-shadow-[0_0_26px_var(--logo-blade-mid)]"
          />
        </div>
        <p className="mt-8 text-[13px] tracking-[0.22em] text-foreground/85">自主渗透测试系统</p>
        <p className="mt-2 font-mono text-[12px] tracking-[0.24em] text-muted-foreground/70">
          AUTONOMOUS PENTEST CONSOLE
        </p>
      </div>

      <footer className="relative z-10 space-y-3">
        <div className="authx-rule" />
        <div className="grid gap-1.5">
          <div className="authx-kv">
            <span className="authx-kv__k">scope</span>
            <span className="authx-kv__v">LOCAL · ISOLATED</span>
          </div>
          <div className="authx-kv">
            <span className="authx-kv__k">engine</span>
            <span className="authx-kv__v">DUAL-GRAPH</span>
          </div>
          <div className="authx-kv">
            <span className="authx-kv__k">build</span>
            <span className="authx-kv__v">{APP_CONFIG.version}</span>
          </div>
        </div>
        <div className="authx-rule" />
        <div className="flex items-center justify-between font-mono text-[12px] tracking-[0.16em] text-muted-foreground/70">
          <span className="inline-flex items-center gap-2">
            <span className="relative flex size-1.5">
              <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary/60" />
              <span className="relative inline-flex size-1.5 rounded-full bg-primary shadow-[0_0_8px_var(--primary)]" />
            </span>
            链路就绪
          </span>
          <span>SECURE CHANNEL</span>
        </div>
      </footer>
    </aside>
  );
}

/** 窄屏没有左栏，用横排标志替代。 */
export function AuthAsideCompact() {
  return (
    <div className="flex justify-center lg:hidden">
      <div className="flex items-center gap-2.5">
        <RapierLogo variant="mark" size={30} label="" />
        <div className="leading-tight">
          <div className="rapier-word font-mono text-[13px] font-semibold tracking-[0.3em]">RAPIER</div>
          <div className="mt-0.5 font-mono text-[12px] tracking-[0.24em] text-muted-foreground/70">
            AUTONOMOUS PENTEST
          </div>
        </div>
      </div>
    </div>
  );
}
