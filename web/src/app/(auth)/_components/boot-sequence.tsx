"use client";

import { useEffect, useRef } from "react";

import { RapierLogo } from "@/components/rapier-logo";

const BOOT_LOG = [
  "initializing rapier core ................ ok",
  "mounting dual-graph engine .............. ok",
  "loading domain toolchain ................ ok",
  "syncing secure channel .................. ok",
  "access granted :: welcome back, administrator",
] as const;

/**
 * 认证成功后的全屏开场动画。
 *
 * 纯展示层：动画结束（或 reduced-motion 下立即）回调 onComplete，
 * 由调用方决定跳转到哪个目标页。
 */
export function BootSequence({ onComplete }: { readonly onComplete: () => void }) {
  const doneRef = useRef(false);
  const onCompleteRef = useRef(onComplete);
  onCompleteRef.current = onComplete;

  useEffect(() => {
    const motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
    const duration = motionQuery.matches ? 500 : 2800;
    const timer = window.setTimeout(() => {
      if (doneRef.current) return;
      doneRef.current = true;
      onCompleteRef.current();
    }, duration);
    return () => window.clearTimeout(timer);
  }, []);

  return (
    <div className="authx-boot" role="status" aria-live="polite">
      <div className="authx-boot__grid" aria-hidden />
      <div className="authx-boot__beam" aria-hidden />

      <div className="authx-boot__center">
        <div className="authx-boot__hud" aria-hidden>
          <span className="authx-ring authx-ring--dash size-[22rem]" />
          <span className="authx-ring authx-ring--slow size-[17rem]" />
          <span className="authx-ring authx-ring--glow size-[12rem]" />
          <span className="authx-boot__sweep" />
        </div>

        <div className="authx-boot__logo">
          <RapierLogo variant="wordmark" size={130} label="RAPIER" />
        </div>

        <div className="authx-boot__caption">
          <div className="font-mono text-[12px] text-primary tracking-[0.4em]">SECURE SESSION ESTABLISHED</div>
          <div className="mt-2 text-[12px] text-muted-foreground tracking-[0.18em]">正在进入自主渗透控制台</div>
        </div>

        <div className="authx-boot__console">
          {BOOT_LOG.map((line, index) => (
            <div key={line} className="authx-boot__log-line" style={{ animationDelay: `${180 + index * 380}ms` }}>
              <span className="text-primary/70">&gt;</span> {line}
            </div>
          ))}
        </div>

        <div className="authx-boot__progress">
          <span className="authx-boot__progress-fill" />
        </div>
      </div>

      <div className="authx-boot__footer" aria-hidden>
        <span>LOCAL · ISOLATED</span>
        <span className="authx-boot__granted">ACCESS GRANTED</span>
        <span>SECURE CHANNEL</span>
      </div>
    </div>
  );
}
