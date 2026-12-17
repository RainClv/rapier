"use client";

import { Check, ChevronRight, RotateCcw, ShieldAlert, ShieldCheck, Terminal, X } from "lucide-react";

/** 认证序列的单步状态。 */
export type AuthStepState = "idle" | "running" | "done" | "failed";

/** 认证序列展示用的步骤定义（真实请求只在 verify 一步发出）。 */
export interface AuthStepView {
  readonly label: string;
  readonly log: string;
}

export const AUTH_STEPS: readonly AuthStepView[] = [
  { label: "建立安全链路", log: "handshake :: tls1.3 / local channel" },
  { label: "校验访问凭据", log: "verify :: identity + credential" },
  { label: "签发会话令牌", log: "issue :: signed session token" },
  { label: "授权进入控制台", log: "grant :: mount secure session" },
] as const;

function StepIcon({ state }: { readonly state: AuthStepState }) {
  switch (state) {
    case "done":
      return <Check className="size-3.5" />;
    case "failed":
      return <X className="size-3.5" />;
    case "running":
      return <ChevronRight className="size-3.5" />;
    default:
      return <span className="block size-1 rounded-full bg-muted-foreground/50" />;
  }
}

/**
 * 终端式认证序列：把一次 login 请求拆成四步可视化。
 *
 * 步骤推进由父组件（login 页）编排，本组件只负责按状态渲染，
 * 不发起任何网络请求——真实凭据校验仍只有 api.login() 一处。
 */
export function AuthSequence({
  states,
  error,
  onRetry,
}: {
  readonly states: readonly AuthStepState[];
  readonly error: string;
  readonly onRetry: () => void;
}) {
  const failed = error.length > 0;
  const success = !failed && states.every((s) => s === "done");
  const doneCount = states.filter((s) => s === "done").length;
  const progress = failed
    ? (doneCount / AUTH_STEPS.length) * 100
    : success
      ? 100
      : ((doneCount + (states.includes("running") ? 0.5 : 0)) / AUTH_STEPS.length) * 100;

  /* 宽度与登录卡一致（32rem）：提交后切换到本面板时卡片不会突然变窄 */
  return (
    <div className="authx-glass authx-corners authx-authseq w-full max-w-[32rem] overflow-hidden rounded-xl">
      <div className="authx-term">
        <span className="min-w-0 flex-1 truncate">root@rapier:~# auth --login --verbose</span>
        <Terminal className="size-3 shrink-0 opacity-70" />
      </div>

      <div className="space-y-6 p-6 sm:p-7">
        <div className="text-center">
          <div
            className={`authx-authseq__emblem mx-auto mb-4 flex size-14 items-center justify-center rounded-full border ${
              success
                ? "authx-authseq__emblem--success"
                : failed
                  ? "border-destructive/40 bg-destructive/10"
                  : "border-primary/30 bg-primary/5"
            }`}
          >
            {success ? (
              <ShieldCheck className="size-7 text-tone-green" />
            ) : failed ? (
              <ShieldAlert className="size-6 text-destructive" />
            ) : (
              <Terminal className="size-6 text-primary" />
            )}
          </div>
          <h2 className={`font-semibold text-lg tracking-tight ${success ? "text-tone-green" : "text-foreground"}`}>
            {success ? "认证成功" : failed ? "认证失败" : "正在建立会话"}
          </h2>
          <p className="mt-1.5 font-mono text-[12px] text-muted-foreground/70 tracking-[0.2em]">
            {success ? "AUTHENTICATION SUCCESS" : failed ? "AUTHENTICATION FAILED" : "AUTHENTICATION IN PROGRESS"}
          </p>
        </div>

        <ol className="authx-step-list space-y-1">
          {AUTH_STEPS.map((step, index) => {
            const state = states[index] ?? "idle";
            return (
              <li
                key={step.label}
                className={`authx-step authx-step--${state}`}
                aria-current={state === "running" ? "step" : undefined}
              >
                <span className="authx-step__icon">
                  <StepIcon state={state} />
                </span>
                <span className="authx-step__index font-mono text-[12px] opacity-60">
                  {String(index + 1).padStart(2, "0")}
                </span>
                <span className="authx-step__label min-w-0 flex-1 truncate text-[13px]">{step.label}</span>
                <span className="authx-step__log hidden font-mono text-[12px] tracking-tight sm:block">{step.log}</span>
              </li>
            );
          })}
        </ol>

        <div className="space-y-2">
          <div
            className="authx-progress-track"
            role="progressbar"
            aria-valuenow={Math.round(progress)}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            <span
              className={`authx-progress-fill ${failed ? "authx-progress-fill--failed" : ""} ${success ? "authx-progress-fill--success" : ""}`}
              style={{ width: `${progress}%` }}
            />
          </div>
          <div className="flex justify-between font-mono text-[12px] text-muted-foreground/70 tracking-[0.16em]">
            <span>{failed ? "auth_failed" : "handshake"}</span>
            <span>{Math.round(progress)}%</span>
          </div>
        </div>

        {success && (
          <div className="authx-alert authx-alert--success" role="status">
            <ShieldCheck className="mt-0.5 size-3.5 shrink-0" />
            <span>
              <span className="mr-1.5 font-mono text-[12px] text-tone-green uppercase tracking-[0.14em]">auth_ok</span>
              凭据校验通过，会话已建立，正在进入控制台…
            </span>
          </div>
        )}

        {failed && (
          <div className="space-y-4">
            <div className="authx-alert" role="alert">
              <ShieldAlert className="mt-0.5 size-3.5 shrink-0" />
              <span>
                <span className="mr-1.5 font-mono text-[12px] text-destructive uppercase tracking-[0.14em]">
                  auth_failed
                </span>
                {error}
              </span>
            </div>
            <button
              type="button"
              onClick={onRetry}
              className="authx-ghost-btn flex h-10 w-full items-center justify-center gap-2 rounded-lg font-medium text-[13px]"
            >
              <RotateCcw className="size-3.5" />
              返回重新认证
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
