"use client";

import { useEffect, useRef, useState } from "react";

import Link from "next/link";

import { AlertCircle, AlertTriangle, ChevronRight, Eye, EyeOff, Lock, ShieldCheck, Terminal, User } from "lucide-react";

import { RapierLogo } from "@/components/rapier-logo";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { APP_CONFIG } from "@/config/app-config";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import {
  clearRememberedCredentials,
  hasRememberedCredentials,
  readRememberedCredentials,
  saveRememberedCredentials,
} from "@/lib/remembered-credentials.client";
import { getWorkMode, workModeDestination } from "@/lib/work-mode";

import { AuthShell } from "../_components/auth-aside";
import { AuthSequence, type AuthStepState } from "../_components/auth-sequence";
import { BootSequence } from "../_components/boot-sequence";
import { MatrixRain } from "../_components/matrix-rain";

type Phase = "form" | "authenticating" | "booting";

const IDLE_STEPS: AuthStepState[] = ["idle", "idle", "idle", "idle"];

export default function LoginPage() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  // 大写锁定提示：密码框输入时探测，避免"明明密码对却登不上"的困惑。
  const [capsLock, setCapsLock] = useState(false);
  const [error, setError] = useState("");
  const [checking, setChecking] = useState(true);
  const [agreed, setAgreed] = useState(false);
  const [termsOpen, setTermsOpen] = useState(false);
  const [readToEnd, setReadToEnd] = useState(false);
  // 记住密码：勾选后下次打开本页自动回填用户名与口令（密文存本机，见 lib/remembered-credentials.client）。
  // 首帧先按记录是否存在点亮勾选，解密回填异步进行，避免输入框先空后跳。
  const [remember, setRemember] = useState(false);
  // 出厂默认凭据提示：仅当后端确认"仍在用默认密码"时才显示，
  // 用户改过密码后这段提示自动消失。
  const [defaultHint, setDefaultHint] = useState<{ username: string; password: string } | null>(null);
  // 忘记密码：本实例无自助重置接口，弹窗给出离线重置命令与联系方式，不伪造重置流程。
  const [forgotOpen, setForgotOpen] = useState(false);

  // 三阶段：表单 → 认证序列 → 开场动画。
  const [phase, setPhase] = useState<Phase>("form");
  const [stepStates, setStepStates] = useState<AuthStepState[]>(IDLE_STEPS);
  // 工作模式已在登录前选定；登录成功后直奔所选工作台，不再回跳选模式页。
  const [bootTarget, setBootTarget] = useState(() => workModeDestination(getWorkMode()));

  const termsBodyRef = useRef<HTMLDivElement>(null);
  const mountedRef = useRef(true);
  const reducedRef = useRef(false);

  // 滚动到条款底部（含无需滚动即可完整展示的情况）方可点击「同意」。
  function handleTermsScroll() {
    const el = termsBodyRef.current;
    if (!el) return;
    if (el.scrollTop + el.clientHeight >= el.scrollHeight - 8) setReadToEnd(true);
  }

  useEffect(() => {
    if (!termsOpen) return;
    // 打开时重置，并处理内容本就不足一屏、无法触发滚动的场景。
    setReadToEnd(false);
    const el = termsBodyRef.current;
    if (el && el.scrollHeight <= el.clientHeight + 8) setReadToEnd(true);
  }, [termsOpen]);

  useEffect(() => {
    mountedRef.current = true;
    reducedRef.current = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    // 已登录直接进主界面（静态导出下无 middleware 代劳这层跳转）。
    const token = auth.getToken();
    if (token && auth.isTokenUsable(token)) {
      // localStorage 可能仍有凭据但 cookie 已丢失。先同步，再发起全新请求，
      // 避免服务端守卫或路由缓存把跳转送回仍处于 checking 状态的登录页。
      auth.setToken(token);
      const user = auth.getCurrentUser();
      if (user?.mustChange) {
        window.location.replace("/change-password");
      } else {
        // 已登录：按登录前选定的模式直奔对应工作台。
        window.location.replace(workModeDestination(getWorkMode()));
      }
      return;
    }
    // 过期 / 被篡改 / 手工写入的垃圾 token：就地清掉再渲染表单。
    // 否则登录页（有 token 就跳）与主界面（401 就踢回）会互相弹球，谁都进不去。
    if (token) auth.clearToken();
    // 记住密码：有记录就直接回填，并保持勾选态（用户可随时取消）。
    // 与 authStatus 并行，谁后到都不打架——记住的用户名优先于后端默认用户名。
    if (hasRememberedCredentials()) setRemember(true);
    void readRememberedCredentials().then((saved) => {
      if (!saved || !mountedRef.current) return;
      setUsername(saved.username);
      setPassword(saved.password);
    });

    api
      .authStatus()
      .then((status) => {
        // 已有值（记住的凭据）时不覆盖。
        setUsername((current) => current || (status.username ?? ""));
        // 仍在用初始口令 → 后端会把随机生成的口令带出来，直接摆出来省掉"密码是多少"的来回。
        // 口令由后端首次启动时随机生成（源码与前端产物都不再内置常量）。
        if (status.must_change && status.initial_password) {
          setDefaultHint({ username: status.username, password: status.initial_password });
        }
      })
      .catch(() => setError("无法连接到后端服务"))
      .finally(() => setChecking(false));
  }, []);

  // 认证步骤间的节奏：reduced-motion 下压缩到极短，避免强行动画。
  function wait(ms: number) {
    return new Promise<void>((resolve) => window.setTimeout(resolve, reducedRef.current ? Math.min(ms, 110) : ms));
  }

  // 大写锁定探测：keydown / keyup 都能拿到当前修饰键状态，失焦时清掉避免残留提示。
  function probeCapsLock(e: React.KeyboardEvent<HTMLInputElement>) {
    setCapsLock(e.getModifierState ? e.getModifierState("CapsLock") : false);
  }

  // 用户一改输入就撤掉错误提示，不必等下次提交。
  function clearErrorOnEdit() {
    if (error) setError("");
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!agreed) {
      setError("请先阅读并同意《使用须知》");
      return;
    }
    setError("");
    setPhase("authenticating");
    setStepStates(["running", "idle", "idle", "idle"]);
    await wait(460);
    if (!mountedRef.current) return;

    setStepStates(["done", "running", "idle", "idle"]);
    await wait(300);
    if (!mountedRef.current) return;

    try {
      // 真实的凭据校验只有这一处请求，其余步骤均为可视化编排。
      const { token, must_change: mustChange } = await api.login(username.trim(), password);
      if (!mountedRef.current) return;

      setStepStates(["done", "done", "running", "idle"]);
      await wait(400);
      if (!mountedRef.current) return;

      auth.setToken(token);
      // 只在凭据校验通过后才落盘；取消勾选则顺手清掉旧记录，避免"取消了却还在自动填"。
      // 必须 await：紧随其后的 boot 动画会 location.replace 换掉文档，未完成的 IndexedDB
      // 写入会被直接丢弃（表现为"勾了却没记住"）。1.5s 上限兜底，防止 IDB 被阻塞时卡住登录。
      await Promise.race([
        remember ? saveRememberedCredentials({ username: username.trim(), password }) : clearRememberedCredentials(),
        new Promise<void>((resolve) => window.setTimeout(resolve, 1500)),
      ]);
      setStepStates(["done", "done", "done", "running"]);
      setBootTarget(mustChange ? "/change-password" : workModeDestination(getWorkMode()));
      await wait(280);
      if (!mountedRef.current) return;

      // 四步全绿 = 认证成功态，停留约 1s 让「认证成功」提示可读，再进开场动画。
      setStepStates(["done", "done", "done", "done"]);
      await wait(1000);
      if (!mountedRef.current) return;

      setPhase("booting");
    } catch {
      if (!mountedRef.current) return;
      setStepStates(["done", "failed", "idle", "idle"]);
      setError("用户名或密码错误");
    }
  }

  function handleRetry() {
    setError("");
    setStepStates(IDLE_STEPS);
    setPhase("form");
  }

  return (
    <AuthShell>
      {/* 全屏数字雨：整体居中布局下的背景氛围层 */}
      <div aria-hidden className="authx-rain pointer-events-none absolute inset-0">
        <MatrixRain className="block size-full" />
      </div>

      {/* 沉浸式主视觉：放大的同心旋转环 + 标志，作为整页背景 */}
      <div aria-hidden className="authx-immersive pointer-events-none absolute inset-0 overflow-hidden">
        <div className="authx-immersive__core">
          <span className="authx-ring authx-ring--dash authx-immersive__ring-a" />
          <span className="authx-ring authx-ring--slow authx-immersive__ring-b" />
          <span className="authx-ring authx-ring--glow authx-immersive__ring-c" />
          <span className="authx-immersive__ticks" />
        </div>
      </div>

      <div className="authx-stage relative z-10 flex min-h-dvh w-full flex-col items-center justify-center px-5 py-10">
        {checking ? (
          /* 会话校验首屏：卡片出现前的过渡。用「扫描弧 + 紧裁剪标志 + 进度细线」
             交代"正在做事"，避免首帧只是一个呼吸的小图标（和随后的整卡毫无承接）。 */
          <div role="status" aria-live="polite" className="authx-splash">
            <div aria-hidden className="authx-splash__orb">
              <RapierLogo variant="mark" size={96} label="" className="authx-splash__mark" />
              <span className="authx-splash__ripple" />
              <span className="authx-splash__arc" />
            </div>
            <span aria-hidden className="authx-splash__word">
              RAPIER
            </span>
            <span className="authx-splash__status">
              <Spinner className="size-3" />
              正在校验本地会话
            </span>
            <span aria-hidden className="authx-splash__track">
              <span className="authx-splash__bar" />
            </span>
            <p className="authx-splash__hint">HANDSHAKE · LOCAL</p>
          </div>
        ) : (
          <div className="flex w-full min-w-0 max-w-[32rem] flex-col items-center gap-5">
            {phase === "form" && (
              <form
                onSubmit={handleSubmit}
                className="authx-glass authx-corners authx-authcard w-full overflow-hidden rounded-2xl"
              >
                <div className="authx-term">
                  <span className="min-w-0 flex-1 truncate">root@rapier:~# auth --login</span>
                  <span className="flex shrink-0 items-center gap-1.5">
                    <span className="size-1.5 rounded-full bg-primary/70" />
                    <span className="size-1.5 rounded-full bg-primary/50" />
                    <span className="size-1.5 rounded-full bg-primary/30" />
                  </span>
                </div>

                {/* 品牌标题：logo 前置到卡内，HUD 环留在背景做特效 */}
                <div className="authx-authcard__brand flex flex-col items-center px-6 pt-6 pb-6 text-center sm:px-8">
                  {/* 标志改为「图标 + 字标」分层组合，不再用内嵌的组合图：
                      组合图自带上下留白，会把图标和 RAPIER 拉开一道空档，且发光无法单独调。
                      图标是纯装饰（字标已给出名称），整体按一张图对外朗读。 */}
                  <div className="authx-lockup" role="img" aria-label="RAPIER">
                    <RapierLogo variant="mark" size={92} label="" className="authx-lockup__mark" />
                    <span aria-hidden className="authx-lockup__word">
                      RAPIER
                    </span>
                  </div>
                  <h1 className="mt-5 font-semibold text-[20px] text-foreground tracking-tight">接入控制台</h1>
                  <p className="mt-1.5 text-[13.5px] text-muted-foreground leading-relaxed">
                    凭据在本机校验，会话令牌不出本机。
                  </p>
                  <span className="authx-badge mt-3">
                    <Terminal className="size-3" />
                    secure access gateway
                  </span>
                  <p className="text-muted-foreground mt-3 flex flex-wrap items-center justify-center gap-1.5 text-xs">
                    <span>
                      登录进入
                      <b className="text-foreground font-medium">
                        {getWorkMode() === "codeaudit" ? "代码审计平台" : "渗透测试平台"}
                      </b>
                    </span>
                    <Link href="/select-mode" className="text-primary underline-offset-4 hover:underline">
                      切换平台
                    </Link>
                  </p>
                </div>

                {/* 表单字段区 */}
                <div className="authx-authcard__fields space-y-4 border-t px-6 py-6 sm:px-8">
                  <div className="authx-field space-y-1.5">
                    <Label
                      htmlFor="username"
                      className="flex items-center gap-2 font-mono text-[12px] text-muted-foreground uppercase tracking-[0.18em]"
                    >
                      <span className="text-primary/60">01</span>
                      用户名
                    </Label>
                    <InputGroup className="authx-inputgroup h-11">
                      <InputGroupAddon>
                        <User className="size-4 text-primary/60" />
                      </InputGroupAddon>
                      <InputGroupInput
                        id="username"
                        value={username}
                        onChange={(e) => {
                          setUsername(e.target.value);
                          clearErrorOnEdit();
                        }}
                        placeholder="请输入用户名"
                        autoFocus
                        autoComplete="username"
                        disabled={phase !== "form"}
                      />
                    </InputGroup>
                  </div>

                  <div className="authx-field space-y-1.5">
                    <Label
                      htmlFor="password"
                      className="flex items-center gap-2 font-mono text-[12px] text-muted-foreground uppercase tracking-[0.18em]"
                    >
                      <span className="text-primary/60">02</span>
                      密码
                    </Label>
                    <InputGroup className="authx-inputgroup h-11">
                      <InputGroupAddon>
                        <Lock className="size-4 text-primary/60" />
                      </InputGroupAddon>
                      <InputGroupInput
                        id="password"
                        type={showPassword ? "text" : "password"}
                        value={password}
                        onChange={(e) => {
                          setPassword(e.target.value);
                          clearErrorOnEdit();
                        }}
                        onKeyDown={probeCapsLock}
                        onKeyUp={probeCapsLock}
                        onBlur={() => setCapsLock(false)}
                        placeholder="请输入密码"
                        autoComplete="current-password"
                        disabled={phase !== "form"}
                      />
                      <InputGroupAddon align="inline-end">
                        {/* 大写锁定提示放在输入框内，不挤占下方版式、不引起跳动 */}
                        {capsLock && (
                          <span
                            aria-live="polite"
                            className="rounded border border-tone-amber/45 bg-tone-amber/10 px-1 font-mono text-[9px] text-tone-amber leading-4 tracking-[0.08em]"
                          >
                            CAPS
                          </span>
                        )}
                        <button
                          type="button"
                          onClick={() => setShowPassword((v) => !v)}
                          aria-label={showPassword ? "隐藏密码" : "显示密码"}
                          className="rounded-sm text-muted-foreground/70 transition-colors hover:text-primary focus-visible:outline-none focus-visible:ring-3 focus-visible:ring-primary/40"
                        >
                          {showPassword ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                        </button>
                      </InputGroupAddon>
                    </InputGroup>
                    {/* 记住密码：勾选项应跟在密码字段下方，原先挤在「密码」标签行右侧，位置反常规。
                          整块 label 都是命中区（伪元素扩到 28px 高），避免热区只有文字本身。 */}
                    <div className="flex items-center justify-between gap-2 pt-1">
                      <div className="flex items-center gap-1.5">
                        <Checkbox
                          id="remember-password"
                          checked={remember}
                          onCheckedChange={(v) => setRemember(v === true)}
                          className="border-primary/35 data-[state=checked]:border-primary"
                        />
                        <label
                          htmlFor="remember-password"
                          className="relative cursor-pointer select-none text-muted-foreground text-xs transition-colors after:absolute after:-inset-y-1 after:inset-x-0 after:content-[''] hover:text-muted-foreground"
                        >
                          记住此设备
                        </label>
                      </div>
                      <button
                        type="button"
                        onClick={() => setForgotOpen(true)}
                        className="text-muted-foreground hover:text-primary text-xs underline-offset-4 hover:underline"
                      >
                        忘记密码
                      </button>
                    </div>
                  </div>

                  {defaultHint && (
                    <div className="authx-alert authx-alert--warn">
                      <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                      <span>
                        当前实例仍在使用出厂默认凭据：用户名 <b className="font-semibold">{defaultHint.username}</b> /
                        密码 <b className="font-semibold">{defaultHint.password}</b>。登录后系统会要求你立即修改密码。
                      </span>
                    </div>
                  )}

                  <div className="flex items-start gap-2">
                    <Checkbox
                      id="agree-terms"
                      checked={agreed}
                      onCheckedChange={(v) => setAgreed(v === true)}
                      className="mt-0.5 border-primary/35 data-[state=checked]:border-primary"
                    />
                    <Label
                      htmlFor="agree-terms"
                      className="font-normal text-[13px] text-muted-foreground leading-relaxed"
                    >
                      我已阅读并同意
                      <button
                        type="button"
                        onClick={() => setTermsOpen(true)}
                        className="mx-0.5 font-medium text-primary underline-offset-4 hover:text-primary hover:underline"
                      >
                        《使用须知》
                      </button>
                    </Label>
                  </div>

                  {error && (
                    <div className="authx-alert authx-enter" role="alert" aria-live="polite">
                      <AlertCircle className="mt-0.5 size-3.5 shrink-0" />
                      <span>
                        {/* 前缀跟着错误来源走：连不上后端不该标成 auth_failed */}
                        <span className="mr-1.5 font-mono text-[12px] text-destructive uppercase tracking-[0.14em]">
                          {error.includes("无法连接") ? "link_down" : "policy_block"}
                        </span>
                        {error}
                      </span>
                    </div>
                  )}

                  <Button
                    type="submit"
                    className="authx-cta h-11 w-full"
                    disabled={!username.trim() || !password || !agreed}
                  >
                    建立会话
                    <ChevronRight className="size-4" />
                  </Button>
                </div>

                <div className="authx-authcard__foot border-t px-6 py-3 text-center font-mono text-[12px] text-muted-foreground/70 tracking-[0.14em]">
                  {/* 390px 下这一长串会折成两行、第二行只剩 "TELEMETRY"，窄屏换短版 */}
                  <span className="sm:hidden">LOCAL ENV · NO TELEMETRY</span>
                  <span className="hidden sm:inline">LOCAL ISOLATED ENVIRONMENT · NO TELEMETRY</span>
                </div>
              </form>
            )}

            {phase === "authenticating" && <AuthSequence states={stepStates} error={error} onRetry={handleRetry} />}

            {/* 底部状态条：规格与链路状态分成两行固定层次。
                原先四项混排 flex-wrap，1440px 下「链路就绪」被挤到第二行行首，看着像排版断了。 */}
            <div className="authx-stage-foot flex w-full flex-col items-center gap-2 font-mono text-[12px] text-muted-foreground/75 tracking-[0.12em]">
              <div className="flex flex-wrap items-center justify-center gap-x-3.5 gap-y-1 tracking-[0.1em]">
                <span>scope · LOCAL/ISOLATED</span>
                {/* 390px 下三项一起折成两行、小字堆三行显碎，窄屏只留两项 */}
                <span className="hidden sm:inline">engine · DUAL-GRAPH</span>
                <span>build · {APP_CONFIG.version}</span>
              </div>
              <span className="inline-flex items-center gap-1.5 text-muted-foreground/90">
                <span className="relative flex size-1.5">
                  <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary/60" />
                  <span className="relative inline-flex size-1.5 rounded-full bg-primary shadow-[0_0_8px_var(--primary)]" />
                </span>
                链路就绪
              </span>
            </div>
          </div>
        )}
      </div>

      {phase === "booting" && <BootSequence onComplete={() => window.location.replace(bootTarget)} />}

      <Dialog open={termsOpen} onOpenChange={setTermsOpen}>
        <DialogContent className="gap-0 p-0 sm:max-w-2xl">
          <DialogHeader className="flex-row items-center gap-3 border-b px-6 py-4">
            <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <ShieldCheck className="size-5" />
            </div>
            <div className="space-y-0.5">
              <DialogTitle className="text-base">RAPIER 使用须知与免责声明</DialogTitle>
              <p className="text-muted-foreground text-xs">
                版本 v1.0 · 生效日期 2026-09-18 · 请在登录前完整阅读以下全部条款
              </p>
            </div>
          </DialogHeader>

          <div
            ref={termsBodyRef}
            onScroll={handleTermsScroll}
            className="max-h-[60vh] space-y-5 overflow-y-auto px-6 py-5 text-muted-foreground text-sm leading-relaxed"
          >
            <p className="rounded-lg border bg-muted/40 p-3 text-foreground/80">
              本《使用须知与免责声明》（以下简称"本声明"）是您与 RAPIER
              项目作者及贡献者之间就使用本软件所达成的约定。请您在使用前审慎阅读、充分理解各条款内容，特别是以粗体或色块标注的免责、责任限制及禁止性条款。
              <span className="font-medium text-foreground">
                {" "}
                一旦您下载、安装、访问或以任何方式使用本软件，即视为您已阅读、理解并同意接受本声明的全部约束。
              </span>
            </p>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted font-semibold text-muted-foreground text-xs">
                  1
                </span>
                第一条 · 定义与开源许可
              </h4>
              <p className="pl-7">
                本软件（RAPIER）是一款基于 GNU Affero General Public License
                v3.0（AGPL-3.0）发布的开源程序。您可依据该协议自由使用、复制、修改和分发本软件；但任何衍生作品（包括通过网络向第三方提供的在线服务）均须同样以
                AGPL-3.0 协议开源并向使用者公开对应的完整源代码。AGPL-3.0 完整条款以随附的 LICENSE 文件为准。
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted font-semibold text-muted-foreground text-xs">
                  2
                </span>
                第二条 · 授权使用范围
              </h4>
              <p className="pl-7">
                本软件仅供个人学习、代码研究、安全技术原理探讨，以及在您自行搭建的本地隔离环境中进行技术验证之用，适用于学习、学术研究、代码审阅等非攻击性、非破坏性用途。除本条明确许可的情形外，您不得将本软件用于任何其他目的。
              </p>
            </section>

            <section className="space-y-2">
              <h4 className="flex items-center gap-2 font-medium text-destructive">
                <span className="flex size-5 items-center justify-center rounded-md bg-destructive/10 font-semibold text-destructive text-xs">
                  3
                </span>
                <AlertTriangle className="size-4" />
                第三条 · 禁止行为
              </h4>
              <ul className="ml-7 list-decimal space-y-1.5 rounded-lg border border-destructive/20 bg-destructive/5 p-3 pl-8 text-foreground/80 marker:text-destructive/70">
                <li>
                  严禁对任何网站、线上服务、他人或第三方所有的联网系统发起扫描、探测、利用或攻击（无论是否已获得授权、是否为您自有资产）；
                </li>
                <li>严禁将本软件用于任何实际的渗透测试、攻防对抗、红蓝演练或生产环境；</li>
                <li>严禁将本软件用于非法入侵、数据窃取、勒索、拒绝服务（DoS/DDoS）或任何破坏性、犯罪性活动；</li>
                <li>严禁移除、篡改或规避本软件及其输出中的任何版权、许可或安全提示信息；</li>
                <li>严禁从事任何违反您所在国家或地区法律、法规及监管规定的行为。</li>
              </ul>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted font-semibold text-muted-foreground text-xs">
                  4
                </span>
                第四条 · 知识产权
              </h4>
              <p className="pl-7">
                本软件的著作权及相关知识产权归项目作者及贡献者所有，并在 AGPL-3.0
                协议约定的范围内向您授予相应权利。除该协议明确授予的权利外，本声明未以明示或默示方式授予您任何其他权利。
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted font-semibold text-muted-foreground text-xs">
                  5
                </span>
                第五条 · 数据与隐私
              </h4>
              <p className="pl-7">
                本软件为可自行部署的开源程序，作者不运营任何集中式服务、亦不会收集或上传您的使用数据。您在使用过程中产生、处理或接触的一切数据，均由您自行掌控并负责其合法性与安全性；因数据处理不当引发的任何后果由您自行承担。
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted font-semibold text-muted-foreground text-xs">
                  6
                </span>
                第六条 · 合规与法律责任
              </h4>
              <p className="pl-7">
                您应自行遵守所在国家或地区关于网络安全、数据安全与个人信息保护、计算机犯罪等方面的全部法律法规（在中国大陆包括但不限于《网络安全法》《数据安全法》《个人信息保护法》及相关司法解释）。
                <span className="font-medium text-foreground">
                  {" "}
                  因您违反上述法律法规或本声明约定而产生的一切法律责任与后果，均由您本人独立承担，与本软件作者及贡献者无关。
                </span>
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted font-semibold text-muted-foreground text-xs">
                  7
                </span>
                第七条 · 免责声明与责任限制
              </h4>
              <p className="pl-7">
                本软件按"现状（AS IS）"与"现有（AS
                AVAILABLE）"状态提供，不附带任何明示或默示的担保，包括但不限于对适销性、特定用途适用性、准确性及不侵权的担保。在适用法律允许的最大范围内，本软件作者及贡献者不对因使用或无法使用本软件（无论使用方式是否得当）而导致的任何直接、间接、偶然、特殊或后果性损失承担责任，包括但不限于数据丢失、系统损坏、业务中断、利润损失或法律纠纷。
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted font-semibold text-muted-foreground text-xs">
                  8
                </span>
                第八条 · 条款变更与最终解释
              </h4>
              <p className="pl-7">
                作者有权根据法律法规或项目发展需要不时更新本声明，更新后的版本将随项目发布并自公布之日起生效；您继续使用本软件即视为接受修订后的条款。在法律允许的范围内，本声明的最终解释权归项目作者所有。若本声明任一条款被认定为无效，不影响其余条款的效力。
              </p>
            </section>
          </div>

          <DialogFooter className="mx-0 mb-0 flex-col items-stretch gap-2 rounded-b-xl px-6 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-muted-foreground text-xs">
              {readToEnd ? "您已浏览全部条款" : "请将条款滚动至底部后再确认"}
            </p>
            <DialogClose asChild>
              <Button
                type="button"
                disabled={!readToEnd}
                onClick={() => {
                  setAgreed(true);
                  setError("");
                }}
              >
                我已阅读并同意全部条款
              </Button>
            </DialogClose>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={forgotOpen} onOpenChange={setForgotOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>忘记密码</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            <p className="text-muted-foreground">
              本实例未开启自助重置。请在服务器上以管理员身份运行重置脚本，生成新的初始密码后再登录：
            </p>
            <pre className="bg-muted overflow-x-auto rounded-md p-2.5 font-mono text-xs">
              ./scripts/reset-password.sh
            </pre>
            <p className="text-muted-foreground">
              重置后首次登录会强制要求修改密码。若为多租户部署，请联系实例管理员。
            </p>
          </div>
          <DialogFooter>
            <DialogClose asChild>
              <Button variant="outline" size="sm">
                知道了
              </Button>
            </DialogClose>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </AuthShell>
  );
}
