"use client";

import { useEffect, useMemo, useState } from "react";

import { useRouter } from "next/navigation";

import { AlertCircle, Check, Lock, ShieldCheck, User } from "lucide-react";

import { Button } from "@/components/ui/button";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { getWorkMode, workModeDestination } from "@/lib/work-mode";

import { AuthAside, AuthAsideCompact, AuthShell } from "../_components/auth-aside";

function passwordStrength(pw: string): number {
  let s = 0;
  if (pw.length >= 8) s++;
  if (pw.length >= 12) s++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) s++;
  if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) s++;
  return s;
}

/**
 * 首次初始化（设计稿 A4）——三步向导的凭据步。
 *
 * 正常部署下后端启动时已播种出厂默认账号，本页作为「重置为自定义凭据」的兜底入口：
 * 已初始化时自动跳登录；只有后端确认未初始化才展示设置表单。
 */
export default function SetupPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [unavailable, setUnavailable] = useState(false);
  const [initialized, setInitialized] = useState(false);

  useEffect(() => {
    api
      .authStatus()
      .then((status) => {
        setInitialized(status.initialized);
        if (status.initialized) router.replace("/login");
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "无法连接到后端服务");
        setUnavailable(true);
      })
      .finally(() => setChecking(false));
  }, [router]);

  const strength = useMemo(() => passwordStrength(password), [password]);
  const hasLen = password.length >= 8;
  const matched = confirm.length > 0 && password === confirm;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError("两次输入的密码不一致");
      return;
    }
    if (password.length < 8) {
      setError("密码长度至少 8 位");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { token } = await api.initPassword(password);
      auth.setToken(token);
      router.replace(workModeDestination(getWorkMode()));
    } catch (err) {
      setError(err instanceof Error ? err.message : "初始化失败");
    } finally {
      setLoading(false);
    }
  }

  if (checking) return null;

  return (
    <AuthShell>
      <AuthAside />

      <div className="authx-panel flex w-full min-w-0 items-center justify-center px-6 py-10 lg:w-[60%] xl:w-[62%]">
        <div className="w-full max-w-md space-y-6">
          <AuthAsideCompact />
          <div className="space-y-3 text-center">
            <div className="bg-primary/10 text-primary mx-auto flex size-12 items-center justify-center rounded-full">
              <ShieldCheck className="size-6" />
            </div>
            <h1 className="text-2xl font-semibold tracking-tight">
              {unavailable ? "无法确认初始化状态" : "初始化 RAPIER"}
            </h1>
            <p className="text-muted-foreground text-sm">
              {unavailable
                ? "后端或数据库暂时不可用。为避免覆盖实例上已有的密码，初始化入口已临时关闭——请恢复服务后重试。"
                : "首次启动向导：先为管理员账号设置登录密码（至少 8 位），完成后进入所选平台。"}
            </p>
          </div>

          {/* 三步向导：凭据 → 工作空间 → 安全基线（本页负责第 1 步） */}
          <ol
            className="text-muted-foreground flex items-center justify-center gap-2 font-mono text-[12px]"
            aria-label="初始化步骤"
          >
            <li className="text-foreground inline-flex items-center gap-1.5 font-semibold">
              <span className="bg-primary text-primary-foreground grid size-4 place-items-center rounded-full text-[10px]">
                1
              </span>
              管理员凭据
            </li>
            <li aria-hidden>›</li>
            <li className="inline-flex items-center gap-1.5">
              <span className="border-border grid size-4 place-items-center rounded-full border text-[10px]">2</span>
              工作空间
            </li>
            <li aria-hidden>›</li>
            <li className="inline-flex items-center gap-1.5">
              <span className="border-border grid size-4 place-items-center rounded-full border text-[10px]">3</span>
              安全基线
            </li>
          </ol>

          {unavailable ? (
            <div className="authx-glass authx-corners space-y-4 rounded-2xl p-6">
              {error && <p className="text-destructive text-sm">{error}</p>}
              <Button type="button" className="h-10 w-full" onClick={() => window.location.reload()}>
                重试
              </Button>
            </div>
          ) : initialized ? (
            <div className="authx-glass authx-corners space-y-4 rounded-2xl p-6">
              <p className="text-muted-foreground text-sm">该实例已初始化，请直接登录。</p>
              <Button type="button" className="h-10 w-full" onClick={() => router.replace("/login")}>
                去登录
              </Button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="authx-glass authx-corners space-y-5 rounded-2xl p-6">
              <div className="space-y-1.5">
                <Label
                  htmlFor="setup-username"
                  className="flex items-center gap-2 font-mono text-[12px] uppercase tracking-[0.16em]"
                >
                  <User className="text-muted-foreground size-4" /> 管理员账号
                </Label>
                <InputGroup className="authx-inputgroup">
                  <InputGroupInput id="setup-username" value="rapier" readOnly disabled className="h-10" />
                </InputGroup>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="password">新密码</Label>
                <InputGroup className="authx-inputgroup">
                  <InputGroupAddon>
                    <Lock className="text-muted-foreground size-4" />
                  </InputGroupAddon>
                  <InputGroupInput
                    id="password"
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="至少 8 位"
                    autoFocus
                    autoComplete="new-password"
                    className="h-10"
                  />
                </InputGroup>
                <div className="flex items-center gap-2 pt-1" aria-hidden>
                  <div className="flex flex-1 gap-1">
                    {[0, 1, 2, 3].map((i) => (
                      <span
                        key={i}
                        className={`h-1 flex-1 rounded-full ${
                          i < strength ? (strength <= 2 ? "bg-tone-amber" : "bg-tone-green") : "bg-border"
                        }`}
                      />
                    ))}
                  </div>
                  <span className="text-muted-foreground text-[12px]">
                    {["太弱", "偏弱", "一般", "较强", "很强"][strength]}
                  </span>
                </div>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="confirm">确认密码</Label>
                <InputGroup className="authx-inputgroup">
                  <InputGroupAddon>
                    <Lock className="text-muted-foreground size-4" />
                  </InputGroupAddon>
                  <InputGroupInput
                    id="confirm"
                    type="password"
                    value={confirm}
                    onChange={(e) => setConfirm(e.target.value)}
                    placeholder="再次输入密码"
                    autoComplete="new-password"
                    className="h-10"
                  />
                  {matched && (
                    <InputGroupAddon align="inline-end">
                      <span className="text-tone-green inline-flex items-center gap-1 text-[12px]">
                        <Check className="size-3" /> 一致
                      </span>
                    </InputGroupAddon>
                  )}
                </InputGroup>
              </div>
              <ul className="text-muted-foreground space-y-1 text-[12px]">
                <li className="flex items-center gap-1.5">
                  <Check className={`size-3.5 ${hasLen ? "text-tone-green" : "text-muted-foreground/50"}`} />
                  至少 8 个字符
                </li>
                <li className="flex items-center gap-1.5">
                  <Check className="text-muted-foreground/50 size-3.5" />
                  仅对已获授权的目标执行测试（初始化即声明授权边界）
                </li>
              </ul>
              {error && (
                <div className="authx-alert" role="alert">
                  <AlertCircle className="mt-0.5 size-3.5 shrink-0" />
                  <span>{error}</span>
                </div>
              )}
              <Button type="submit" className="authx-cta h-11 w-full" disabled={loading || !password || !confirm}>
                {loading ? "保存中..." : "设置密码并进入平台"}
              </Button>
            </form>
          )}
        </div>
      </div>
    </AuthShell>
  );
}
