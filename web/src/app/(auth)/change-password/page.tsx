"use client";

import { useEffect, useMemo, useState } from "react";

import { useRouter } from "next/navigation";

import { AlertCircle, AlertTriangle, Check, Lock, ShieldCheck } from "lucide-react";

import { Button } from "@/components/ui/button";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { clearRememberedCredentials } from "@/lib/remembered-credentials.client";
import { getWorkMode, workModeDestination } from "@/lib/work-mode";

import { AuthAside, AuthAsideCompact, AuthShell } from "../_components/auth-aside";

/** 密码强度：0–4 档，供强度条与规则清单共用。 */
function passwordStrength(pw: string): { score: number; label: string } {
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
  if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) score++;
  const label = ["太弱", "偏弱", "一般", "较强", "很强"][score] ?? "太弱";
  return { score, label };
}

/**
 * 强制改密页（设计稿 A3）。
 *
 * 后端对"仍在用默认密码"的 token 拦下所有业务接口（428），前端在收到 428 时
 * 整页跳到这里；改完密码后后端会重新签发 must_change=false 的 token，
 * 前端替换旧 token 后按所选工作模式进对应工作台。
 *
 * 用户名固定为 rapier，不可修改：只有改密一项，且要求输入当前密码。
 */
export default function ChangePasswordPage() {
  const router = useRouter();
  const [oldPassword, setOldPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [username, setUsername] = useState("rapier");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [unauthorized, setUnauthorized] = useState(false);

  useEffect(() => {
    if (!auth.getToken()) {
      setUnauthorized(true);
      setChecking(false);
      return;
    }
    api
      .me()
      .then((info) => {
        setUsername(info.username);
      })
      .catch(() => {
        setUnauthorized(true);
      })
      .finally(() => setChecking(false));
  }, []);

  const strength = useMemo(() => passwordStrength(newPassword), [newPassword]);
  const hasLen = newPassword.length >= 8;
  const hasMix = /[a-z]/.test(newPassword) && /[A-Z]/.test(newPassword) && /\d/.test(newPassword);
  const hasSymbol = /[^A-Za-z0-9]/.test(newPassword);
  const matched = confirm.length > 0 && newPassword === confirm;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!oldPassword) {
      setError("请输入当前密码");
      return;
    }
    if (newPassword.length < 8) {
      setError("新密码长度至少 8 位");
      return;
    }
    if (newPassword !== confirm) {
      setError("两次输入的新密码不一致");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const res = await api.changePassword(oldPassword, newPassword);
      await clearRememberedCredentials();
      auth.setToken(res.token);
      window.location.replace(workModeDestination(getWorkMode()));
    } catch (err) {
      setError(err instanceof Error ? err.message : "修改失败");
    } finally {
      setLoading(false);
    }
  }

  if (checking) {
    return (
      <div role="status" className="text-muted-foreground flex min-h-dvh items-center justify-center">
        正在检查登录状态…
      </div>
    );
  }

  if (unauthorized) {
    return (
      <AuthShell>
        <div className="authx-stage relative z-10 flex min-h-dvh w-full flex-col items-center justify-center px-5 py-10">
          <div className="authx-glass authx-corners w-full max-w-sm rounded-2xl p-6 text-center">
            <div className="mx-auto mb-4 flex size-12 items-center justify-center rounded-full bg-tone-amber/15 text-tone-amber">
              <AlertTriangle className="size-6" />
            </div>
            <h2 className="text-xl font-semibold tracking-tight">登录状态已失效</h2>
            <p className="text-muted-foreground mt-1.5 text-sm">请重新登录后再修改凭据。</p>
            <Button className="mt-5 h-10 w-full" onClick={() => router.replace("/login")}>
              去登录
            </Button>
          </div>
        </div>
      </AuthShell>
    );
  }

  return (
    <AuthShell>
      <AuthAside />

      {/* 右侧表单区 */}
      <div className="authx-panel flex w-full min-w-0 items-center justify-center px-6 py-10 lg:w-[60%] xl:w-[62%]">
        <div className="w-full max-w-md space-y-5">
          <AuthAsideCompact />
          <div className="space-y-3 text-center">
            <div className="mx-auto flex size-12 items-center justify-center rounded-full bg-tone-amber/15 text-tone-amber">
              <AlertTriangle className="size-6" />
            </div>
            <h1 className="text-2xl font-semibold tracking-tight">修改初始密码</h1>
            <p className="text-muted-foreground text-sm">安全策略要求首次使用前设置新密码，完成后自动进入所选平台。</p>
          </div>

          <div className="authx-alert authx-alert--warn">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
            <span>检测到当前使用初始密码。为保护授权数据，请先设置仅你知晓的新密码。</span>
          </div>

          <form onSubmit={handleSubmit} className="authx-glass authx-corners space-y-5 rounded-2xl p-6">
            <div className="space-y-1.5">
              <Label htmlFor="old-password">当前密码</Label>
              <InputGroup className="authx-inputgroup">
                <InputGroupAddon>
                  <Lock className="text-muted-foreground size-4" />
                </InputGroupAddon>
                <InputGroupInput
                  id="old-password"
                  type="password"
                  value={oldPassword}
                  onChange={(e) => setOldPassword(e.target.value)}
                  placeholder="出厂默认密码或你此前设置的密码"
                  autoFocus
                  autoComplete="current-password"
                  disabled={loading}
                  className="h-10"
                />
              </InputGroup>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="new-password">新密码</Label>
              <InputGroup className="authx-inputgroup">
                <InputGroupAddon>
                  <Lock className="text-muted-foreground size-4" />
                </InputGroupAddon>
                <InputGroupInput
                  id="new-password"
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="至少 8 位"
                  autoComplete="new-password"
                  disabled={loading}
                  className="h-10"
                />
              </InputGroup>
              <div className="flex items-center gap-2 pt-1">
                <div className="flex flex-1 gap-1" aria-hidden>
                  {[0, 1, 2, 3].map((i) => (
                    <span
                      key={i}
                      className={`h-1 flex-1 rounded-full ${
                        i < strength.score ? (strength.score <= 2 ? "bg-tone-amber" : "bg-tone-green") : "bg-border"
                      }`}
                    />
                  ))}
                </div>
                <span className="text-muted-foreground text-[12px]">{strength.label}</span>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="confirm-password">确认新密码</Label>
              <InputGroup className="authx-inputgroup">
                <InputGroupAddon>
                  <Lock className="text-muted-foreground size-4" />
                </InputGroupAddon>
                <InputGroupInput
                  id="confirm-password"
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="再次输入新密码"
                  autoComplete="new-password"
                  disabled={loading}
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
            <div className="text-muted-foreground space-y-1 text-[12px]">
              <p>
                当前账号：<b className="text-foreground font-medium">{username}</b>（固定不可修改）
              </p>
              <ul className="space-y-1 pt-1">
                <li className="flex items-center gap-1.5">
                  <Check className={`size-3.5 ${hasLen ? "text-tone-green" : "text-muted-foreground/50"}`} />
                  至少 8 个字符
                </li>
                <li className="flex items-center gap-1.5">
                  <Check className={`size-3.5 ${hasMix ? "text-tone-green" : "text-muted-foreground/50"}`} />
                  包含大小写字母与数字
                </li>
                <li className="flex items-center gap-1.5">
                  <Check className={`size-3.5 ${hasSymbol ? "text-tone-green" : "text-muted-foreground/50"}`} />
                  包含符号（推荐）
                </li>
              </ul>
            </div>
            {error && (
              <div className="authx-alert" role="alert">
                <AlertCircle className="mt-0.5 size-3.5 shrink-0" />
                <span>{error}</span>
              </div>
            )}
            <Button
              type="submit"
              className="authx-cta h-11 w-full"
              disabled={loading || !oldPassword || !newPassword || !confirm}
            >
              {loading ? "保存中..." : "确认修改并进入平台"}
            </Button>
          </form>

          <div className="text-muted-foreground flex items-start gap-2 rounded-lg border p-3 text-xs leading-relaxed">
            <ShieldCheck className="mt-0.5 size-4 shrink-0" />
            <span>
              密码以 bcrypt 哈希存储，不落明文；修改后当前 token 会立即失效并重新签发，旧 token 无法继续调用业务接口。
            </span>
          </div>
        </div>
      </div>
    </AuthShell>
  );
}
