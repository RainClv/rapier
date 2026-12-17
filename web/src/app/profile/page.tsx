"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { ArrowLeftIcon, CheckIcon, KeyRoundIcon, LogOutIcon, ShieldCheckIcon, UserIcon } from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { APP_CONFIG } from "@/config/app-config";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { PLATFORM_LABELS } from "@/lib/preferences/platform-theme";
import { getWorkMode, workModeDestination } from "@/lib/work-mode";

/**
 * 账号与安全（两个平台共用的唯一账号页）。
 *
 * 设计取舍：
 * - 修改密码只在这里出现一次（侧栏头像菜单不再塞一个弹窗版）；
 * - 主题配置不在这里——它属于各平台自己的「外观与主题」（渗透系统配置 / 审计配置）；
 * - 平台切换不在这里——它只在侧栏顶部的工作台切换器里；
 * - 版本更新只在渗透侧系统配置里。
 */
export default function ProfilePage() {
  const router = useRouter();
  const user = useCurrentUser();
  const [authed, setAuthed] = React.useState(false);
  const [mode, setMode] = React.useState<"pentest" | "codeaudit">("pentest");

  const [oldPassword, setOldPassword] = React.useState("");
  const [newPassword, setNewPassword] = React.useState("");
  const [confirmPassword, setConfirmPassword] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    const token = auth.getToken();
    if (!token || !auth.isTokenUsable(token)) {
      auth.clearToken();
      router.replace("/login");
      return;
    }
    if (auth.getCurrentUser()?.mustChange) {
      router.replace("/change-password");
      return;
    }
    setMode(getWorkMode());
    setAuthed(true);
  }, [router]);

  function handleLogout() {
    auth.clearToken();
    window.location.href = "/login";
  }

  async function submitPassword(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    if (!oldPassword || !newPassword) {
      setError("请填写当前密码和新密码");
      return;
    }
    if (newPassword.length < 8) {
      setError("新密码长度至少 8 位");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("两次输入的新密码不一致");
      return;
    }
    setSaving(true);
    try {
      const res = await api.changePassword(oldPassword, newPassword);
      auth.setToken(res.token);
      setOldPassword("");
      setNewPassword("");
      setConfirmPassword("");
      toast.success("密码已修改");
    } catch (err) {
      setError(err instanceof Error ? err.message : "修改失败");
    } finally {
      setSaving(false);
    }
  }

  if (!authed) return null;

  const platform = PLATFORM_LABELS[mode];

  return (
    <PageShell mode="scroll">
      <PageHeader
        icon={<UserIcon />}
        title="账号与安全"
        scope="全局"
        description="两个平台共用的唯一账号页：账号信息、修改密码、退出登录。"
        actions={
          <Button asChild size="sm" variant="outline">
            <Link href={workModeDestination(mode)}>
              <ArrowLeftIcon className="size-3.5" /> 返回{platform}平台
            </Link>
          </Button>
        }
      />

      <div className="grid gap-4 lg:grid-cols-2">
        {/* 账号信息 */}
        <section className="bg-card flex flex-col gap-4 rounded-lg border p-4">
          <h2 className="text-sm font-semibold">账号信息</h2>
          <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2.5 text-sm">
            <dt className="text-muted-foreground">用户名</dt>
            <dd className="font-mono">{user.username || user.name || "—"}</dd>
            <dt className="text-muted-foreground">角色</dt>
            <dd>{user.role || "管理员"}</dd>
            <dt className="text-muted-foreground">当前平台</dt>
            <dd>{platform}</dd>
            <dt className="text-muted-foreground">版本</dt>
            <dd className="font-mono">{APP_CONFIG.version}</dd>
          </dl>
          <p className="text-muted-foreground flex items-start gap-1.5 border-t pt-3 text-xs leading-relaxed">
            <ShieldCheckIcon className="mt-0.5 size-3.5 shrink-0" />
            同一身份可进入渗透测试与代码审计两个独立平台；两个平台的主题、导航与配置互不影响，切换入口在侧栏顶部。
          </p>
        </section>

        {/* 修改密码 */}
        <section className="bg-card flex flex-col gap-4 rounded-lg border p-4">
          <div>
            <h2 className="flex items-center gap-1.5 text-sm font-semibold">
              <KeyRoundIcon className="size-4" /> 修改密码
            </h2>
            <p className="text-muted-foreground mt-1 text-xs">修改后当前会话会换成新签发的令牌，旧令牌立即失效。</p>
          </div>
          <form onSubmit={submitPassword} className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="profile-old">当前密码</Label>
              <Input
                id="profile-old"
                type="password"
                autoComplete="current-password"
                value={oldPassword}
                disabled={saving}
                onChange={(e) => setOldPassword(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="profile-new">新密码</Label>
              <Input
                id="profile-new"
                type="password"
                autoComplete="new-password"
                placeholder="至少 8 位"
                value={newPassword}
                disabled={saving}
                onChange={(e) => setNewPassword(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="profile-confirm">确认新密码</Label>
              <Input
                id="profile-confirm"
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                disabled={saving}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
              {confirmPassword && newPassword === confirmPassword ? (
                <span className="text-tone-green inline-flex items-center gap-1 text-xs">
                  <CheckIcon className="size-3" /> 一致
                </span>
              ) : null}
            </div>
            {error ? (
              <p className="text-destructive text-xs" role="alert">
                {error}
              </p>
            ) : null}
            <div className="flex justify-end">
              <Button type="submit" size="sm" disabled={saving || !oldPassword || !newPassword || !confirmPassword}>
                {saving ? "修改中…" : "确认修改"}
              </Button>
            </div>
          </form>
        </section>
      </div>

      {/* 会话 */}
      <section className="bg-card flex flex-wrap items-center justify-between gap-3 rounded-lg border p-4">
        <div>
          <h2 className="text-sm font-semibold">会话</h2>
          <p className="text-muted-foreground mt-1 text-xs">退出后需重新选择平台并登录。</p>
        </div>
        <Button size="sm" variant="destructive" onClick={handleLogout}>
          <LogOutIcon className="size-3.5" /> 退出登录
        </Button>
      </section>
    </PageShell>
  );
}
