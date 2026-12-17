"use client";

// 授权凭证：任务绑定的授权书（编号、授权人、范围、有效期、签名指纹）。
// 挂在任务详情——审这个任务的人一眼看到它的授权依据，不用去治理中心按 taskID 反查。

import * as React from "react";

import { FileSignature, Fingerprint, Loader2, Save, ShieldCheck } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { Authorization } from "@/lib/types";

function unixToDateInput(ts: number): string {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function dateInputToUnix(v: string): number {
  if (!v) return 0;
  const t = new Date(`${v}T00:00:00`).getTime();
  return Number.isFinite(t) ? Math.floor(t / 1000) : 0;
}

export function AuthorizationPanel({ taskId }: { taskId: string }) {
  const [auth, setAuth] = React.useState<Authorization | null>(null);
  const [statement, setStatement] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [editing, setEditing] = React.useState(false);

  const [documentRef, setDocumentRef] = React.useState("");
  const [authorizer, setAuthorizer] = React.useState("");
  const [scopeText, setScopeText] = React.useState("");
  const [scopeAssets, setScopeAssets] = React.useState("");
  const [windowStart, setWindowStart] = React.useState("");
  const [windowEnd, setWindowEnd] = React.useState("");
  const [approverSig, setApproverSig] = React.useState("");

  const apply = React.useCallback((a: Authorization | null, st?: string) => {
    setAuth(a);
    setStatement(st ?? "");
    if (a) {
      setDocumentRef(a.document_ref ?? "");
      setAuthorizer(a.authorizer ?? "");
      setScopeText(a.scope_text ?? "");
      setScopeAssets((a.scope_assets ?? []).join(", "));
      setWindowStart(unixToDateInput(a.window_start));
      setWindowEnd(unixToDateInput(a.window_end));
      setApproverSig(a.approver_sig ?? "");
    }
  }, []);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.governanceAuthorization(taskId);
      apply(r.bound ? (r.authorization ?? null) : null, r.statement);
      setEditing(!r.bound);
    } catch (e) {
      toast.error(`授权凭证加载失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, [taskId, apply]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function save() {
    if (!documentRef.trim()) {
      toast.error("授权书编号必填");
      return;
    }
    setSaving(true);
    try {
      await api.saveGovernanceAuthorization({
        task_id: taskId,
        document_ref: documentRef.trim(),
        authorizer: authorizer.trim(),
        scope_text: scopeText.trim(),
        scope_assets: scopeAssets
          .split(/[,\s]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        window_start: dateInputToUnix(windowStart),
        window_end: dateInputToUnix(windowEnd),
        approver_sig: approverSig.trim(),
      });
      toast.success("授权凭证已保存并入治理链");
      setEditing(false);
      await load();
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  if (loading) {
    return (
      <div className="text-muted-foreground flex items-center gap-2 py-4 text-xs">
        <Loader2 className="size-3.5 animate-spin" />
        加载授权凭证…
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-medium">授权状态</span>
        {auth ? (
          <Badge variant="outline" className="border-emerald-500/50 text-[12px] text-emerald-600">
            <ShieldCheck className="mr-1 size-3" />
            已绑定
          </Badge>
        ) : (
          <Badge variant="outline" className="text-muted-foreground text-[12px]">
            未绑定
          </Badge>
        )}
        {auth?.auth_hash && (
          <span className="text-muted-foreground flex items-center gap-1 font-mono text-[12px]" title={auth.auth_hash}>
            <Fingerprint className="size-3" />
            {auth.auth_hash.slice(0, 16)}…
          </span>
        )}
        <Button
          variant="ghost"
          size="sm"
          className="ml-auto h-6 px-2 text-[12px]"
          onClick={() => setEditing((v) => !v)}
        >
          {editing ? "取消编辑" : auth ? "编辑" : "填写授权"}
        </Button>
      </div>

      {statement && !editing && (
        <p className="bg-muted/40 text-muted-foreground rounded-md border px-3 py-2 text-[12px] leading-relaxed">
          {statement}
        </p>
      )}

      {editing ? (
        <div className="flex flex-col gap-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="auth-doc" className="text-[12px]">
                授权书编号 / 工单号 <span className="text-destructive">*</span>
              </Label>
              <Input
                id="auth-doc"
                value={documentRef}
                onChange={(e) => setDocumentRef(e.target.value)}
                placeholder="AUTH-2026-001"
                className="font-mono text-xs"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="auth-by" className="text-[12px]">
                授权人
              </Label>
              <Input
                id="auth-by"
                value={authorizer}
                onChange={(e) => setAuthorizer(e.target.value)}
                placeholder="张三 / 安全部"
                className="text-xs"
              />
            </div>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="auth-scope" className="text-[12px]">
              授权范围描述
            </Label>
            <textarea
              id="auth-scope"
              value={scopeText}
              onChange={(e) => setScopeText(e.target.value)}
              rows={2}
              placeholder="允许对该资产做黑盒渗透测试，禁止拒绝服务与数据破坏…"
              className="border-input bg-background focus-visible:ring-ring min-h-16 resize-y rounded-md border px-3 py-2 text-xs outline-none focus-visible:ring-1"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="auth-assets" className="text-[12px]">
              授权目标
            </Label>
            <Input
              id="auth-assets"
              value={scopeAssets}
              onChange={(e) => setScopeAssets(e.target.value)}
              placeholder="example.com, 10.0.0.0/24"
              className="font-mono text-xs"
            />
            <p className="text-muted-foreground text-[12px]">逗号或空格分隔；域名 / IP / CIDR。</p>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="auth-ws" className="text-[12px]">
                有效期起
              </Label>
              <Input
                id="auth-ws"
                type="date"
                value={windowStart}
                onChange={(e) => setWindowStart(e.target.value)}
                className="text-xs"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="auth-we" className="text-[12px]">
                有效期止
              </Label>
              <Input
                id="auth-we"
                type="date"
                value={windowEnd}
                onChange={(e) => setWindowEnd(e.target.value)}
                className="text-xs"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="auth-sig" className="text-[12px]">
                审批签名指纹
              </Label>
              <Input
                id="auth-sig"
                value={approverSig}
                onChange={(e) => setApproverSig(e.target.value)}
                placeholder="外部审批凭证哈希"
                className="font-mono text-xs"
              />
            </div>
          </div>
          <div className="flex justify-end">
            <Button size="sm" onClick={() => void save()} disabled={saving || !documentRef.trim()}>
              {saving ? <Loader2 className="mr-1 size-3.5 animate-spin" /> : <Save className="mr-1 size-3.5" />}
              保存并固化哈希
            </Button>
          </div>
        </div>
      ) : auth ? (
        <div className="grid gap-2 text-[12px] sm:grid-cols-2">
          <div className="flex flex-col gap-0.5">
            <span className="text-muted-foreground">授权书编号</span>
            <span className="font-mono">{auth.document_ref || "—"}</span>
          </div>
          <div className="flex flex-col gap-0.5">
            <span className="text-muted-foreground">授权人</span>
            <span>{auth.authorizer || "—"}</span>
          </div>
          <div className="flex flex-col gap-0.5 sm:col-span-2">
            <span className="text-muted-foreground">授权目标</span>
            <span className="font-mono">{auth.scope_assets?.length ? auth.scope_assets.join(", ") : "—"}</span>
          </div>
          <div className="flex flex-col gap-0.5 sm:col-span-2">
            <span className="text-muted-foreground">有效期</span>
            <span>
              {auth.window_start ? unixToDateInput(auth.window_start) : "不限"} →{" "}
              {auth.window_end ? unixToDateInput(auth.window_end) : "不限"}
            </span>
          </div>
          {auth.scope_text && (
            <div className="flex flex-col gap-0.5 sm:col-span-2">
              <span className="text-muted-foreground">范围描述</span>
              <span className="whitespace-pre-wrap">{auth.scope_text}</span>
            </div>
          )}
        </div>
      ) : (
        <p className="text-muted-foreground flex items-center gap-1.5 text-[12px]">
          <FileSignature className="size-3.5" />
          这个任务还没有绑定授权凭证。填写后会固化哈希并写入治理链。
        </p>
      )}
    </div>
  );
}

export default AuthorizationPanel;
