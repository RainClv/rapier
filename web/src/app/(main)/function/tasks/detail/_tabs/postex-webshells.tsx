"use client";

import * as React from "react";

import { ExternalLinkIcon, PencilIcon, PlusIcon, TerminalIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import { fmtStampSec } from "@/lib/time";
import type { PostexWebshell } from "@/lib/types";

// Webshell 管理：命令执行入口的登记簿（手工录入 + agent 自动登记双通道）。
// 平台只登记 URL/路径/类型/口令引用与状态，不发包、不存载荷、不存真实口令。
// 口令字段只接受引用（如 env:RAPIER_TEST_PWD）或备注，前端明确提示。

const stateLabel: Record<string, string> = {
  active: "可用",
  dead: "失联",
  cleaned: "已清理",
  unknown: "未知",
};
const stateVariant: Record<string, "default" | "secondary" | "destructive" | "outline"> = {
  active: "default",
  dead: "outline",
  cleaned: "secondary",
  unknown: "secondary",
};
const typeLabel: Record<string, string> = { eval: "eval 型", system: "system 型", unknown: "未知" };

function fmtTime(iso: string | null): string {
  if (!iso) return "—";
  return fmtStampSec(iso);
}

type FormState = { url: string; path: string; shell_type: string; password_ref: string; state: string; note: string };
const emptyForm: FormState = { url: "", path: "", shell_type: "system", password_ref: "", state: "active", note: "" };

export function PostexWebshells({ taskId }: { taskId: string }) {
  const [items, setItems] = React.useState<PostexWebshell[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<PostexWebshell | null>(null);
  const [form, setForm] = React.useState<FormState>(emptyForm);
  const [saving, setSaving] = React.useState(false);
  const [pendingDelete, setPendingDelete] = React.useState<PostexWebshell | null>(null);

  const load = React.useCallback(async () => {
    try {
      const r = await api.postexWebshells(taskId);
      setItems(r.items ?? []);
    } catch {
      /* keep last good data */
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
    const timer = setInterval(() => {
      if (!document.hidden) void load();
    }, 10000);
    return () => clearInterval(timer);
  }, [load]);

  const openCreate = () => {
    setEditing(null);
    setForm(emptyForm);
    setDialogOpen(true);
  };
  const openEdit = (w: PostexWebshell) => {
    setEditing(w);
    setForm({
      url: w.url,
      path: w.path,
      shell_type: w.shell_type,
      password_ref: w.password_ref,
      state: w.state,
      note: w.note,
    });
    setDialogOpen(true);
  };

  const save = async () => {
    if (!form.url.trim()) {
      toast.error("URL 必填");
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.postexWebshellUpdate(taskId, editing.id, form);
        toast.success("webshell 已更新");
      } else {
        await api.postexWebshellCreate(taskId, form);
        toast.success("webshell 已登记");
      }
      setDialogOpen(false);
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "保存失败");
    } finally {
      setSaving(false);
    }
  };

  const changeState = async (w: PostexWebshell, state: string) => {
    try {
      await api.postexWebshellState(taskId, w.id, state);
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "状态更新失败");
    }
  };

  const remove = async () => {
    if (!pendingDelete) return;
    try {
      await api.postexWebshellDelete(taskId, pendingDelete.id);
      toast.success("已删除登记（未在目标机删文件）");
      setPendingDelete(null);
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "删除失败");
    }
  };

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <TerminalIcon className="size-4" /> Webshell 管理
            </CardTitle>
            <CardDescription className="text-xs">
              命令执行入口登记簿（手工 + agent 双通道）。只登记 URL/口令引用/状态，不发包、不存载荷与真实口令。
            </CardDescription>
          </div>
          <Button size="sm" onClick={openCreate}>
            <PlusIcon className="mr-1 size-3.5" /> 登记
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        {loading ? (
          <p className="text-muted-foreground py-4 text-center text-sm">加载 webshell…</p>
        ) : items.length === 0 ? (
          <p className="text-muted-foreground py-4 text-center text-sm">
            暂无登记的 webshell。拿到执行入口后手工登记，或由 worker 用 postex_webshell_register 自动登记。
          </p>
        ) : (
          <div className="space-y-2">
            {items.map((w) => (
              <div key={w.id} className="rounded-md border px-3 py-1.5 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={stateVariant[w.state] ?? "secondary"} className="shrink-0 text-[12px]">
                    {stateLabel[w.state] ?? w.state}
                  </Badge>
                  <Badge variant="outline" className="shrink-0 text-[12px]">
                    {typeLabel[w.shell_type] ?? w.shell_type}
                  </Badge>
                  <a
                    href={w.url}
                    target="_blank"
                    rel="noreferrer"
                    className="text-primary flex min-w-0 flex-1 items-center gap-1 truncate font-mono text-[12px] hover:underline"
                    title={w.url}
                  >
                    <span className="truncate">{w.url}</span>
                    <ExternalLinkIcon className="size-3 shrink-0" />
                  </a>
                  <div className="flex shrink-0 items-center gap-0.5">
                    <Select value={w.state} onValueChange={(v) => void changeState(w, v)}>
                      <SelectTrigger className="h-6 w-20 text-[12px]" aria-label="改状态">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {Object.entries(stateLabel).map(([k, v]) => (
                          <SelectItem key={k} value={k} className="text-[12px]">
                            {v}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Button variant="ghost" size="icon" className="size-6" title="编辑" onClick={() => openEdit(w)}>
                      <PencilIcon className="size-3" />
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="text-destructive size-6"
                      title="删除登记"
                      onClick={() => setPendingDelete(w)}
                    >
                      <Trash2Icon className="size-3" />
                    </Button>
                  </div>
                </div>
                <div className="text-muted-foreground mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 truncate font-mono text-[12px]">
                  {w.path && (
                    <span title={w.path} className="max-w-[220px] truncate">
                      {w.path}
                    </span>
                  )}
                  {w.password_ref && (
                    <span title={w.password_ref} className="max-w-[140px] truncate">
                      🔑 {w.password_ref}
                    </span>
                  )}
                  {w.source_intent_id != null && <span>#{w.source_intent_id}</span>}
                  <span>{fmtTime(w.last_verified_at)}</span>
                  {w.note && (
                    <span title={w.note} className="text-muted-foreground/70 min-w-0 flex-1 truncate">
                      · {w.note}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </CardContent>

      {/* 新增/编辑对话框 */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{editing ? "编辑 webshell" : "登记 webshell"}</DialogTitle>
            <DialogDescription>
              只登记执行入口的引用信息。口令栏请填引用（如 env:RAPIER_TEST_PWD）或备注，不要填真实口令。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1">
              <Label htmlFor="ws-url">访问 URL（必填，含参数占位）</Label>
              <Input
                id="ws-url"
                value={form.url}
                onChange={(e) => setForm({ ...form, url: e.target.value })}
                placeholder="http://host/shell.php?c="
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="ws-path">目标机路径</Label>
              <Input
                id="ws-path"
                value={form.path}
                onChange={(e) => setForm({ ...form, path: e.target.value })}
                placeholder="C:/phpStudy/WWW/shell.php"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label htmlFor="ws-type">类型</Label>
                <Select value={form.shell_type} onValueChange={(v) => setForm({ ...form, shell_type: v })}>
                  <SelectTrigger id="ws-type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="system">system 型</SelectItem>
                    <SelectItem value="eval">eval 型</SelectItem>
                    <SelectItem value="unknown">未知</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="ws-state">状态</Label>
                <Select value={form.state} onValueChange={(v) => setForm({ ...form, state: v })}>
                  <SelectTrigger id="ws-state">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(stateLabel).map(([k, v]) => (
                      <SelectItem key={k} value={k}>
                        {v}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-1">
              <Label htmlFor="ws-pwd">口令引用 / 备注（非真实口令）</Label>
              <Input
                id="ws-pwd"
                value={form.password_ref}
                onChange={(e) => setForm({ ...form, password_ref: e.target.value })}
                placeholder="env:RAPIER_TEST_PWD"
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="ws-note">备注</Label>
              <Input
                id="ws-note"
                value={form.note}
                onChange={(e) => setForm({ ...form, note: e.target.value })}
                placeholder="运行身份、稳定性、如何验证…"
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setDialogOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void save()} disabled={saving}>
              {saving ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 删除二次确认 */}
      <AlertDialog open={!!pendingDelete} onOpenChange={(o) => !o && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除 webshell 登记？</AlertDialogTitle>
            <AlertDialogDescription>
              只删除平台账本中的这条登记，不会在目标机删除任何文件。实际清理需人工完成。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void remove()}>删除登记</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
