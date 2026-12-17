"use client";

import * as React from "react";

import { Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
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
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { AuditCandidate, AuditCandidateInput } from "@/lib/types";

/**
 * 候选新增/编辑弹窗。字段对齐 db.AuditCandidate：位置、规则、严重度、CWE、
 * 代码片段与处置状态。编辑时 fingerprint 不可改（它是去重键）。
 */
export function CandidateEditor({
  open,
  onOpenChange,
  taskId,
  initial,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  taskId: number;
  initial: AuditCandidate | null;
  onSaved: () => void;
}) {
  const [title, setTitle] = React.useState("");
  const [file, setFile] = React.useState("");
  const [line, setLine] = React.useState("1");
  const [severity, setSeverity] = React.useState("medium");
  const [ruleId, setRuleId] = React.useState("manual");
  const [cwe, setCwe] = React.useState("");
  const [symbol, setSymbol] = React.useState("");
  const [snippet, setSnippet] = React.useState("");
  const [status, setStatus] = React.useState("open");
  const [note, setNote] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setTitle(initial?.title ?? "");
    setFile(initial?.file ?? "");
    setLine(String(initial?.line ?? 1));
    setSeverity(initial?.severity ?? "medium");
    setRuleId(initial?.rule_id ?? "manual");
    setCwe(initial?.cwe ?? "");
    setSymbol(initial?.symbol ?? "");
    setSnippet(initial?.snippet ?? "");
    setStatus(initial?.status ?? "open");
    setNote(initial?.note ?? "");
  }, [open, initial]);

  async function submit() {
    if (!file.trim() || saving) return;
    const payload: AuditCandidateInput = {
      title: title.trim(),
      file: file.trim(),
      line: Math.max(0, Number(line) || 0),
      severity,
      rule_id: ruleId.trim() || "manual",
      cwe: cwe.trim(),
      symbol: symbol.trim(),
      snippet,
      status,
      note: note.trim(),
    };
    setSaving(true);
    try {
      if (initial) {
        await api.updateAuditCandidate(taskId, initial.id, payload);
        toast.success("候选已更新");
      } else {
        await api.createAuditCandidate(taskId, payload);
        toast.success("候选已新增");
      }
      onOpenChange(false);
      onSaved();
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>{initial ? "编辑候选" : "新增候选"}</DialogTitle>
          <DialogDescription>扫描规则未覆盖、但复核中发现的问题可手工登记。位置必填，其余按需填写。</DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="cand-title" className="text-xs">
              标题
            </Label>
            <Input
              id="cand-title"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="例如：用户 ID 未校验导致越权"
              className="text-sm"
            />
          </div>
          <div className="grid grid-cols-[1fr_6rem] gap-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cand-file" className="text-xs">
                文件路径 *
              </Label>
              <Input
                id="cand-file"
                value={file}
                onChange={(e) => setFile(e.target.value)}
                placeholder="src/handler/order.go"
                className="font-mono text-xs"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cand-line" className="text-xs">
                行号
              </Label>
              <Input
                id="cand-line"
                type="number"
                min={0}
                value={line}
                onChange={(e) => setLine(e.target.value)}
                className="font-mono text-xs tabular-nums"
              />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cand-sev" className="text-xs">
                严重度
              </Label>
              <Select value={severity} onValueChange={setSeverity}>
                <SelectTrigger id="cand-sev" className="text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="critical">严重</SelectItem>
                  <SelectItem value="high">高危</SelectItem>
                  <SelectItem value="medium">中危</SelectItem>
                  <SelectItem value="low">低危</SelectItem>
                  <SelectItem value="info">提示</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cand-status" className="text-xs">
                处置状态
              </Label>
              <Select value={status} onValueChange={setStatus}>
                <SelectTrigger id="cand-status" className="text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="open">待复核</SelectItem>
                  <SelectItem value="confirmed">已确认</SelectItem>
                  <SelectItem value="false_positive">误报</SelectItem>
                  <SelectItem value="fixed">已修复</SelectItem>
                  <SelectItem value="ignored">已忽略</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cand-rule" className="text-xs">
                规则 ID
              </Label>
              <Input
                id="cand-rule"
                value={ruleId}
                onChange={(e) => setRuleId(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cand-cwe" className="text-xs">
                CWE
              </Label>
              <Input
                id="cand-cwe"
                value={cwe}
                onChange={(e) => setCwe(e.target.value)}
                placeholder="CWE-862"
                className="font-mono text-xs"
              />
            </div>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="cand-symbol" className="text-xs">
              符号（可选）
            </Label>
            <Input
              id="cand-symbol"
              value={symbol}
              onChange={(e) => setSymbol(e.target.value)}
              className="font-mono text-xs"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="cand-snippet" className="text-xs">
              代码片段
            </Label>
            <Textarea
              id="cand-snippet"
              value={snippet}
              onChange={(e) => setSnippet(e.target.value)}
              rows={4}
              className="font-mono text-xs"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="cand-note" className="text-xs">
              判定备注
            </Label>
            <Textarea
              id="cand-note"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              rows={2}
              placeholder="复核依据、真假判断…"
              className="text-xs"
            />
          </div>
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={saving}>
            取消
          </Button>
          <Button onClick={() => void submit()} disabled={saving || !file.trim()}>
            {saving && <Loader2Icon className="size-3.5 animate-spin" />}
            {initial ? "保存" : "新增"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
