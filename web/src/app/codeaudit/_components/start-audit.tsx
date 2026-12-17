"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import {
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  FolderSearch,
  Loader2,
  ScanSearch,
  Sparkles,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/lib/api";
import { fmtDay } from "@/lib/time";
import type { AuditTask } from "@/lib/types";
import { cn } from "@/lib/utils";

const STATUS_META: Record<string, { label: string; cls: string }> = {
  draft: { label: "未扫描", cls: "text-muted-foreground bg-muted border-border" },
  running: { label: "扫描中", cls: "text-tone-blue bg-tone-blue/10 border-tone-blue/30" },
  done: { label: "已完成", cls: "text-tone-green bg-tone-green/10 border-tone-green/30" },
  failed: { label: "失败", cls: "text-tone-red bg-tone-red/10 border-tone-red/30" },
};

// 从自然语言里抽出第一个绝对路径。设计稿的决策是"模型解析 + 用户确认"；
// 这里用确定性提取（路径正则）拿到候选，再让用户确认——同样的"发送前看清要审什么"
// 体验，但不引入模型往返，路径这种东西正则比 LLM 更准。关注点只是展示用的提示。
function extractPath(text: string): string {
  const m = text.match(/(?:^|[\s"'（(])((?:\/[^\s"'，。；;,）)]+)|(?:[A-Za-z]:\\[^\s"'，。；;,）)]+))/);
  return m ? m[1].replace(/[.,;]+$/, "") : "";
}

function inferName(text: string, path: string): string {
  const base = path.split(/[\\/]/).filter(Boolean).pop() || "源码";
  const focus = text.includes("越权") || text.includes("注入") ? " · 越权与注入审计" : " · 代码审计";
  return base + focus;
}

interface Parsed {
  path: string;
  name: string;
  backend: "builtin" | "semgrep";
  exclude: string;
  probeOk: boolean | null;
  probeMsg: string;
}

/** S1 · 发起审计：一句话说出源码目录，解析预览后建任务并自动开扫。 */
export function StartAudit() {
  const router = useRouter();
  const [input, setInput] = React.useState("");
  const [parsed, setParsed] = React.useState<Parsed | null>(null);
  const [probing, setProbing] = React.useState(false);
  const [launching, setLaunching] = React.useState(false);
  const [tasks, setTasks] = React.useState<AuditTask[]>([]);

  React.useEffect(() => {
    api
      .auditTasks()
      .then(setTasks)
      .catch(() => {});
  }, []);

  const parse = React.useCallback(async () => {
    const path = extractPath(input.trim());
    if (!path) {
      setParsed(null);
      return;
    }
    const p: Parsed = {
      path,
      name: inferName(input, path),
      backend: "builtin",
      exclude: "",
      probeOk: null,
      probeMsg: "校验中…",
    };
    setParsed(p);
    setProbing(true);
    try {
      const r = await api.probeAuditPath(path);
      setParsed((cur) =>
        cur && cur.path === path
          ? { ...cur, probeOk: r.ok, probeMsg: r.ok ? "路径可读，可作为审计范围" : (r.error ?? "路径不可用") }
          : cur,
      );
    } catch (e) {
      setParsed((cur) => (cur && cur.path === path ? { ...cur, probeOk: false, probeMsg: (e as Error).message } : cur));
    } finally {
      setProbing(false);
    }
  }, [input]);

  async function launch() {
    if (!parsed || !parsed.probeOk || launching) return;
    setLaunching(true);
    try {
      await api.createAuditTask({
        name: parsed.name.trim() || "代码审计",
        description: input.trim(),
        source_path: parsed.path,
        backend: parsed.backend,
        exclude_dirs: parsed.exclude,
      });
      toast.success("审计任务已创建，正在启动首轮扫描");
      // 建任务后跳到「任务与进度」页，深链到新任务。
      const list = await api.auditTasks();
      const newest = [...list].sort((a, b) => b.id - a.id)[0];
      router.push(newest ? `/codeaudit/tasks?task=${newest.id}` : "/codeaudit/tasks");
    } catch (e) {
      toast.error(`创建失败：${(e as Error).message}`);
    } finally {
      setLaunching(false);
    }
  }

  const recent = [...tasks].sort((a, b) => b.updated_at.localeCompare(a.updated_at)).slice(0, 5);

  return (
    <PageShell mode="scroll">
      <div className="mx-auto flex w-full max-w-4xl flex-col gap-6 py-6">
        <PageHeader
          title="发起审计"
          description="用一句话说出源码目录，系统建任务、开扫描，串起后续全流程"
          scope="审计作用域"
        />

        <div className="relative overflow-hidden rounded-2xl border border-border bg-card px-6 py-10 text-center">
          <div className="pointer-events-none absolute inset-x-0 -top-24 h-48 bg-[radial-gradient(500px_140px_at_50%_100%,var(--primary)_0%,transparent_70%)] opacity-20" />
          <div className="relative">
            <div className="mx-auto mb-3 flex size-11 items-center justify-center rounded-xl border border-primary/30 bg-primary/10 text-primary">
              <Sparkles className="size-5" />
            </div>
            <h2 className="text-lg font-semibold">你要审计哪个源码目录？</h2>
            <p className="text-muted-foreground mx-auto mt-1.5 max-w-lg text-xs">
              直接描述目标与关注点，例如「审计 /srv/repos/order-service，重点看越权和注入」
            </p>

            <div className="mx-auto mt-6 max-w-2xl rounded-xl border border-border2 bg-background/80 p-3 text-left shadow-sm">
              <textarea
                value={input}
                onChange={(e) => {
                  setInput(e.target.value);
                  setParsed(null);
                }}
                onKeyDown={(e) => {
                  if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                    e.preventDefault();
                    void parse();
                  }
                }}
                rows={3}
                placeholder="审计 /srv/repos/order-service，重点看越权和注入…"
                className="min-h-16 w-full resize-none bg-transparent px-1 text-sm outline-none placeholder:text-muted-foreground/60"
              />
              <div className="mt-2 flex items-center gap-2 border-t border-border pt-2.5">
                <span className="text-muted-foreground text-[12px]">⌘/Ctrl + Enter 解析</span>
                <div className="flex-1" />
                <Button size="sm" variant="outline" onClick={() => void parse()} disabled={!input.trim() || probing}>
                  {probing ? <Loader2 className="size-3.5 animate-spin" /> : <ScanSearch className="size-3.5" />}
                  解析预览
                </Button>
                <Button size="sm" onClick={() => void launch()} disabled={!parsed?.probeOk || launching}>
                  {launching ? <Loader2 className="size-3.5 animate-spin" /> : null}
                  开始审计 <ArrowRight className="size-3.5" />
                </Button>
              </div>
            </div>

            {parsed && (
              <div className="mx-auto mt-4 max-w-2xl rounded-xl border border-primary/30 bg-primary/5 p-4 text-left">
                <div className="mb-3 flex items-center gap-1.5 text-xs font-semibold text-primary">
                  <Sparkles className="size-3.5" /> 解析预览（可确认后再建任务）
                </div>
                <dl className="grid grid-cols-[76px_1fr] gap-x-3 gap-y-2 text-xs">
                  <dt className="text-muted-foreground">源码路径</dt>
                  <dd className="font-mono break-all">
                    {parsed.path}{" "}
                    {probing ? (
                      <span className="text-muted-foreground">校验中…</span>
                    ) : parsed.probeOk ? (
                      <span className="text-tone-green inline-flex items-center gap-1">
                        <CheckCircle2 className="size-3" />
                        {parsed.probeMsg}
                      </span>
                    ) : (
                      <span className="text-destructive inline-flex items-center gap-1">
                        <XCircle className="size-3" />
                        {parsed.probeMsg}
                      </span>
                    )}
                  </dd>
                  <dt className="text-muted-foreground">任务名称</dt>
                  <dd className="break-all">{parsed.name}</dd>
                  <dt className="text-muted-foreground">扫描后端</dt>
                  <dd>
                    <select
                      value={parsed.backend}
                      onChange={(e) => setParsed({ ...parsed, backend: e.target.value as Parsed["backend"] })}
                      className="border-border bg-background rounded border px-2 py-1 text-xs"
                    >
                      <option value="builtin">内置规则（快）</option>
                      <option value="semgrep">Semgrep（AST，需容器）</option>
                    </select>
                  </dd>
                  <dt className="text-muted-foreground">排除目录</dt>
                  <dd>
                    <input
                      value={parsed.exclude}
                      onChange={(e) => setParsed({ ...parsed, exclude: e.target.value })}
                      placeholder="data, testdata, third_party"
                      className="border-border bg-background w-full max-w-sm rounded border px-2 py-1 font-mono text-xs"
                    />
                  </dd>
                </dl>
              </div>
            )}
          </div>
        </div>

        <div className="flex flex-col gap-2">
          <div className="flex items-center gap-2">
            <FolderSearch className="text-muted-foreground size-4" />
            <h2 className="text-sm font-semibold">最近任务</h2>
            <div className="flex-1" />
            <Link
              href="/codeaudit/tasks"
              className="text-muted-foreground hover:text-foreground inline-flex items-center gap-1 text-xs"
            >
              查看全部 <ChevronRight className="size-3" />
            </Link>
          </div>
          <Card className="py-0">
            <CardContent className="px-0 py-0">
              {recent.length === 0 ? (
                <div className="text-muted-foreground py-10 text-center text-sm">
                  还没有审计任务，用上面的输入框开始第一个
                </div>
              ) : (
                <div className="divide-border divide-y">
                  {recent.map((t) => {
                    const meta = STATUS_META[t.status] ?? STATUS_META.draft;
                    return (
                      <Link
                        key={t.id}
                        href={`/codeaudit/tasks?task=${t.id}`}
                        className="hover:bg-accent/40 flex items-center gap-3 px-4 py-3"
                      >
                        <Badge variant="outline" className={cn("shrink-0 text-[12px]", meta.cls)}>
                          {meta.label}
                        </Badge>
                        <span className="min-w-0 truncate text-sm font-medium">{t.name}</span>
                        <span className="text-muted-foreground hidden min-w-0 truncate font-mono text-[12px] sm:block">
                          {t.source_path}
                        </span>
                        <div className="flex-1" />
                        <span className="text-muted-foreground shrink-0 text-[12px] tabular-nums">
                          {t.finding_count > 0 ? `${t.finding_count} 待复核 · ` : ""}
                          {fmtDay(t.updated_at)}
                        </span>
                      </Link>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </PageShell>
  );
}
