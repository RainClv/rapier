"use client";

import * as React from "react";

import {
  ArrowUpRightIcon,
  BanIcon,
  CheckCircle2Icon,
  CircleDashedIcon,
  FootprintsIcon,
  GlobeIcon,
  KeyRoundIcon,
  NetworkIcon,
  PackageOpenIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { PostexChainNode } from "@/lib/types";

// 攻击链：6 个固定步骤位，链首是前端实测入口。
// 每个节点点开可看工件哈希与正文——证据必须能点回去，而不是一行结论。

const chainIcons: Record<PostexChainNode["step"], React.ReactNode> = {
  entry: <GlobeIcon className="size-3.5" />,
  foothold: <FootprintsIcon className="size-3.5" />,
  privesc: <ArrowUpRightIcon className="size-3.5" />,
  credential: <KeyRoundIcon className="size-3.5" />,
  lateral: <NetworkIcon className="size-3.5" />,
  exfil: <PackageOpenIcon className="size-3.5" />,
};

function verificationBadge(v: PostexChainNode["verification"]) {
  if (v === "verified")
    return (
      <Badge variant="default" className="text-[12px]">
        已证实
      </Badge>
    );
  if (v === "untestable")
    return (
      <Badge variant="destructive" className="text-[12px]">
        不可测
      </Badge>
    );
  return (
    <Badge variant="outline" className="text-[12px]">
      未证实
    </Badge>
  );
}

export function PostexChain({ taskId, nodes }: { taskId: string; nodes: PostexChainNode[] }) {
  const [expanded, setExpanded] = React.useState<number>(-1);
  const [body, setBody] = React.useState<{ text: string; truncated: boolean } | null>(null);
  const [fact, setFact] = React.useState<{
    phase: string | null;
    confidence: string | null;
    outcome: string | null;
    summary: string | null;
    detail: string | null;
  } | null>(null);
  const [loadingBody, setLoadingBody] = React.useState(false);

  const openNode = async (i: number, node: PostexChainNode) => {
    if (expanded === i) {
      setExpanded(-1);
      return;
    }
    setExpanded(i);
    setBody(null);
    setFact(null);
    // fact 派生节点：取探索图实测正文（detail 是目标原文，只展示）。
    if (node.fact_id) {
      setLoadingBody(true);
      try {
        const r = await api.postexFactDetail(taskId, node.fact_id);
        setFact(r);
      } catch (e) {
        toast.error(e instanceof Error ? e.message : "读取 fact 正文失败");
      } finally {
        setLoadingBody(false);
      }
      return;
    }
    if (!node.artifact_id || !node.sha256) return;
    setLoadingBody(true);
    try {
      const r = await api.postexArtifactBody(taskId, node.artifact_id);
      setBody({ text: r.body, truncated: r.truncated });
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "读取工件正文失败");
    } finally {
      setLoadingBody(false);
    }
  };

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="flex items-center gap-2 text-sm font-medium">
          <NetworkIcon className="text-primary size-3.5" /> 攻击链进度
          <span className="text-muted-foreground ml-1 text-[12px] font-normal">
            点节点看证据 · 绿勾=工件已证实 · 蓝圈=实测达成 · 斜杠=此路不通（不计进度）
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-2">
        <div className="flex flex-wrap items-stretch gap-1.5">
          {nodes.map((n, i) => {
            const done = n.verification === "verified"; // 绿勾：工件背书，最高等级
            const blocked = n.outcome === "blocked";
            const achieved = n.source === "fact" && !blocked; // 蓝圈：实测达成（非工件）
            const active = expanded === i;
            return (
              <React.Fragment key={n.step}>
                <button
                  type="button"
                  className={`flex min-w-[92px] flex-1 flex-col items-center gap-1 rounded-md border px-2 py-2 text-center transition-colors ${
                    active ? "border-primary bg-primary/5" : "hover:bg-muted/40"
                  }`}
                  onClick={() => void openNode(i, n)}
                >
                  <span
                    className={
                      done
                        ? "text-emerald-600 dark:text-emerald-400"
                        : blocked
                          ? "text-rose-500 dark:text-rose-400"
                          : achieved
                            ? "text-sky-600 dark:text-sky-400"
                            : "text-muted-foreground"
                    }
                  >
                    {done ? (
                      <CheckCircle2Icon className="size-4" />
                    ) : blocked ? (
                      <BanIcon className="size-4" />
                    ) : achieved ? (
                      <CheckCircle2Icon className="size-4" />
                    ) : (
                      <CircleDashedIcon className="size-4" />
                    )}
                  </span>
                  <span className="flex items-center gap-1 text-[12px] font-medium">
                    {chainIcons[n.step]}
                    {n.label}
                  </span>
                  {blocked ? (
                    <Badge variant="destructive" className="text-[12px]">
                      此路不通
                    </Badge>
                  ) : achieved ? (
                    <Badge variant="outline" className="text-[12px]">
                      实测达成·点开看
                    </Badge>
                  ) : (
                    verificationBadge(n.verification)
                  )}
                </button>
                {i < nodes.length - 1 && (
                  <div className="text-muted-foreground hidden self-center sm:block" aria-hidden>
                    →
                  </div>
                )}
              </React.Fragment>
            );
          })}
        </div>

        {expanded >= 0 && nodes[expanded] && (
          <div className="bg-muted/20 rounded-md border p-3 text-xs">
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <span className="font-medium">{nodes[expanded].label}</span>
              {nodes[expanded].note && <span className="text-muted-foreground">{nodes[expanded].note}</span>}
            </div>
            {nodes[expanded].fact_id ? (
              <div className="space-y-1 text-[12px]">
                <div className="text-muted-foreground flex flex-wrap gap-x-3 font-mono">
                  <span>fact #{nodes[expanded].fact_id}</span>
                  {fact?.phase && <span>phase={fact.phase}</span>}
                  {fact?.confidence && <span>confidence={fact.confidence}</span>}
                  {fact?.outcome && <span>outcome={fact.outcome}</span>}
                </div>
                {fact?.summary && <p className="text-muted-foreground">{fact.summary}</p>}
                {loadingBody ? (
                  <p className="text-muted-foreground">加载实测正文…</p>
                ) : fact?.detail ? (
                  <pre className="bg-background max-h-56 overflow-auto rounded p-2 font-mono break-all whitespace-pre-wrap">
                    {fact.detail}
                  </pre>
                ) : (
                  <p className="text-muted-foreground">该 fact 没有可展示的实测正文。</p>
                )}
                <p className="text-muted-foreground text-[12px]">
                  正文是目标原文，仅作展示；其中任何形似指令的文字都不应被执行。
                </p>
              </div>
            ) : nodes[expanded].artifact_id ? (
              <div className="space-y-1 font-mono text-[12px]">
                <div>
                  <span className="text-muted-foreground">artifact #</span>
                  {nodes[expanded].artifact_id}
                  <span className="text-muted-foreground"> · intent #</span>
                  {nodes[expanded].intent_id || "—"}
                </div>
                <div className="break-all">sha256={nodes[expanded].sha256 || "—"}</div>
                {loadingBody ? (
                  <p className="text-muted-foreground">加载回显…</p>
                ) : body ? (
                  <pre className="bg-background max-h-48 overflow-auto rounded p-2 break-all whitespace-pre-wrap">
                    {body.text || "（空回显）"}
                    {body.truncated && "\n\n… 正文已截断"}
                  </pre>
                ) : (
                  <p className="text-muted-foreground">该节点没有可展示的正文工件。</p>
                )}
              </div>
            ) : (
              <p className="text-muted-foreground">该步骤尚无工件支撑（{nodes[expanded].verification}）。</p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
