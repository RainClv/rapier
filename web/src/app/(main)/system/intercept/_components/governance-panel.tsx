"use client";

// 治理中心：审计视角的可验证事件链。验链状态常驻横幅，默认落在事件流。
// 自治档位不在这里——它作用于拦截裁决，入口在「拦截规则 → 自治档位」。
// 所有数据只读（除"拍基线"），写治理链由各业务操作自动完成。
// 原独立页 /system/governance 已并入本页签；此组件由拦截页承载。

import * as React from "react";

import { ActivityIcon, AlertTriangleIcon, CheckCircle2Icon, GitBranchIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { GovernanceEvent, GovernanceVerify } from "@/lib/types";

const KIND_LABEL: Record<string, string> = {
  "config.changed": "配置变更",
  "config.baseline": "配置基线",
  "rule.created": "规则创建",
  "rule.updated": "规则修改",
  "rule.deleted": "规则删除",
  "rule.toggled": "规则启停",
  "baseline.captured": "规则基线",
  "approval.decided": "审批决策",
  "window.set": "授权窗口",
  "verdict.recorded": "结论记录",
  "run.started": "运行开始",
  "run.ended": "运行结束",
};

function statusBadge(ok: boolean, labelOk: string, labelBad: string) {
  return ok ? (
    <Badge variant="outline" className="border-emerald-500/50 text-[12px] text-emerald-600">
      <CheckCircle2Icon className="mr-1 size-3" />
      {labelOk}
    </Badge>
  ) : (
    <Badge variant="destructive" className="text-[12px]">
      <AlertTriangleIcon className="mr-1 size-3" />
      {labelBad}
    </Badge>
  );
}

function EventStream({ events, onCausality }: { events: GovernanceEvent[]; onCausality: (id: number) => void }) {
  return (
    <div className="max-h-[560px] overflow-auto rounded-md border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="w-16">#</TableHead>
            <TableHead className="w-36">时间</TableHead>
            <TableHead className="w-24">类别</TableHead>
            <TableHead className="w-24">动作</TableHead>
            <TableHead>对象</TableHead>
            <TableHead className="w-24">操作者</TableHead>
            <TableHead className="w-16">因果</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {events.length === 0 ? (
            <TableRow>
              <TableCell colSpan={7} className="text-muted-foreground text-center text-xs">
                暂无治理事件。配置变更、规则操作、审批决策会自动入链。
              </TableCell>
            </TableRow>
          ) : (
            events.map((e) => (
              <TableRow key={e.id}>
                <TableCell className="text-muted-foreground font-mono text-[12px]">{e.id}</TableCell>
                <TableCell className="text-muted-foreground font-mono text-[12px]">
                  {new Date(e.ts).toLocaleString("zh-CN", { hour12: false })}
                </TableCell>
                <TableCell className="text-[12px]">{e.scope}</TableCell>
                <TableCell className="text-[12px]">{KIND_LABEL[e.kind] || e.kind}</TableCell>
                <TableCell className="font-mono text-[12px]">
                  {e.ref}
                  <span className="text-muted-foreground ml-2">{e.detail}</span>
                </TableCell>
                <TableCell className="text-[12px]">{e.actor}</TableCell>
                <TableCell>
                  {e.caused_by > 0 ? (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-6 px-1 text-[12px]"
                      onClick={() => onCausality(e.id)}
                    >
                      追溯
                    </Button>
                  ) : (
                    <span className="text-muted-foreground text-[12px]">—</span>
                  )}
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>
    </div>
  );
}

export function GovernancePanel() {
  const [verify, setVerify] = React.useState<GovernanceVerify | null>(null);
  const [sig, setSig] = React.useState<{ hmac_enabled: boolean } | null>(null);
  const [events, setEvents] = React.useState<GovernanceEvent[]>([]);
  const [chain, setChain] = React.useState<{ anchor: GovernanceEvent; downstream: GovernanceEvent[] } | null>(null);

  const load = React.useCallback(async () => {
    try {
      const [v, ev, s] = await Promise.all([
        api.governanceVerify(),
        api.governanceEvents(200),
        api.governanceSignatureStatus().catch(() => null),
      ]);
      setVerify(v);
      setEvents(ev.items);
      setSig(s);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "加载治理数据失败");
    }
  }, []);
  React.useEffect(() => {
    void load();
  }, [load]);

  async function showCausality(id: number) {
    try {
      setChain(await api.governanceCausality(id));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "追溯失败");
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div>
        <h2 className="flex items-center gap-2 text-base font-semibold">治理中心</h2>
        <p className="text-muted-foreground text-xs">出事时的唯一证据：谁在何时改了什么，哈希链可验、不可静默篡改</p>
      </div>

      {/* 常驻验链横幅：链的完整性是这一页最该被一眼看到的信息，不该藏在某个 tab 里。 */}
      <div
        className={
          verify === null
            ? "text-muted-foreground flex items-center gap-2 rounded-md border px-3 py-2 text-xs"
            : verify.chain_ok
              ? "flex flex-wrap items-center gap-2 rounded-md border border-emerald-500/40 bg-emerald-500/5 px-3 py-2 text-xs"
              : "flex flex-wrap items-center gap-2 rounded-md border border-rose-500/50 bg-rose-500/10 px-3 py-2 text-xs text-rose-600"
        }
      >
        {verify === null ? (
          <>
            <RefreshCwIcon className="size-3.5 animate-spin" />
            正在校验治理链…
          </>
        ) : verify.chain_ok ? (
          <>
            <CheckCircle2Icon className="size-3.5 text-emerald-600" />
            <span className="font-medium text-emerald-600">治理链完整</span>
            <span className="text-muted-foreground">
              {verify.total} 条事件 · {sig?.hmac_enabled ? "HMAC 已启用" : "HMAC 未启用"}
            </span>
            {verify.drift_count > 0 && <span className="text-rose-600">· {verify.drift_count} 项配置偏离</span>}
          </>
        ) : (
          <>
            <AlertTriangleIcon className="size-3.5" />
            <span className="font-medium">治理链已断裂 · 断点 #{verify.broken_at}</span>
            <span className="opacity-80">历史记录可能被改动，请立即核对</span>
          </>
        )}
        <Button variant="ghost" size="sm" className="ml-auto h-6" onClick={() => void load()}>
          <RefreshCwIcon className="size-3" />
          重新校验
        </Button>
      </div>
      <div className="flex flex-col gap-3">
        <EventStream events={events} onCausality={(id) => void showCausality(id)} />
        {chain && (
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-sm">
                <GitBranchIcon className="size-4" />
                因果追溯 · 事件 #{chain.anchor.id}
                <Button variant="ghost" size="sm" className="ml-auto h-6" onClick={() => setChain(null)}>
                  关闭
                </Button>
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-1 text-xs">
              <p>
                锚点：{KIND_LABEL[chain.anchor.kind] || chain.anchor.kind} · {chain.anchor.ref} · {chain.anchor.actor}
              </p>
              <p className="font-medium">受其影响的下游事件（{chain.downstream.length}）：</p>
              {chain.downstream.length === 0 ? (
                <p className="text-muted-foreground">无</p>
              ) : (
                chain.downstream.map((d) => (
                  <p key={d.id} className="text-muted-foreground font-mono text-[12px]">
                    #{d.id} {KIND_LABEL[d.kind] || d.kind} · {d.ref} · {d.detail}
                  </p>
                ))
              )}
            </CardContent>
          </Card>
        )}
      </div>
      <p className="text-muted-foreground flex items-center gap-1 text-[12px]">
        <ActivityIcon className="size-3" />
        治理链为 append-only 哈希链；配置值不绕过 UI 修改即可保持零漂移。
      </p>
    </div>
  );
}
