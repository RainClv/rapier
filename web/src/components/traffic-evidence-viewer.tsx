"use client";

import * as React from "react";

import { toPng } from "html-to-image";
import { CameraIcon } from "lucide-react";
import { toast } from "sonner";

import { HttpCodeBlock } from "@/components/http-code-block";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import type { FindingTrafficDetail, TrafficDetail } from "@/lib/types";

export function TrafficEvidenceViewer({
  findingId,
  bindingId,
  contextTask,
  reproStep,
  onSaved,
  onClose,
}: {
  findingId: string;
  bindingId: string | null;
  contextTask?: string;
  /** 从复现步骤的截图位跳进来时传入步骤号：存档会落到该步骤，而不是绑定级存档。 */
  reproStep?: number;
  onSaved?: () => void;
  onClose: () => void;
}) {
  const [detail, setDetail] = React.useState<FindingTrafficDetail | null>(null);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const captureRef = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (!bindingId) return;
    let active = true;
    setDetail(null);
    setError("");
    api
      .findingTrafficDetail(findingId, bindingId, contextTask)
      .then((d) => {
        if (active) setDetail(d);
      })
      .catch((e: Error) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [findingId, bindingId, contextTask]);

  async function more(side: "request" | "response") {
    if (!detail || !bindingId) return;
    setBusy(true);
    try {
      const next = await api.findingTrafficBody(findingId, bindingId, side, detail[side].next_offset, contextTask);
      setDetail((current) =>
        current?.binding.id === bindingId
          ? { ...current, [side]: { ...next, content: current[side].content + next.content } }
          : current,
      );
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function shotButtonLabel() {
    if (saving) return "存档中…";
    return reproStep ? `截图存入步骤 S${reproStep}` : "截图存档";
  }

  // captureShot 把当前报文 pane 用真实 UI 渲染成 PNG 并存档，报告导出时优先嵌入。
  // 从复现步骤的截图位进来时（reproStep 有值），同一张图直接填进该步骤的截图位。
  async function captureShot() {
    if (!captureRef.current || !bindingId) return;
    setSaving(true);
    try {
      // 背景取当前主题下 captureRef 的实际背景色，深色/浅色主题都能截出一致画面；
      // 不再写死白底，避免深色主题下自动追加一张白色画布。
      const backgroundColor = getComputedStyle(captureRef.current).backgroundColor;
      const dataUrl = await toPng(captureRef.current, { pixelRatio: 2, backgroundColor });
      const blob = await (await fetch(dataUrl)).blob();
      if (reproStep) {
        await api.saveFindingReproductionShot(findingId, reproStep, blob, contextTask);
        toast.success(`截图已填入步骤 S${reproStep}，导出报告将使用这张图`);
      } else {
        await api.saveFindingTrafficShot(findingId, bindingId, blob, contextTask);
        toast.success("截图已存档，导出报告时将嵌入此页面");
      }
      onSaved?.();
    } catch (e) {
      toast.error((e as Error).message ?? "截图失败");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog
      open={bindingId !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-[min(1400px,92vw)]">
        {detail && (
          <div className="absolute top-4 right-12 z-10">
            <Button variant="outline" size="sm" onClick={() => void captureShot()} disabled={saving}>
              <CameraIcon />
              {shotButtonLabel()}
            </Button>
          </div>
        )}
        {/* ID 标题只是弹窗内的定位信息，不进截屏（captureRef 从 URL 行开始）。 */}
        <DialogHeader>
          <DialogTitle>流量证据 #{bindingId}</DialogTitle>
        </DialogHeader>
        <div ref={captureRef} className="bg-background">
          <p className="mb-4 break-all text-sm text-muted-foreground">
            {detail?.binding.snapshot.url ?? "查看绑定时保存的请求与响应"}
          </p>
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : detail ? (
            // 横版：宽屏下请求 / 响应左右并列，窄屏自动堆叠。
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {(["request", "response"] as const).map((side) => (
                <section
                  key={side}
                  className={
                    side === "response"
                      ? "flex min-w-0 flex-col gap-2 lg:border-border lg:border-l lg:pl-4"
                      : "flex min-w-0 flex-col gap-2"
                  }
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-sm">
                      {side === "request" ? "请求 Request" : "响应 Response"}
                      <span className="ml-2 font-normal text-muted-foreground text-xs">
                        正文 {detail[side].total.toLocaleString()} 字节{detail[side].truncated ? " · 当前为预览" : ""}
                      </span>
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() =>
                        void api
                          .downloadFindingTrafficBody(findingId, detail.binding.id, side, contextTask)
                          .catch((e: Error) => toast.error(e.message))
                      }
                    >
                      下载完整{side === "request" ? "请求" : "响应"}正文
                    </Button>
                  </div>
                  <HttpCodeBlock
                    maxHeightClass="max-h-[calc(90vh-16rem)]"
                    raw={`${(side === "request" ? detail.binding.snapshot.req_head : detail.binding.snapshot.resp_head)?.trimEnd() ?? ""}\n\n${detail[side].content}`}
                  />
                  {detail[side].truncated && !detail[side].binary ? (
                    <Button variant="outline" size="sm" disabled={busy} onClick={() => void more(side)}>
                      加载更多正文
                    </Button>
                  ) : null}
                </section>
              ))}
            </div>
          ) : (
            <Skeleton className="h-56 w-full" />
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

export function CapturedTrafficViewer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const [detail, setDetail] = React.useState<TrafficDetail | null>(null);
  const [error, setError] = React.useState("");
  React.useEffect(() => {
    if (!id) return;
    let active = true;
    setDetail(null);
    setError("");
    api
      .trafficExchange(id)
      .then((d) => {
        if (active) setDetail(d);
      })
      .catch((e: Error) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [id]);
  return (
    <Dialog
      open={id !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-[min(1400px,92vw)]">
        <DialogHeader>
          <DialogTitle>预览流量</DialogTitle>
          <DialogDescription>流量 ID：{id}。绑定时会保存完整正文。</DialogDescription>
        </DialogHeader>
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : detail ? (
          // 横版：请求 / 响应左右并列，窄屏自动堆叠。
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <section className="flex min-w-0 flex-col gap-2">
              <span className="font-medium text-sm">请求 Request</span>
              <HttpCodeBlock maxHeightClass="max-h-[calc(90vh-14rem)]" raw={detail.req} />
            </section>
            <section className="flex min-w-0 flex-col gap-2 lg:border-border lg:border-l lg:pl-4">
              <span className="font-medium text-sm">响应 Response</span>
              <HttpCodeBlock maxHeightClass="max-h-[calc(90vh-14rem)]" raw={detail.resp} />
            </section>
          </div>
        ) : (
          <Skeleton className="h-56 w-full" />
        )}
      </DialogContent>
    </Dialog>
  );
}
