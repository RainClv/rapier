"use client";

import * as React from "react";

import {
  ArrowDownIcon,
  ArrowUpIcon,
  CameraIcon,
  ChevronRightIcon,
  ImagePlusIcon,
  Loader2Icon,
  PlusIcon,
  SparklesIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { TrafficEvidenceViewer } from "@/components/traffic-evidence-viewer";
import { TrafficPickerDialog } from "@/components/traffic-picker-dialog";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { FindingTraffic, FindingTrafficBinding, TrafficEvidenceRole } from "@/lib/types";

const ROLES: Record<TrafficEvidenceRole, string> = {
  baseline: "正常对照",
  proof: "漏洞证明",
  verification: "补充验证",
  supporting: "辅助证据",
};

const MAX_UPLOAD_BYTES = 8 << 20; // 与服务端 4 MiB 上限留出转换余量

// imageFileToPng 与复现步骤截图位同口径：服务端只认 PNG，剪贴板/本地文件
// 常见 JPEG/WebP，统一在浏览器里转成 PNG 再存档。
async function imageFileToPng(file: File): Promise<Blob> {
  const bitmap = await createImageBitmap(file);
  const canvas = document.createElement("canvas");
  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("当前浏览器无法处理图片");
  ctx.drawImage(bitmap, 0, 0);
  bitmap.close?.();
  return new Promise<Blob>((resolve, reject) => {
    canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error("截图转换失败"))), "image/png");
  });
}

// TrafficPacketInline 把一条绑定的原始 HTTP 请求与对应截图内联展示，
// 与导出报告的「复现步骤」块同口径：请求（RAW） → 截图在请求下方，不含响应包。
// 报文按需加载（展开时才取），避免证据多时一进页面就发 N 个请求。
function TrafficPacketInline({
  findingId,
  binding,
  contextTask,
  readOnly,
  onReshot,
  shotVersion,
  onShotChanged,
}: {
  findingId: string;
  binding: FindingTrafficBinding;
  contextTask?: string;
  readOnly?: boolean;
  onReshot: () => void;
  shotVersion: number;
  onShotChanged: () => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [detail, setDetail] = React.useState<Awaited<ReturnType<typeof api.findingTrafficDetail>> | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [shotOk, setShotOk] = React.useState(true);
  const [shotBusy, setShotBusy] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement | null>(null);

  React.useEffect(() => {
    if (!open || detail) return;
    let active = true;
    setLoading(true);
    api
      .findingTrafficDetail(findingId, binding.id, contextTask)
      .then((v) => {
        if (active) setDetail(v);
      })
      .catch(() => {
        if (active) setDetail(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [open, detail, findingId, binding.id, contextTask]);

  // 空字符串也算「没取到」：detail 接口有时只返回空 head，此时回退到列表数据，
  // 否则 GET 这类无正文的请求在预览里会误显示「（空）」。
  const pickHead = (fromDetail?: string, fromList?: string) =>
    fromDetail && fromDetail.trim() ? fromDetail : (fromList ?? "");
  const reqHead = pickHead(detail?.binding.snapshot.req_head, binding.snapshot.req_head);
  const reqBody = detail?.request.content ?? "";
  const shotBaseUrl = api.trafficShotUrl(findingId, binding.id, contextTask);
  const shotUrl = `${shotBaseUrl}${shotBaseUrl.includes("?") ? "&" : "?"}v=${shotVersion}`;

  // viewer 跳包重截后父组件递增 shotVersion：即使之前是「未存档」态也要重新尝试加载图片。
  // biome-ignore lint/correctness/useExhaustiveDependencies: shotVersion deliberately retriggers the reload.
  React.useEffect(() => {
    setShotOk(true);
  }, [shotVersion]);

  // 粘贴/上传/拖拽都走这里：统一转 PNG 后覆盖同一条绑定的截图。
  async function saveShot(file: File) {
    if (readOnly || shotBusy) return;
    setShotBusy(true);
    try {
      const png = await imageFileToPng(file);
      if (png.size > MAX_UPLOAD_BYTES) throw new Error("图片过大（上限约 4 MB）");
      await api.saveFindingTrafficShot(findingId, binding.id, png, contextTask);
      setShotOk(true);
      onShotChanged();
      toast.success(`证据 #${binding.id} 截图已保存，导出报告将使用这张图`);
    } catch (e) {
      toast.error((e as Error).message ?? "截图保存失败");
    } finally {
      setShotBusy(false);
    }
  }

  async function removeShot() {
    if (readOnly || shotBusy) return;
    setShotBusy(true);
    try {
      await api.deleteFindingTrafficShot(findingId, binding.id, contextTask);
      setShotOk(false);
      toast.success(`证据 #${binding.id} 截图已删除，可重新粘贴 / 上传或留空`);
    } catch (e) {
      toast.error((e as Error).message ?? "截图删除失败");
    } finally {
      setShotBusy(false);
    }
  }

  // 与复现步骤截图位同款：有图给「替换/删除/跳包重截」，无图是可粘贴/拖拽/上传的投放区。
  function renderShotSlot() {
    if (shotOk) {
      return (
        <div className="flex flex-col gap-2">
          {/* 同源 <img> 自动带 rapier_token cookie；未存档时 onError 隐藏。 */}
          {/* biome-ignore lint/performance/noImgElement: 流量截图是后端直出的 PNG，不走 next/image 优化 */}
          <img
            key={shotVersion}
            src={shotUrl}
            alt={`证据 #${binding.id} 报文截图`}
            className="max-h-80 w-auto rounded border object-contain"
            onError={() => setShotOk(false)}
          />
          {!readOnly ? (
            <div className="flex flex-wrap items-center gap-1">
              <Button variant="ghost" size="sm" disabled={shotBusy} onClick={() => fileRef.current?.click()}>
                <ImagePlusIcon data-icon="inline-start" />
                替换
              </Button>
              <Button variant="ghost" size="sm" disabled={shotBusy} onClick={() => void removeShot()}>
                <Trash2Icon data-icon="inline-start" />
                删除
              </Button>
              <Button variant="outline" size="sm" onClick={onReshot}>
                <CameraIcon data-icon="inline-start" />
                重新截图
              </Button>
            </div>
          ) : null}
        </div>
      );
    }
    if (readOnly) {
      return <p className="text-xs text-muted-foreground">该证据未存档截图，导出时此处留空。</p>;
    }
    return (
      // biome-ignore lint/a11y/useSemanticElements: 截图位是粘贴/拖拽投放区，语义上不是按钮
      <div
        tabIndex={0}
        role="button"
        aria-label={`证据 #${binding.id} 截图位：可上传、粘贴或拖入图片`}
        className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed px-4 py-5 text-center outline-none focus-visible:ring-2 focus-visible:ring-ring"
        onPaste={(e) => {
          const item = Array.from(e.clipboardData.items).find((it) => it.type.startsWith("image/"));
          const file = item?.getAsFile();
          if (file) {
            e.preventDefault();
            void saveShot(file);
          }
        }}
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          const file = e.dataTransfer.files?.[0];
          if (file) {
            e.preventDefault();
            void saveShot(file);
          }
        }}
      >
        <ImagePlusIcon className="size-5 text-muted-foreground" />
        <p className="text-sm text-muted-foreground">还没有截图 · 点此框后 Ctrl/⌘+V 粘贴，或拖入图片</p>
        <div className="flex flex-wrap items-center justify-center gap-2">
          <Button variant="outline" size="sm" disabled={shotBusy} onClick={() => fileRef.current?.click()}>
            <ImagePlusIcon data-icon="inline-start" />
            上传 / 粘贴截图
          </Button>
          <Button variant="outline" size="sm" onClick={onReshot}>
            <CameraIcon data-icon="inline-start" />
            查看报文并截图
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="rounded-md border bg-muted/20 p-2">
      <Button variant="ghost" size="sm" className="h-auto p-0 text-xs" onClick={() => setOpen((v) => !v)}>
        {open ? "收起报文" : "展开报文与截图"}
      </Button>
      {open ? (
        <div className="mt-2 flex flex-col gap-2">
          {loading ? <p className="text-xs text-muted-foreground">加载报文…</p> : null}
          <div className="min-w-0">
            <p className="mb-1 text-xs font-medium">请求（RAW）</p>
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded bg-background p-2 font-mono text-[12px]">
              {(reqHead + (reqBody ? `\n\n${reqBody}` : "")).trim() || "（空）"}
              {detail?.request.truncated ? "\n… 正文已截断，点「查看报文」翻页" : ""}
            </pre>
          </div>
          {renderShotSlot()}
          <input
            ref={fileRef}
            type="file"
            accept="image/*"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              e.target.value = ""; // 允许连续选同一个文件
              if (file) void saveShot(file);
            }}
          />
        </div>
      ) : null}
    </div>
  );
}

export function FindingTrafficPanel({
  findingId,
  contextTask,
  readOnly,
  collapsible = false,
  onChanged,
}: {
  findingId: string;
  contextTask?: string;
  readOnly?: boolean;
  // collapsible=true 时列表默认收起，只留标题与「绑定流量」按钮——详情页首屏
  // 要让给详细报告，证据列表属于「需要时再看」的内容，但绑定入口必须一直可见。
  collapsible?: boolean;
  onChanged: () => void;
}) {
  const [open, setOpen] = React.useState(!collapsible);
  const [data, setData] = React.useState<FindingTraffic | null>(null);
  const [error, setError] = React.useState("");
  const [adding, setAdding] = React.useState(false);
  const [preview, setPreview] = React.useState<string | null>(null);
  const [editing, setEditing] = React.useState<FindingTrafficBinding | null>(null);
  const [role, setRole] = React.useState<TrafficEvidenceRole>("supporting");
  const [note, setNote] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [autoBinding, setAutoBinding] = React.useState(false);
  const [reload, setReload] = React.useState(0);
  const [shotVersion, setShotVersion] = React.useState(0);
  // biome-ignore lint/correctness/useExhaustiveDependencies: retry token intentionally refreshes this request.
  React.useEffect(() => {
    let active = true;
    setData(null);
    setError("");
    api
      .findingTraffic(findingId, contextTask)
      .then((value) => {
        if (active) setData(value);
      })
      .catch((e: Error) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [findingId, contextTask, reload]);

  async function mutate(action: () => Promise<FindingTraffic>) {
    setBusy(true);
    try {
      setData(await action());
      setEditing(null);
      onChanged();
      toast.success("流量证据已更新");
    } catch (e) {
      toast.error((e as Error).message);
      setReload((n) => n + 1);
    } finally {
      setBusy(false);
    }
  }

  // 代码层自动关联：不走模型，按 evidence 引用的流量编号与意图关联号确定性绑定。
  async function autoBind() {
    if (autoBinding || readOnly) return;
    setAutoBinding(true);
    try {
      const before = data?.bindings.length ?? 0;
      const out = await api.autoBindFindingTraffic(findingId, contextTask);
      setData(out);
      onChanged();
      const added = out.bindings.length - before;
      if (added > 0) {
        toast.success(`已自动关联 ${added} 条流量（代码层校验，未消耗额度）`);
      } else {
        toast.info("没有可新增的关联流量（已绑定的会跳过）");
      }
    } catch (e) {
      toast.error("自动关联失败：" + (e as Error).message);
    } finally {
      setAutoBinding(false);
    }
  }

  function move(index: number, delta: number) {
    if (!data) return;
    const ids = data.bindings.map((b) => b.id);
    [ids[index], ids[index + delta]] = [ids[index + delta], ids[index]];
    void mutate(() => api.orderFindingTraffic(findingId, ids, data.version, contextTask));
  }

  return (
    <>
      <Collapsible open={open} onOpenChange={setOpen}>
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              {collapsible ? (
                <CollapsibleTrigger asChild>
                  <button
                    type="button"
                    className="flex items-center gap-1.5 text-left font-heading font-medium text-base leading-snug"
                    title={open ? "收起流量证据" : "展开流量证据"}
                  >
                    <ChevronRightIcon
                      className={`size-4 shrink-0 text-muted-foreground transition-transform ${open ? "rotate-90" : ""}`}
                    />
                    关联流量 {data ? `(${data.bindings.length})` : ""}
                  </button>
                </CollapsibleTrigger>
              ) : (
                <CardTitle>关联流量 {data ? `(${data.bindings.length})` : ""}</CardTitle>
              )}
              {!readOnly ? (
                <div className="flex items-center gap-1.5">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={autoBinding || busy}
                    onClick={() => void autoBind()}
                    title="代码层自动关联：按报告里引用的流量编号与意图关联号确定性地绑定，零 token、不调模型"
                  >
                    {autoBinding ? (
                      <Loader2Icon className="size-4 animate-spin" />
                    ) : (
                      <SparklesIcon data-icon="inline-start" />
                    )}
                    自动关联
                  </Button>
                  <Button variant="outline" size="sm" disabled={!data || busy} onClick={() => setAdding(true)}>
                    <PlusIcon data-icon="inline-start" />
                    绑定流量
                  </Button>
                </div>
              ) : (
                <Badge variant="outline">继承证据 · 只读</Badge>
              )}
            </div>
            <CardDescription>
              按复现顺序组织请求与响应。「自动关联」按报告引用的流量编号与意图关联号代码层绑定，零
              token；清理原始流量后已绑定证据仍保留。
            </CardDescription>
          </CardHeader>
          <CollapsibleContent>
            <CardContent className="flex flex-col gap-3">
              {error ? (
                <Alert variant="destructive">
                  <AlertDescription>
                    {error}
                    <Button variant="link" onClick={() => setReload((n) => n + 1)}>
                      重试
                    </Button>
                  </AlertDescription>
                </Alert>
              ) : null}
              {!data ? (
                <Skeleton className="h-28 w-full" />
              ) : data.bindings.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyTitle>暂无关联流量</EmptyTitle>
                    <EmptyDescription>可绑定正常对照、漏洞证明和补充验证请求。</EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                data.bindings.map((b, index) => (
                  <div key={b.id} className="flex min-w-0 flex-col gap-2 rounded-md border p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline">
                        {index + 1}. {ROLES[b.role]}
                      </Badge>
                      <Badge variant="secondary">
                        {b.snapshot.method} · {b.snapshot.status}
                      </Badge>
                      <span className="text-xs text-muted-foreground">证据 #{b.id}</span>
                    </div>
                    <Button
                      variant="link"
                      className="h-auto justify-start p-0 text-left whitespace-normal"
                      onClick={() => setPreview(b.id)}
                    >
                      <span className="break-all font-mono text-xs">{b.snapshot.url}</span>
                    </Button>
                    {b.note ? <p className="text-sm whitespace-pre-wrap">{b.note}</p> : null}
                    <TrafficPacketInline
                      findingId={findingId}
                      binding={b}
                      contextTask={contextTask}
                      readOnly={readOnly}
                      onReshot={() => setPreview(b.id)}
                      shotVersion={shotVersion}
                      onShotChanged={() => setShotVersion((n) => n + 1)}
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs text-muted-foreground">
                        {new Date(b.snapshot.captured_at * 1000).toLocaleString("zh-CN")}
                      </span>
                      <div className="flex flex-wrap gap-1">
                        <Button variant="outline" size="sm" onClick={() => setPreview(b.id)}>
                          查看报文
                        </Button>
                        {!readOnly ? (
                          <>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={busy}
                              onClick={() => {
                                setEditing(b);
                                setRole(b.role);
                                setNote(b.note);
                              }}
                            >
                              编辑说明
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              aria-label={`上移证据 ${b.id}`}
                              disabled={busy || index === 0}
                              onClick={() => move(index, -1)}
                            >
                              <ArrowUpIcon />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              aria-label={`下移证据 ${b.id}`}
                              disabled={busy || index === data.bindings.length - 1}
                              onClick={() => move(index, 1)}
                            >
                              <ArrowDownIcon />
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={busy}
                              onClick={() =>
                                void mutate(() => api.removeFindingTraffic(findingId, b.id, data.version, contextTask))
                              }
                            >
                              解除绑定
                            </Button>
                          </>
                        ) : null}
                      </div>
                    </div>
                  </div>
                ))
              )}
            </CardContent>
          </CollapsibleContent>
        </Card>
      </Collapsible>
      {adding && data ? (
        <TrafficPickerDialog
          findingId={findingId}
          contextTask={contextTask}
          bound={data.bindings}
          onClose={() => setAdding(false)}
          onBound={() => {
            setReload((n) => n + 1);
            onChanged();
          }}
        />
      ) : null}
      <TrafficEvidenceViewer
        findingId={findingId}
        bindingId={preview}
        contextTask={contextTask}
        onSaved={() => {
          // 换图后刷新 <img>（破缓存）并同步证据版本说明。
          setShotVersion((n) => n + 1);
          setReload((n) => n + 1);
        }}
        onClose={() => setPreview(null)}
      />
      <Dialog
        open={editing !== null}
        onOpenChange={(open) => {
          if (!open && !busy) setEditing(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>编辑流量证据</DialogTitle>
            <DialogDescription>说明这组请求/响应如何支持漏洞结论。</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="evidence-role">用途</FieldLabel>
              <Select value={role} onValueChange={(v) => setRole(v as TrafficEvidenceRole)}>
                <SelectTrigger id="evidence-role">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {Object.entries(ROLES).map(([value, label]) => (
                      <SelectItem key={value} value={value}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel htmlFor="evidence-note">证据说明</FieldLabel>
              <Textarea id="evidence-note" value={note} onChange={(e) => setNote(e.target.value)} />
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button variant="outline" disabled={busy} onClick={() => setEditing(null)}>
              取消
            </Button>
            <Button
              disabled={busy || !editing || !data}
              onClick={() => {
                if (editing && data)
                  void mutate(() =>
                    api.editFindingTraffic(findingId, editing.id, data.version, { role, note }, contextTask),
                  );
              }}
            >
              保存说明
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
