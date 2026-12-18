"use client";

import * as React from "react";

import { FileTextIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";

/**
 * 在页面内直接渲染漏洞的 Word 报告（docx-preview）：所见即导出所得，
 * 不再用 Markdown 近似展示。报告正文由后端按公文样式生成。
 */
export function DocxPreview({ findingId, contextTask }: { findingId: string; contextTask?: string }) {
  const bodyRef = React.useRef<HTMLDivElement>(null);
  const styleRef = React.useRef<HTMLDivElement>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [rendered, setRendered] = React.useState(false);

  // docx-preview 按 A4 固定宽度（595.3pt ≈ 794px）渲染 section；容器更窄时整页
  // 横向溢出被裁掉。按容器宽度等比缩放整页，并在父层补足缩放后的高度。
  const fit = React.useCallback(() => {
    const body = bodyRef.current;
    if (!body) return;
    const section = body.querySelector<HTMLElement>(".rapier-docx-wrapper section");
    const host = body.parentElement;
    if (!section || !host) return;
    const avail = host.clientWidth - 2;
    const natural = section.offsetWidth;
    if (avail <= 0 || natural <= 0) return;
    const scale = Math.min(1, avail / natural);
    // 以顶部居中为原点缩放：section 仍由外层居中，缩放后视觉上不会偏左。
    section.style.transformOrigin = "top center";
    section.style.transform = scale < 1 ? `scale(${scale})` : "";
    const wrapper = section.parentElement;
    if (wrapper) {
      wrapper.style.height = scale < 1 ? `${Math.ceil(section.scrollHeight * scale)}px` : "";
      wrapper.style.overflow = "hidden";
    }
  }, []);

  const load = React.useCallback(async () => {
    if (!findingId || !bodyRef.current) return;
    setLoading(true);
    setError("");
    try {
      const blob = await api.exportFindingsBlob({
        format: "docx",
        scope: "selected",
        ids: [findingId],
        lang: "zh-CN",
      });
      // docx-preview 只在浏览器运行；动态 import 避免静态导出/SSR 阶段加载。
      const { renderAsync } = await import("docx-preview");
      bodyRef.current.innerHTML = "";
      await renderAsync(blob, bodyRef.current, styleRef.current ?? undefined, {
        className: "rapier-docx",
        inWrapper: true,
        ignoreWidth: false,
        ignoreHeight: true,
        ignoreFonts: false,
        breakPages: false,
      });
      setRendered(true);
    } catch (e) {
      setError((e as Error).message || "报告渲染失败");
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  // 渲染完成或容器尺寸变化时重新适配宽度。
  React.useEffect(() => {
    if (!rendered) return;
    const body = bodyRef.current;
    const host = body?.parentElement;
    if (!body || !host) return;
    fit();
    const ro = new ResizeObserver(() => fit());
    ro.observe(host);
    return () => ro.disconnect();
  }, [rendered, fit]);

  return (
    <div className="flex min-w-0 flex-col gap-2">
      <div className="flex items-center justify-between gap-2">
        <div className="text-muted-foreground flex items-center gap-1.5 text-xs">
          <FileTextIcon className="size-3.5" />
          Word 报告预览
          {contextTask ? <span className="opacity-70">· 任务 #{contextTask}</span> : null}
        </div>
        <Button size="sm" variant="ghost" onClick={() => void load()} disabled={loading} title="重新加载报告">
          {loading ? <Loader2Icon className="size-3.5 animate-spin" /> : null}
          刷新
        </Button>
      </div>
      <div ref={styleRef} className="hidden" />
      {error ? (
        <div className="border-destructive/40 bg-destructive/5 text-destructive rounded-md border p-4 text-xs">
          报告加载失败：{error}
        </div>
      ) : null}
      <div
        className="relative min-h-[24rem] max-h-[85vh] overflow-x-hidden overflow-y-auto overscroll-contain rounded-md border bg-white text-black shadow-inner"
        onWheel={(e) => e.stopPropagation()}
        onTouchMove={(e) => e.stopPropagation()}
      >
        <div
          ref={bodyRef}
          className="text-black [&_.docx-wrapper]:bg-white [&_.docx-wrapper]:mx-auto [&_.docx-wrapper]:w-full [&_.docx-wrapper]:max-w-none [&_.docx-wrapper>section]:max-w-full"
        />
      </div>
      {loading && !rendered ? (
        <div className="text-muted-foreground -mt-28 flex items-center justify-center gap-2 py-16 text-xs">
          <Loader2Icon className="size-4 animate-spin" />
          正在渲染 Word 报告…
        </div>
      ) : null}
      {!loading && !error && !rendered ? (
        <div className="text-muted-foreground -mt-28 py-16 text-center text-xs">该漏洞暂无可预览的 Word 报告</div>
      ) : null}
    </div>
  );
}
