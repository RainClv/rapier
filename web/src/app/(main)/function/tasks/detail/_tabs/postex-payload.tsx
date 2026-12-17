"use client";

import * as React from "react";

import { CopyIcon, KeyRoundIcon, LoaderCircleIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { PayloadCatalogue, RenderedPayload } from "@/lib/types";

// 载荷生成器：从固定目录渲染反向 Shell 建议文本。
//
// 关键纪律：模板来自服务端目录，只有 IP/端口是变量，且都过白名单校验。
// 平台**不执行**渲染结果——返回体里的 executed=false 是服务端给出的明确声明。

export function PostexPayload() {
  const [catalogue, setCatalogue] = React.useState<PayloadCatalogue | null>(null);
  const [shell, setShell] = React.useState("");
  const [platform, setPlatform] = React.useState("linux");
  const [ip, setIp] = React.useState("127.0.0.1");
  const [port, setPort] = React.useState("4444");
  const [encoding, setEncoding] = React.useState("none");
  const [rendered, setRendered] = React.useState<RenderedPayload | null>(null);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    void api
      .c2Payloads()
      .then((c) => {
        setCatalogue(c);
        const first = c.shells?.[0];
        if (first && !shell) {
          setShell(first.id);
          setPlatform(first.platforms.includes("linux") ? "linux" : first.platforms[0]);
        }
      })
      .catch((e) => toast.error(e instanceof Error ? e.message : "加载载荷目录失败"));
  }, [shell]);

  const selected = catalogue?.shells.find((s) => s.id === shell);
  const platformsForShell = selected?.platforms ?? catalogue?.platforms ?? ["linux"];

  const generate = async () => {
    setBusy(true);
    try {
      const r = await api.c2RenderPayload({
        shell,
        ip: ip.trim(),
        port: Number(port),
        encoding,
        platform,
      });
      setRendered(r);
      toast.success("载荷已生成（建议文本，平台未执行）");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "生成失败");
    } finally {
      setBusy(false);
    }
  };

  const copy = () => {
    if (!rendered) return;
    void navigator.clipboard.writeText(rendered.command).then(() => toast.success("已复制"));
  };

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRoundIcon className="size-4" /> 载荷生成
        </CardTitle>
        <CardDescription className="text-xs">
          从固定目录渲染回连建议文本。模板来自服务端，IP/端口经过白名单校验；
          <b>平台不执行</b>生成结果。仅在授权隔离靶场使用。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <div className="space-y-1.5">
            <Label className="text-xs">载荷类型（{catalogue?.shells.length ?? 0} 种）</Label>
            <Select
              value={shell}
              onValueChange={(v) => {
                setShell(v);
                const s = catalogue?.shells.find((x) => x.id === v);
                if (s && !s.platforms.includes(platform)) setPlatform(s.platforms[0]);
                setRendered(null);
              }}
            >
              <SelectTrigger>
                <SelectValue placeholder="选择载荷" />
              </SelectTrigger>
              <SelectContent>
                {(catalogue?.shells ?? []).map((s) => (
                  <SelectItem key={s.id} value={s.id}>
                    {s.label} · {s.platforms.join("/")}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label className="text-xs">目标系统</Label>
            <Select
              value={platform}
              onValueChange={(v) => {
                setPlatform(v);
                setRendered(null);
              }}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {platformsForShell.map((p) => (
                  <SelectItem key={p} value={p}>
                    {p}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label className="text-xs">编码</Label>
            <Select
              value={encoding}
              onValueChange={(v) => {
                setEncoding(v);
                setRendered(null);
              }}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(catalogue?.encodings ?? ["none", "url", "base64"]).map((e) => (
                  <SelectItem key={e} value={e}>
                    {e}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label className="text-xs">回连地址（LHOST）</Label>
            <Input
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              className="font-mono text-xs"
              placeholder="127.0.0.1"
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-xs">端口（LPORT）</Label>
            <Input
              value={port}
              onChange={(e) => setPort(e.target.value)}
              inputMode="numeric"
              className="font-mono text-xs"
              placeholder="4444"
            />
          </div>
          <div className="flex items-end">
            <Button onClick={() => void generate()} disabled={!shell || busy} className="w-full">
              {busy ? <LoaderCircleIcon className="size-4 animate-spin" /> : <KeyRoundIcon className="size-4" />}
              {busy ? "生成中…" : "生成载荷"}
            </Button>
          </div>
        </div>

        {selected?.note && <p className="text-muted-foreground text-xs">{selected.note}</p>}

        {rendered && (
          <div className="space-y-2 rounded-lg border p-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="text-sm font-medium">{rendered.label}</span>
                <Badge variant="outline" className="text-[12px]">
                  {rendered.platform} · {rendered.encoding}
                </Badge>
                {rendered.executed === false && (
                  <Badge variant="secondary" className="text-[12px]">
                    未执行
                  </Badge>
                )}
              </div>
              <Button variant="ghost" size="sm" onClick={copy}>
                <CopyIcon className="size-3" /> 复制
              </Button>
            </div>
            <pre className="bg-muted max-h-64 overflow-auto rounded p-3 font-mono text-[12px] break-all whitespace-pre-wrap">
              {rendered.command}
            </pre>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
