"use client";

import { useEffect } from "react";

// 兼容旧路由：LLM 录制已并入「LLM」页的「LLM 录制」页签（#records）。
// 静态导出下用客户端跳转，保留旧书签/外部链接可用。
export default function LLMRecordsRedirect() {
  useEffect(() => {
    window.location.replace("/system/llm#records");
  }, []);

  return null;
}
