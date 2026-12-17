"use client";

import type * as React from "react";

// 会话输入框的发送键位已固定：Enter 发送、Shift+Enter 换行。
// 原先的 localStorage 偏好与系统设置入口一并下线；旧键名 rapier_chat_send_mode
// 即使残留在浏览器里也不再读取，不会改变这里的行为。
//
// isComposing / keyCode 229 是中文等输入法正在选字，必须放行，否则回车选词会误发送。
export function shouldSubmitOnKey(e: React.KeyboardEvent): boolean {
  if (e.key !== "Enter") return false;
  if (e.nativeEvent.isComposing || e.nativeEvent.keyCode === 229) return false;
  return !e.shiftKey;
}
