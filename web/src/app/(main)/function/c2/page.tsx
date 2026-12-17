"use client";

import { C2Shell } from "./_components/c2-shell";

// C2 控制页。布局与交互收敛到 _components/c2-shell：
// 会话列表 + 命令时间线 + 底部下发框的控制台结构，监听器 / 载荷 / 审计链按需展开。
// 审批闸门、哈希链校验、载荷只渲染不执行的纪律由后端与复用组件保证。
export default function C2Page() {
  return <C2Shell />;
}
