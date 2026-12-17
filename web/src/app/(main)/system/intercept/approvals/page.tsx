import { redirect } from "next/navigation";

// 审批已独立成一级入口 /system/approvals；旧路由跳到新入口，
// 收藏夹 / 历史链接 / 侧栏旧跳转仍可用。
export default function ApprovalsPage() {
  redirect("/system/approvals");
}
