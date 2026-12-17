import { redirect } from "next/navigation";

// 根路径无独立落地页：先进工作模式选择（选完再登录，登录后直奔所选工作台）。
export default function Home() {
  redirect("/select-mode");
}
