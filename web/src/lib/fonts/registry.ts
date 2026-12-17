// 全局字体只有正文 Geist 与代码 Geist Mono 两份本地文件。
// 原先 16 个“可选字体”都是同一份 Geist 文件的副本，随界面偏好面板一起移除。
import localFont from "next/font/local";

const geist = localFont({
  src: "../../../node_modules/geist/dist/fonts/geist-sans/Geist-Variable.woff2",
  variable: "--font-geist",
});
const geistMono = localFont({
  src: "../../../node_modules/geist/dist/fonts/geist-mono/GeistMono-Variable.woff2",
  variable: "--font-geist-mono",
});

export const fontRegistry = {
  geist: { label: "Geist", font: geist },
  geistMono: { label: "Geist Mono", font: geistMono },
} as const;

export type FontKey = keyof typeof fontRegistry;

export const fontVars = (Object.values(fontRegistry) as Array<(typeof fontRegistry)[FontKey]>)
  .map((f) => f.font.variable)
  .join(" ");
