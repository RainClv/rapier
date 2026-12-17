import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "RAPIER",
  version: `V${packageJson.version}`,
  copyright: `© ${currentYear}, RAPIER.`,
  meta: {
    title: "RAPIER — 自主渗透测试控制台",
    codeAuditTitle: "RAPIER — 代码审计平台",
    description: "LLM 驱动的自主渗透测试系统控制台",
  },
};
