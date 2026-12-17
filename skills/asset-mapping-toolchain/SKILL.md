---
name: asset-mapping-toolchain
description: 资产测绘工具链——开局铺面或内网横向要快速出清单时用：FOFA/Hunter 与 dork 语法、fscan/gogo 组合、目录爆破、OSINT。
category: tooling
layer: tooling
tags: [recon, fofa, hunter, fscan, gogo, ffuf, dork, osint]
---

# 技能：资产测绘工具链

> **加载判据**：这是**铺面阶段**的语法与参数手册，不是方法论。
## 一、测绘平台语法（先情报、后发包）

```text
# FOFA
domain="example.com"                       # 根域 + 子域
cert="example.com"                         # 按证书找（能找到未备案的子域与同证书 IP）
icon_hash="-1234567890"                    # 按图标 hash 找同源系统（换算后带负号）
title="后台管理" && country="CN"
body="管理后台" && port="8080"
header="X-Powered-By: ThinkPHP"
# 组合：先 domain 铺面，再 icon_hash 找同源（同一套系统换域名部署时最灵）
```

```text
# Hunter
domain="example.com"
ip="1.2.3.0/24"
cert="example.com"
web.body="Powered by XXX"
header="Server: nginx"
```

**图标 hash 换算**：下载 favicon → `python3 -c "import mmh3,base64,codecs;print(mmh3.hash(codecs.encode(base64.encodebytes(open('f.ico','rb').read()),'base64')))"` → 结果转有符号数（超过 2^31 减 2^32）。

```text
# Google / GitHub dork（找泄露，不碰目标）
site:example.com ext:doc OR ext:xls OR ext:pdf
site:example.com inurl:admin | inurl:test | inurl:backup
site:github.com "example.com" "password" | "AKIA"
site:github.com org:example ext:env
```

## 二、内网扫描（拿到一件跳板之后）

```bash
# fscan：一条命令做端口 + 常见漏洞 + 弱口令
./fscan -h 10.0.0.0/24 -p 21,22,80,135,139,443,445,1433,3306,3389,5432,6379,8080,9200 -o out.txt
./fscan -h 10.0.0.0/24 -m ms17010,smb,smb2,ssh,rdp,mssql,mysql,redis      # 指定模块
./fscan -h 10.0.0.5 -b 21,22,445 -pwdf ./dict.txt                          # 带字典爆破

# gogo：指纹优先，适合"先认清是什么再决定打哪个"
./gogo -i 10.0.0.0/24 -p common --af    # 只看 Web
./gogo -i 10.0.0.5 -p 1-65535 -v       # 详细指纹（组件/版本）
```

输出解读要点：
- `gogo` 打到组件版本 → 直接去 `kb_search{kind:"weapon",query:<组件>}` 拿路径，别自己猜
- `fscan` 的 `[+]` 行是**候选**，弱口令命中必须再手工复验一次（`fscan` 的重试策略会造成假阳性）
- 大量 445 开放优先看 MS17-010 与 SMB 签名，3389 看 NLA 与弱口令

## 三、目录与备份爆破

```bash
# 通用（按目标栈选字典，别一把钥匙开所有门）
ffuf -u https://t/FUZZ -w dict.txt -mc 200,301,302,401,403 -fs 0 -t 40
# 备份/源码：目标栈决定扩展名
ffuf -u https://t/FUZZ -w back.txt -e .zip,.tar.gz,.bak,.sql,.7z
# API 接口
ffuf -u https://t/api/FUZZ -w api.txt -mc all -fc 404
```

- 字典优先级：技术栈专属 > 通用大字典；`/actuator`、`/swagger-ui`、`/v2/api-docs`、`/.git/config`、`/backup.zip` 这五个永远是第一批
- **限速**：内网 `-t 40` 可以，云 WAF 面前降到 `-t 5 -p 0.2`，否则只剩 403
- 命中即验证：`/.git/config` 能读到才算，`200` 且是自定义 404 页的，用 `-fs` 按长度过滤

## 四、OSINT（域名/人员/邮箱）

```bash
curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' | sort -u
curl -s "https://api.hackertarget.com/hostsearch/?q=example.com"
whois -h whois.radb.net -- '-i origin AS12345' | grep -E '^route'   # ASN → 网段
```

```bash
# 邮箱格式推导 + SMTP 验证（确认存在，不群发）
nmap -p25 --script smtp-commands <mx>
# 手工：RCPT TO 返回 250=存在，550=不存在（别连试，会被封）
```

- 人员画像：GitHub 提交邮箱 → 用户名复用（`sherlock`/`whatsmyname`）→ 其他平台账号
- 邮箱格式：`first.last@`、`flast@`、`first@` 按已知账号反推，再 SMTP 验证 1–2 个即可确认格式

## 五、主机信息枚举（落地后第一件事）

```bash
# Linux
id; hostname; uname -a; cat /etc/os-release
ip a; ss -tunlp; cat /etc/hosts; arp -a
cat /etc/passwd; ls -la ~/.ssh; cat /etc/crontab; ls -la /etc/cron.*
env | grep -iE 'proxy|key|token|pass'

# Windows
whoami /priv; systeminfo; ipconfig /all; netstat -ano
net user; net localgroup administrators; cmdkey /list
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s | findstr DisplayName
```

**判据**：主机枚举的产出是**可直接用于横向的资产**（可用凭据、可达网段、可打服务），不是一堆命令回显；每条都写进 `record_fact` 或 `insert_assets`。

## 常见坑

- 测绘结果当已确认资产：FOFA 的 `domain=` 命中可能是一年前的快照，必须实测可达
- 爆破限速不当把目标打挂（尤其老设备/工控 Web 面），一次任务只在一个网段开一个爆破
- `fscan` 全端口 + 全模块会让目标 IDS 立刻告警，按需分批
- 大量重复资产先并入 `insert_assets` 去重，不要每个都开一条意图

## 相关技能

- 铺面方法论与节奏：`../recon-and-methodology/SKILL.md`
- API/接口面测绘：`../api-recon/SKILL.md`
- 子域接管判定：`../subdomain-takeover/SKILL.md`
- 内网横向：`../tunneling-and-pivoting/SKILL.md`、`../linux-lateral-movement/SKILL.md`
