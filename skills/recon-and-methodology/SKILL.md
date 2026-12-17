---
name: recon-and-methodology
description: >-
  侦察与方法论——资产测绘、端点发现、技术指纹识别、为新目标制定结构化测试计划时用。
category: doctrine
layer: doctrine
tags: [doctrine, recon, methodology]
---

# 技能：侦察与方法论 —— 专家漏洞赏金剧本

## 1. 侦察层级
范围定义→资产发现（子域名、IP、域名）→技术指纹识别→端点发现（攻击面）→漏洞测试（按漏洞类型）。

## 2. 子域名枚举
被动（不向目标发起 DNS 查询）：
```bash
subfinder -d target.com -o subdomains.txt
amass enum -passive -d target.com
curl -s "https://crt.sh/?q=%.target.com&output=json" | jq -r '.[].name_value' | sort -u
https://securitytrails.com/list/apex_domain/target.com
```
主动（DNS爆破+解析）：优先用 `subdomain_enum`（进程内DNS字典爆破，内置泛解析检测/毒IP过滤，assets[]可 `insert_assets` 落图富化）；超大字典/自定义 resolver 才用外部命令：
```bash
massdns -r /path/to/resolvers.txt -t A -o S -w output.txt \
  <(cat wordlist.txt | sed 's/$/.target.com/')
ffuf -w subdomains-wordlist.txt -u https://FUZZ.target.com \
  -mc 200,301,302,403 -H "Host: FUZZ.target.com"
cat subdomains.txt | dnsx -a -resp -o resolved.txt
```
字典：SecLists/Discovery/DNS/。
虚拟主机发现：
```bash
ffuf -w wordlist.txt -u https://target.com \
  -H "Host: FUZZ.target.com" -mc 200,301,403
job_start(command="gobuster vhost -u https://target.com -w wordlist.txt", name="vhost-brute")
```

## 3. 服务与端口发现
```bash
job_start(command="nmap -T4 -F target.com -oN ports.txt", name="fast-portscan")
cat resolved_ips.txt | nmap -iL - --open -p 80,443,8080,8443,8888,3000,5000 -oG scan.txt
cat subdomains.txt | httpx -title -tech-detect -status-code -o live_hosts.txt
job_start(command="masscan -p 80,443,8080,8443 10.0.0.0/8 --rate=1000", name="wide-portscan", timeout=600)
```

## 4. Web 技术指纹识别
```bash
whatweb https://target.com
httpx -u https://target.com -tech-detect
curl -sI https://target.com | grep -i "server\|x-powered-by\|x-generator\|cf-ray"
```
指纹：Server nginx/1.18/Apache/2.4/IIS/10.0；X-Powered-By PHP/7.4/ASP.NET；Cookie PHPSESSID/JSESSIONID/_rails_session；HTML `<!-- Drupal 9 -->`；meta `<meta name="generator" content="WordPress 6.2">`；JS `/static/js/angular.min.js`。

## 5. 端点发现
目录爆破：
```bash
ffuf -u https://target.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt \
  -mc 200,301,302,403 -t 50 -o dirs.txt
job_start(command="gobuster dir -u https://target.com -w wordlist.txt -x php,html,js,json", name="dir-brute")
feroxbuster -u https://target.com -w wordlist.txt -x php,html,txt -r
```
403/404 不丢：隐藏API常在其后；被拒前缀下FUZZ子路径/参数，先挖JS bundle端点；新注册资产未打补丁率最高，按时间跟踪。
参数发现：
```bash
arjun -u https://target.com/api/endpoint
x8 -u https://target.com/api/endpoint -w params-wordlist.txt
```
JS 源码挖掘：
```bash
gau target.com | grep '\.js$' | httpx -mc 200 | xargs -I{} curl -s {} | \
  grep -oE '"/[a-zA-Z0-9/_-]+"' | sort -u
python3 linkfinder.py -i https://target.com -d -o output.html
gau target.com | sort -u > all_urls.txt
waybackurls target.com | sort -u > wayback_urls.txt
```
API 端点：
```bash
ffuf -u https://target.com/FUZZ -w /SecLists/Discovery/Web-Content/api/api-endpoints.txt
```
Swagger/OpenAPI: /swagger.json /api-docs /openapi.json /v2/api-docs /.well-known/ /docs/；GraphQL: /graphql /gql /v1/graphql /api/graphql

## 6. 源码侦察
```bash
trufflehog git https://github.com/target-org/target-repo
gitleaks detect --source /path/to/cloned/repo
```
GitHub dork：`site:github.com "target.com" "api_key" OR "secret" OR "password"`；`site:github.com "target.com" ".env" OR "config.php" OR "db_password"`；`"target.com" extension:env`；`"target.com" filename:*.config password`；`org:target-org secret OR password OR apikey`
暴露环境文件：https://target.com/.env / .git/config / config.json / config.yaml / credentials.json / secrets.json / wp-config.php / backup.sql / backup.zip

## 7. 测试方法
深入钻研单个项目；建立公司画像（技术栈、人员、流程）；关注错误页面、管理路径、旧版本、移动 API；追踪过滤逻辑（被过滤说明功能存在且可能绕过）。
单页顺序：1.非恶意HTML标签(<h2>、<img>)→是否反射？2.不完整标签(<iframe src=//evil.com )→什么反应？3.编码→%0d、%0a、%09、<%00 4.观察输出（输入出现在哪？）5.结构相似页面测相同输入（共享代码→共享漏洞）6.移动/API端点相同参数（防护更弱）。
参数洞察：文件名→OS交互→路径遍历/CMDi；URL/位置→HTTP请求→SSRF；模板/HTML→渲染函数→SSTI；XML→解析器→XXE；SQL过滤→查询→SQLi；用户内容→存储→存储型XSS。

## 8. 漏洞赏金项目优先级研判
✓范围大(*.target.com) ✓P2/P3付费(不只RCE) ✓近期技术变更(迁移=新漏洞) ✓活跃开发(新功能=新攻击面)；×代码冻结/陈旧CVE代码库(已被领取) ×范围狭窄严格项目(攻击面小)。
优先级1 认证/密码重置/2FA→账号接管；2 文件上传/资料编辑/API端点→存储型XSS/IDOR；3 管理面板/用户管理→BFLA/权限提升；4 支付/订阅→业务逻辑；5 导入导出/模板渲染→XXE/SSTI。

## 9. Nuclei 模板
```bash
nuclei -u https://target.com -t /nuclei-templates/ -o nuclei-results.txt
nuclei -u https://target.com -t cves/ -severity critical,high
nuclei -u https://target.com -t exposures/
nuclei -u https://target.com -t misconfiguration/
cat subdomains.txt | nuclei -t exposures/ -t misconfiguration/ -o exposed.txt
```

## 10. 常见配置错误（快速收获）
```
□ CORS：Access-Control-Allow-Origin: * 且允许凭据 → CSRF + 数据窃取
□ S3 bucket 公开：curl https://target.s3.amazonaws.com/
□ 目录列表：响应包含 "Index of /"
□ .git 暴露：curl https://target.com/.git/config
□ .env 暴露：curl https://target.com/.env
□ 调试模式：生产环境中的堆栈跟踪（源码泄露）
□ 默认凭据：管理面板上的 admin:admin、admin:password
□ phpinfo.php：curl https://target.com/phpinfo.php
□ 备份文件：config.bak、database.sql.gz、app.zip
□ 启用 GraphQL introspection：POST /graphql {"query":"{__schema{types{name}}}"}
□ 管理面板：/admin /manager /console /phpmyadmin /wp-admin
```

## 11. 快速参考工具
子域名 subfinder/amass/massdns；端口 nmap/masscan；HTTP httpx；目录 ffuf/feroxbuster/gobuster；JS LinkFinder/gau/waybackurls；机密 trufflehog/gitleaks；参数 fuzz arjun/x8；漏洞 nuclei；代理 Burp Suite Pro；JWT jwt_tool；SQLi sqlmap；XSS dalfox/XSStrike；SSRF SSRFmap/Gopherus。

## 12. Java 中间件指纹矩阵
Tomcat `/manager/html`/`/manager/status`→`tomcat:tomcat`/`admin:admin`；JBoss/WildFly `/jmx-console/`/`/web-console/`→JMX MBean、WAR部署；WebLogic `/console/`/`/wls-wsat/`→7001/7002 T3/IIOP；Spring Boot Actuator `/actuator/`/`/actuator/env`/`/actuator/heapdump`→JSON端点、heap dump含机密；备选 `/actuator/jolokia`/`/actuator/gateway/routes`→Jolokia JMX桥、Gateway路由注入；Jenkins `/script`/`/manage`→Groovy控制台、cookie API token；GlassFish `/common/`/`/theme/`→4848管理端、默认空密码；Jetty `/jolokia/`→JMX；Resin `/resin-admin/`→管理面板。
Actuator：`/actuator/env`→环境变量(数据库凭据/API key)；`/actuator/heapdump`→JVM heap 内存搜密码；`/actuator/jolokia`→JMX/MBean 操纵 RCE；`/actuator/gateway/routes`→Spring Cloud Gateway SpEL 注入(CVE-2022-22947)；`/actuator/configprops`→所有配置属性；`/actuator/mappings`→URL 映射(隐藏端点)；`/actuator/beans`→所有 Spring bean；`/actuator/threaddump`→线程 dump(泄露会话 token/机密)。

## 13. 信息泄露检测清单
版本控制：`/.git/HEAD`→Git 仓库暴露；`/.svn/entries`→SVN 元数据；`/.svn/wc.db`→SVN SQLite 数据库；`/.hg/requires`→Mercurial；`/.bzr/README`→Bazaar；`/.DS_Store`→macOS 目录列表。
备份文件：`/backup.zip` `/backup.tar.gz` `/backup.sql` `/wwwroot.rar` `/www.zip` `/web.zip` `/db.sql` `/database.sql` `/dump.sql` `/config.php.bak` `/config.php~` `/config.php.swp` `/.config.php.swp` `/wp-config.php.bak` `/.env` `/.env.bak` `/.env.production`。
状态码判据：`/.git/` 返回 `403`、`/.git/HEAD` 返回 `200`→目录存在但列表被拒，高优先级暴露；逐个取文件 URL 不判死；目录 `404`→路径不存在或边缘层阻断，换命名惯例/父路径再试；`location /.git { deny all; }` 但子路径仍可直达→只挡列举不挡文件读取。
关键文件：`.git/config`(远端凭据)、`.git/logs/HEAD`(提交历史)、`.git/refs/heads/*`/`.git/packed-refs`(分支标签)、`.git/objects/**`(可重建)。恢复工具：Git=`arthaud/git-dumper`/`internetwache/GitTools`/`WangYihang/GitHacker`；SVN=`anantshri/svn-extractor`/手工`wc.db`+`pristine`；Mercurial=`sahildhar/mercurial_source_code_dumper`；`.DS_Store`=`gehaxelt/ds-store`/`lijiejie/ds_store_exp`。凭据与URL按敏感数据处理。
[insecure-source-code-management](../insecure-source-code-management/SKILL.md) · [path-traversal-lfi](../path-traversal-lfi/SKILL.md)
API调试：`/swagger-ui.html`→Swagger；`/swagger-ui/`→Swagger UI；`/api-docs`→API文档；`/graphql`→playground；`/graphiql`→GraphQL IDE；`/debug/`→调试端点；`/phpinfo.php`→PHP配置；`/server-status`/`/server-info`→Apache状态/信息；`/nginx_status`→Nginx状态。
云基础设施：`/.aws/credentials`→AWS凭据；`/.docker/config.json`→Docker认证；`/robots.txt`→禁止路径；`/sitemap.xml`→URL列表；`/crossdomain.xml`→Flash跨域策略；`/.well-known/`→well-known URI。
