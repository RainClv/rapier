# BloodHound 攻击路径与 Cypher 查询

> **加载判据**：当需要常见 BloodHound 攻击路径、供 Neo4j 使用的自定义 Cypher 查询以及链路分析技术时加载本文档。
## 1. BLOODHOUND 数据采集最佳实践

### 采集方式对比

| 方式 | 速度 | 噪音 | 数据 |
|---|---|---|---|
| `DCOnly` | 快 | 低 | 用户、组、信任关系、ACL（仅从 DC 获取） |
| `All` | 慢 | 高 | 全部内容，包括会话与本地组 |
| `Session` | 中 | 中 | 已登录用户的会话（需多次运行） |
| `ACL` | 中 | 低 | 仅 ACL 数据 |
| `ObjectProps` | 快 | 低 | 对象属性（描述等） |

### 隐蔽采集

```bash
# 最小噪音 —— 仅从 DC 查询
bloodhound-python -d domain.com -u user -p pass -c DCOnly -dc DC01.domain.com

# 随时间逐步补充会话
bloodhound-python -d domain.com -u user -p pass -c Session -dc DC01.domain.com

# 避免 SMB 枚举（噪音最大）
SharpHound.exe -c DCOnly,ACL --excludedc --stealth
```## 2. 必备 CYPHER 查询

### 2.1 查找通往域管理员的所有路径

```cypher
MATCH p=shortestPath((n)-[*1..]->(m:Group))
WHERE m.name STARTS WITH "DOMAIN ADMINS"
AND n.owned = true
RETURN p
```

### 2.2 查找拥有 DCSync 权限的用户

```cypher
MATCH p=(n)-[:MemberOf|GetChanges*1..]->(d:Domain)
MATCH p2=(n)-[:MemberOf|GetChangesAll*1..]->(d)
WHERE n:User OR n:Group
RETURN n.name
```

### 2.3 可 Kerberoast 且存在通往 DA 路径的用户

```cypher
MATCH (u:User {hasspn:true})
MATCH p=shortestPath((u)-[*1..]->(g:Group))
WHERE g.name STARTS WITH "DOMAIN ADMINS"
RETURN u.name, length(p) AS hops
ORDER BY hops ASC
```

### 2.4 具有危险 ACL 的用户

```cypher
MATCH p=(n:User)-[r:GenericAll|GenericWrite|WriteDacl|WriteOwner|ForceChangePassword]->(m)
WHERE NOT n.name STARTS WITH "DVTA"
RETURN n.name AS attacker, type(r) AS permission, m.name AS target
```

### 2.5 查找启用无约束委派的计算机

```cypher
MATCH (c:Computer {unconstraineddelegation:true})
WHERE NOT c.name STARTS WITH "DC"
RETURN c.name
```

### 2.6 查找可 AS-REP Roast 的用户

```cypher
MATCH (u:User {dontreqpreauth:true})
RETURN u.name, u.description
```

### 2.7 域用户为本地管理员的计算机

```cypher
MATCH p=(g:Group {name:"DOMAIN USERS@DOMAIN.COM"})-[:AdminTo]->(c:Computer)
RETURN c.name
```

### 2.8 查找所有 GPO 控制者

```cypher
MATCH p=(n)-[r:GenericAll|GenericWrite|WriteOwner|WriteDacl]->(g:GPO)
RETURN n.name AS controller, g.name AS gpo, type(r) AS permission
```

### 2.9 从已控制节点到高价值目标的最短路径

```cypher
MATCH p=shortestPath((n {owned:true})-[*1..]->(m {highvalue:true}))
RETURN p
```

### 2.10 查找 LAPS 读取者

```cypher
MATCH p=(n)-[:ReadLAPSPassword]->(c:Computer)
RETURN n.name AS reader, c.name AS computer
```## 3. 常见攻击路径模式

### 模式 1：嵌套组成员关系 → DA

```
lowpriv_user
  └── MemberOf → IT-Support
        └── MemberOf → Server-Admins
              └── MemberOf → Domain Admins
```

```cypher
MATCH p=(u:User {name:"LOWPRIV@DOMAIN.COM"})-[:MemberOf*1..5]->(g:Group {name:"DOMAIN ADMINS@DOMAIN.COM"})
RETURN p
```

### 模式 2：ACL 链 → GenericAll → 重置密码 → DA

```
lowpriv_user
  └── GenericWrite → helpdesk_user
        └── GenericAll → svc_admin（DA 成员）
              └── ForceChangePassword → 重置密码 → DA
```

### 模式 3：WriteDACL → DCSync

```
lowpriv_user
  └── 对域对象拥有 WriteDACL
        └── 授予自己 GetChanges + GetChangesAll
              └── DCSync → 获取全部域哈希
```

### 模式 4：滥用 GPO → DC 上的本地管理员

```
lowpriv_user
  └── 对链接到 "Domain Controllers" OU 的 GPO 拥有 GenericWrite
        └── 通过 GPO 添加计划任务
              └── 任务在 DC 上运行 → 获得 DC 上的 SYSTEM
```

### 模式 5：LAPS + 本地管理员 → 会话劫持

```
lowpriv_user
  └── 对 TARGET_SERVER 拥有 ReadLAPSPassword
        └── TARGET_SERVER 上的本地管理员
              └── TARGET_SERVER 上存在域管理员会话
                    └── 转储凭据 → 获取 DA 哈希
```## 4. 面向特定场景的自定义 BLOODHOUND 查询

### 查找描述字段中含密码的用户

```cypher
MATCH (u:User)
WHERE u.description =~ '(?i).*(pass|pwd|cred|secret).*'
RETURN u.name, u.description
```

### 查找两个节点之间的所有 ACL 路径

```cypher
MATCH p=allShortestPaths((a)-[r*1..7]->(b))
WHERE a.name = "LOWPRIV@DOMAIN.COM"
AND b.name = "DOMAIN ADMINS@DOMAIN.COM"
AND ALL(rel IN relationships(p) WHERE type(rel) IN
  ["GenericAll","GenericWrite","WriteDacl","WriteOwner","ForceChangePassword",
   "AddMember","MemberOf","AdminTo","HasSession","CanRDP","CanPSRemote"])
RETURN p
```

### 高价值目标识别

```cypher
MATCH (n)
WHERE n.highvalue = true
RETURN labels(n)[0] AS type, n.name AS target
ORDER BY type
```

### 查找拥有管理权限的可 Kerberoast 服务账号

```cypher
MATCH (u:User {hasspn:true})-[:AdminTo]->(c:Computer)
RETURN u.name AS service_account, collect(c.name) AS admin_on
```

### 信任机器账号进行委派的计算机

```cypher
MATCH (c1:Computer)-[:AllowedToDelegate]->(c2:Computer)
RETURN c1.name AS delegator, c2.name AS target
```## 5. BLOODHOUND CE（社区版）提示

### API 查询（BloodHound CE）

```bash
# 通过 API 列出可用攻击路径
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://bloodhound.local/api/v2/attack-paths" | jq

# 获取指定域的攻击路径发现结果
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://bloodhound.local/api/v2/domains/$DOMAIN_ID/attack-path-findings" | jq
```

### 将节点标记为已控制

```cypher
# 标记已攻陷用户
MATCH (u:User {name:"COMPROMISED@DOMAIN.COM"})
SET u.owned = true
RETURN u.name
```

### 标记高价值目标

```cypher
# 标记自定义高价值目标
MATCH (c:Computer {name:"SQLSERVER01.DOMAIN.COM"})
SET c.highvalue = true
RETURN c.name
```## 6. 攻击路径决策流程

```
BloodHound 数据已采集并导入
│
├── 标记已控制的主体（已攻陷的用户/计算机）
│
├── 运行"从已控制节点到 DA 的最短路径"
│   ├── 找到直达路径？→ 沿链路推进
│   │   ├── ACL 边 → 按 SKILL.md §3 利用
│   │   ├── Session 边 → 在该主机上转储凭据
│   │   └── AdminTo 边 → 横向移动到该主机
│   └── 未找到路径？
│       ├── 运行自定义查询（§4）寻找非显而易见的路径
│       ├── 检查可 Kerberoast → 高价值目标路径（§2.3）
│       └── 查找 LAPS 读取者 → 本地管理员链（§2.10）
│
├── 完全没有通往 DA 的路径？
│   ├── 检查通往其他高价值目标的路径
│   ├── 扩大攻击面：攻陷更多用户/主机
│   ├── 重新采集会话数据（会话会随时间变化）
│   └── 查找跨域信任路径
│
└── 存在多条路径？
    ├── 优先：ForceChangePassword（最干净）
    ├── 其次：Shadow Credentials（可回滚）
    ├── 再次：定向 Kerberoast（若可破解）
    └── 避免：加入 Domain Admins（噪音大）
```
