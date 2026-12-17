package server

// 自保护的 shell 侧补口（薄封装）。
//
// http_request / session_login 这类领域执行器在传输层挂了 db.SelfProtectDialControl
// （见 db/selfprotect.go），打不到平台自己。但 worker 手里还有 Bash：
// `curl http://127.0.0.1:8091/` 根本不经过那层守卫。
// 实测在本地靶场任务里就发生过——
// http_request 被明确拒绝「平台自身服务地址」，紧接着同一条意图用 Bash curl 拿到了
// 200，把控制台的首页与 /function/tasks 都读了出来。因此这里在 PreToolUse 上按命令
// 文本补一层静态拦截，口径与传输层一致：本机 host + 平台自身端口 = 永不放开。
//
// 判定实现已下沉到 db.CheckShellSelfTarget（体检报告 P1-2），agent 侧 startJob
// 复用同一函数——它是所有 shell 作业的唯一收口，避免钩子按工具名枚举漏掉 job_start。

import "github.com/RainClv/rapier/pkg/db"

// shellSelfTargetVerdict 保留原名，供 server 侧钩子与既有测试使用。
// 实际判定走 db 包的唯一实现，确保 server 钩子与 agent startJob 口径一致。
func shellSelfTargetVerdict(command string) db.SelfProtectVerdict {
	return db.CheckShellSelfTarget(command)
}

// shellHygieneVerdict 是行为纪律侧的薄封装（后台逃逸 / curl 跳校验）。
// 与自保护分开：自保护的语义是"永不放开"，纪律是可以按提示换通道重做的。
func shellHygieneVerdict(command string) db.SelfProtectVerdict {
	return db.CheckShellHygiene(command)
}
