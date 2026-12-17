package tool

// 工具分类的单一事实源。
//
// 背景：工具页原来在 web/src/.../tools/page.tsx 里维护一份 TOOL_GROUP_BY_KEY，
// 与 Go 侧的工具定义完全分离。新增工具时要在两处各加一行，漏掉就落到「未归类」；
// 而我实测有 7 个已存在的工具（kb_search / subdomain_enum / login_check /
// waf_probe / import_scan / recall_memory / record_memory）从未被映射过。
//
// 这里把分类挪到与工具 key 同一侧（Go），由 /api/tools 下发给前端。前端保留一份
// 同名兜底表，只用于未知 key（自定义工具、尚未发版的新工具）——不再重复维护。
//
// 分组语义沿用工具页的「人怎么理解一轮渗透作业」视角，而非代码文件位置：
//
//	recon       看清目标：资产、攻击面、跨任务回看、被动情报、长期记忆召回
//	execute     动手验证：原生请求、登录态、作业、扫描、确定性判定
//	record      写回图谱：漏洞、事实、目标、意图与纠偏
//	orchestrate 跨任务：起停任务、任务图、派发与收敛、证据绑定
//	platform    改平台自身：技能、自定义工具、MCP、按 host 删资产
//
// 空字符串表示未归类：调用方应把它显示成「未归类」，而不是隐藏该工具。
const (
	CategoryRecon       = "recon"
	CategoryExecute     = "execute"
	CategoryRecord      = "record"
	CategoryOrchestrate = "orchestrate"
	CategoryPlatform    = "platform"
	CategoryOther       = "other"
)

// categoryByKey 覆盖内置工具 + host 工具（编排/平台/流量/复测）的全部已知 key。
// key 与 ToolSeed.Key / CoreTool.Name() 完全一致，不做别名。
var categoryByKey = map[string]string{
	// 感知与侦察
	"add_company_scope":          CategoryRecon,
	"audit_diff":                 CategoryRecon,
	"scan_source_tree":           CategoryRecon,
	"expand_digest":              CategoryRecon,
	"get_finding_retest_context": CategoryRecon,
	"get_worker_output":          CategoryRecon,
	"get_worker_trace":           CategoryRecon,
	"graph_overview":             CategoryRecon,
	"js_audit":                   CategoryRecon,
	"kb_search":                  CategoryRecon,
	"list_assets":                CategoryRecon,
	"list_companies":             CategoryRecon,
	"list_facts":                 CategoryRecon,
	"list_findings":              CategoryRecon,
	"list_goals":                 CategoryRecon,
	"list_untested_assets":       CategoryRecon,
	"node_detail":                CategoryRecon,
	"passive_recon":              CategoryRecon,
	"recall_memory":              CategoryRecon,
	"search_all_worker_traces":   CategoryRecon,
	"subdomain_enum":             CategoryRecon,
	"takeover_check":             CategoryRecon,
	"traffic_get":                CategoryRecon,
	"traffic_search":             CategoryRecon,

	// 执行与验证
	// 后渗透：登记/收证类（不执行命令，但属主动后渗透面，归入 execute）。
	"postex_session_register":     CategoryExecute,
	"postex_session_close":        CategoryExecute,
	"postex_cmd_record":           CategoryExecute,
	"postex_webshell_register":    CategoryExecute,
	"postex_credential_store":     CategoryExecute,
	"postex_foothold_register":    CategoryExecute,
	"postex_foothold_cleanup":     CategoryExecute,
	"postex_loot_record":          CategoryExecute,
	"postex_status":               CategoryExecute,
	"postex_channel_open":         CategoryExecute,
	"postex_evasion_assert":       CategoryExecute,
	"checkpoint_status":           CategoryRecord,
	"checkpoint_mark":             CategoryRecord,
	// 平台自身产物维护：只清理本任务工作目录内的中间垃圾，不触碰目标。
	"cleanup_artifacts":           CategoryPlatform,
	"honeypot_probe":              CategoryExecute,
	"browser_xss_assert":          CategoryExecute,
	"finding_check_history":       CategoryRecon,
	"http_request":                CategoryExecute,
	"import_scan":                 CategoryExecute,
	"import_assets":               CategoryExecute,
	"job_output":                  CategoryExecute,
	"job_start":                   CategoryExecute,
	"job_status":                  CategoryExecute,
	"job_stop":                    CategoryExecute,
	"login_check":                 CategoryExecute,
	"nuclei_parse":                CategoryExecute,
	"poc_scaffold":                CategoryExecute,
	"race_burst":                  CategoryExecute,
	"orchestrate_python":          CategoryExecute,
	"read_output":                 CategoryExecute,
	"replay_finding_evidence":     CategoryExecute,
	"scan_sensitive_data":         CategoryExecute,
	"scan_with_nuclei":            CategoryExecute,
	"session_list":                CategoryExecute,
	"session_login":               CategoryExecute,
	"session_logout":              CategoryExecute,
	"validate_finding":            CategoryExecute,
	"detect_saturation":           CategoryExecute, // 判据工具：测点饱和检测（零推理、不访问目标）
	"verify_cell":                 CategoryExecute, // 判据工具：coverage 收敛抽查（零推理判定，不改 cell）
	"verify_control_differential": CategoryExecute,
	"verify_patch":                CategoryExecute,
	"waf_probe":                   CategoryExecute,

	// 记录与上报（写回探索图/库的结论类工具）
	"add_hint":                     CategoryRecord,
	"add_intent":                   CategoryRecord,
	"add_task_scope":               CategoryRecord,
	"goal_met":                     CategoryRecord,
	"insert_assets":                CategoryRecord,
	"prove_goal":                   CategoryRecord,
	"record_fact":                  CategoryRecord,
	"record_finding_retest_result": CategoryRecord,
	"record_memory":                CategoryRecord,
	"record_review_verdict":        CategoryRecord,
	"report_finding":               CategoryRecord,
	"set_constraints":              CategoryRecord,
	"set_goals":                    CategoryRecord,

	// 编排与调度
	"add_task_hint":             CategoryOrchestrate,
	"bind_finding_traffic":      CategoryOrchestrate,
	"finding_report_context":    CategoryOrchestrate,
	"get_finding_traffic":       CategoryOrchestrate,
	"get_task_graph":            CategoryOrchestrate,
	"get_task_node_detail":      CategoryOrchestrate,
	"get_task_worker_trace":     CategoryOrchestrate,
	"kill_work":                 CategoryOrchestrate, // 控制面：终止 work，不写图（曾误归 record）
	"set_task_phase":            CategoryOrchestrate,
	"check_phase_gate":          CategoryOrchestrate,
	"advance_task_phase":        CategoryOrchestrate,
	"recommend_next_phase":      CategoryOrchestrate,
	"check_report_evidence":     CategoryOrchestrate,
	"prepare_report_snapshot":   CategoryOrchestrate,
	"render_report":             CategoryOrchestrate,
	"list_llm_profiles":         CategoryOrchestrate,
	"list_task_findings":        CategoryOrchestrate,
	"list_task_worker_traces":   CategoryOrchestrate,
	"list_tasks":                CategoryOrchestrate,
	"pause_task":                CategoryOrchestrate,
	"search_task_worker_traces": CategoryOrchestrate,
	"spawn_task":                CategoryOrchestrate,
	"steer_work":                CategoryOrchestrate, // 控制面：向 work 注入指导，不写图（曾误归 record）
	"update_finding_report":     CategoryOrchestrate,
	// 单入口目标编排（goal_* + M7 转发工具）
	"goal_open":          CategoryOrchestrate,
	"goal_plan":          CategoryOrchestrate,
	"goal_status":        CategoryOrchestrate,
	"goal_settle":        CategoryOrchestrate,
	"goal_abort":         CategoryOrchestrate,
	"steer_task_work":    CategoryOrchestrate,
	"regenerate_report":  CategoryOrchestrate,
	"retest_finding":     CategoryOrchestrate,

	// 平台操作
	"create_custom_tool":    CategoryPlatform,
	"create_mcp":            CategoryPlatform,
	"create_skill":          CategoryPlatform,
	"delete_assets_by_host": CategoryPlatform,
	"update_custom_tool":    CategoryPlatform,
	"update_mcp":            CategoryPlatform,
	"update_skill_file":     CategoryPlatform,
}

// CategoryOf 返回工具 key 的分组 id；未知 key 返回空字符串。
// 调用方负责把空值显示成「未归类」——绝不能因此隐藏工具。
func CategoryOf(key string) string { return categoryByKey[key] }

// Categories 返回分组 id 的稳定顺序，供文档/校验使用。
func Categories() []string {
	return []string{CategoryRecon, CategoryExecute, CategoryRecord, CategoryOrchestrate, CategoryPlatform, CategoryOther}
}
