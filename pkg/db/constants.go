package db

// Exploration node kinds (exploration_nodes.kind).
const (
	KindBegin   = "begin"   // DEPRECATED: legacy task root; new tasks seed an origin fact (KindFact + StateOrigin) instead
	KindGoal    = "goal"    // a task objective
	KindIntent  = "intent"  // an exploration direction (planner-generated)
	KindFact    = "fact"    // a worker's exploration result/conclusion (incl. negative results), tied to its intent
	KindFinding = "finding" // a confirmed vulnerability (report_finding), distinct from a fact
	KindHint    = "hint"
	KindDigest  = "digest" // a compressed fold of cold intents/facts (cold-digest-spec §1); lossless — members kept, restorable by id
)

// Digest node states (kind='digest'). A digest is 'active' while it renders in
// graph_overview; major compaction retires a merged-away segment to 'superseded'
// (its covers edges repointed to the new digest) — cold-digest-spec §5.1.
const (
	StateDigestActive     = "active"
	StateDigestSuperseded = "superseded"
)

// StateOrigin marks the task root fact (KindFact) seeded at task creation — the
// exploration graph's origin. Every intent traces back to it, so "an intent must
// connect to a fact" holds uniformly from the very first intent. Worker-produced
// facts never use this state, so it never collides.
const StateOrigin = "origin"

// Fact node states (kind='fact'), derived from the worker's confidence label at
// write time so the graph stops presenting an inference as hard fact:
//
//	observed (直接看到输出)                 → StateFactConfirmed
//	inferred / 未标注 / 其它取值            → StateFactCandidate
//
// Only the state is derived here; the raw label stays in payload.confidence.
// Readers that gate on trust (goal proof, re-verification, UI badges) should use
// the state, so a candidate can never be silently promoted by a missing field.
const (
	StateFactConfirmed = "confirmed" // confidence=observed
	StateFactCandidate = "candidate" // confidence=inferred or unspecified
	// StateFactDismissed 是被新证据推翻/自动翻案的旧否定结论（假设防线支柱二）。
	// 它保留节点与血缘供审计，但不再作为封路依据进入规划。
	StateFactDismissed = "dismissed"
)

// StateIntentDeleted marks an intent the user假删除(soft delete): it drops out of
// the frontier and graph_overview like other terminal states, but keeps its node
// and full lineage. The delete reason lives in exploration_nodes.delete_reason.
const StateIntentDeleted = "deleted"

// Exploration edge relations (exploration_edges.rel).
const (
	RelSpawns      = "spawns"
	RelDerivedFrom = "derived_from"
	RelYields      = "yields"
	RelProves      = "proves"
	RelCovers      = "covers" // digest --covers--> member (cold-digest-spec §1); source of truth for "which digest folds node X"
)
