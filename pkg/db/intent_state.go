package db

// Intent lifecycle states. open → running → done/blocked/exhausted/stopped;
// paused is a recoverable parking state, and deleted is a soft-delete terminal
// state that keeps the node for lineage. Keep these strings in sync with the
// engine's transition calls and the UI's state filters.
const (
	IntentStateOpen      = "open"
	IntentStateRunning   = "running"
	IntentStatePaused    = "paused"
	IntentStateDone      = "done"
	IntentStateBlocked   = "blocked"
	IntentStateExhausted = "exhausted"
	IntentStateStopped   = "stopped"
	IntentStateDeleted   = "deleted"
)

// IsTerminalIntentState reports whether a state ends the worker lifecycle and
// stamps completed_at. It mirrors the boundary in SetIntentState /
// CompareAndSetIntentState. deleted also closes an intent but is stamped by the
// soft-delete path itself.
func IsTerminalIntentState(state string) bool {
	switch state {
	case IntentStateDone, IntentStateBlocked, IntentStateExhausted, IntentStateStopped:
		return true
	}
	return false
}

// IsReopenableIntentState reports whether a "重跑" may flip the intent back to
// open. done/open/running/paused are deliberately excluded.
func IsReopenableIntentState(state string) bool {
	switch state {
	case IntentStateBlocked, IntentStateExhausted, IntentStateStopped:
		return true
	}
	return false
}

// IsDeletableIntentState reports whether the soft-delete path accepts the state.
func IsDeletableIntentState(state string) bool {
	switch state {
	case IntentStateOpen, IntentStateRunning, IntentStatePaused:
		return true
	}
	return false
}
