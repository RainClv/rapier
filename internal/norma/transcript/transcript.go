// Package transcript persists a conversation to an append-only JSONL log on
// disk and reconstructs it for resume. The main session is written to
// <dir>/<sessionID>.jsonl; each
// subagent is written to its own sidechain file under
// <dir>/<sessionID>/subagents/agent-<agentID>.jsonl, so subagent tokens are
// counted and stored separately (aggregate them offline if needed).
//
// The log is the full-fidelity history: every user/assistant/tool message is
// recorded as it is born. When compaction inserts a boundary, the post-boundary
// working set — the boundary marker, the summary, and the kept recent tail — is
// ALSO persisted as messages, so a cold-start resume restores the COMPACTED view
// (via llm.MessagesForAPI, which slices from the last boundary) instead of
// replaying raw history and re-summarizing. The kept tail
// is re-recorded after the boundary (it also exists earlier as births); only the
// post-boundary copy reaches the model. Lightweight working-set edits that do not
// add a boundary (MicroCompact tool-result clearing) stay ephemeral and
// are not persisted. A separate Type=="boundary" record is written for
// observability and is skipped during reconstruction.
package transcript

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/RainClv/rapier/internal/norma/llm"
)

// Record is one line of a JSONL transcript.
type Record struct {
	UUID        string `json:"uuid"`
	ParentUUID  string `json:"parent_uuid,omitempty"`
	SessionID   string `json:"session_id"`
	AgentID     string `json:"agent_id,omitempty"`
	IsSidechain bool   `json:"is_sidechain,omitempty"`
	// WriterID tags which Writer instance produced the record. Rollback uses
	// it to remove only this writer's tail records and leave interleaved
	// records from other writers intact. Optional: older records lack it.
	WriterID  string            `json:"writer_id,omitempty"`
	Timestamp string            `json:"timestamp"`
	Type      string            `json:"type"` // "message" | "boundary"
	Message   *llm.Message      `json:"message,omitempty"`
	Usage     *llm.Usage        `json:"usage,omitempty"`    // assistant turns only
	Boundary  *llm.BoundaryMeta `json:"boundary,omitempty"` // Type=="boundary"
}

// Store is a directory of session transcripts.
type Store struct {
	dir string
	mu  sync.Mutex // serializes appends across writers in this process
}

// NewStore returns a Store rooted at dir (created lazily on first write).
func NewStore(dir string) *Store { return &Store{dir: dir} }

// MainPath is the JSONL file for a top-level session.
func (s *Store) MainPath(sessionID string) string {
	return filepath.Join(s.dir, sessionID+".jsonl")
}

// AgentPath is the sidechain JSONL file for a subagent of a session.
func (s *Store) AgentPath(sessionID, agentID string) string {
	return filepath.Join(s.dir, sessionID, "subagents", "agent-"+agentID+".jsonl")
}

// Append writes records to path as JSONL, creating parent directories. It is
// safe for concurrent use within the process.
func (s *Store) Append(path string, recs ...Record) error {
	if len(recs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for _, r := range recs {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}
	return w.Flush()
}

// Load reads all records from a transcript file. A missing file yields no
// records and no error (a fresh session).
func (s *Store) Load(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var recs []Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024*1024) // tolerate large tool results
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var r Record
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("transcript: corrupt line: %w", err)
		}
		recs = append(recs, r)
	}
	return recs, sc.Err()
}

// Messages reconstructs the raw conversation and cumulative usage from records.
// Boundary records are skipped — the working set is rebuilt by compaction on the
// next turn, not replayed from disk.
func Messages(recs []Record) ([]llm.Message, llm.Usage) {
	var msgs []llm.Message
	var total llm.Usage
	for _, r := range recs {
		if r.Type == "boundary" || r.Message == nil {
			continue
		}
		msgs = append(msgs, *r.Message)
		if r.Usage != nil {
			total.Add(*r.Usage)
		}
	}
	return msgs, total
}

// LastUUID returns the UUID of the last record, for continuing the parent chain.
func LastUUID(recs []Record) string {
	if len(recs) == 0 {
		return ""
	}
	return recs[len(recs)-1].UUID
}

// Writer binds a Store, a file path, and a session/agent identity, assigning a
// UUID and parent link to each record. It satisfies harness.Recorder. Append
// errors are retained (see Err) rather than panicking, so a failing disk
// degrades to in-memory operation instead of crashing the agent loop.
type Writer struct {
	store       *Store
	path        string
	sessionID   string
	agentID     string
	isSidechain bool

	mu   sync.Mutex
	last string
	now  func() time.Time
	err  error

	// rollbackMu serializes Snapshot/Rollback against each other and against
	// this writer's own appends: a record written while a rollback is in
	// flight must not land in the truncated region. Lock order is always
	// rollbackMu -> mu -> store.mu.
	rollbackMu sync.Mutex
	// own is the id this writer stamps on every record. Rollback removes
	// only records carrying this id; a second Writer on the same file has a
	// different id and counts as external.
	own string
}

// NewWriter returns a Writer for a fresh transcript file. agentID == "" writes
// the main session file; a non-empty agentID writes a subagent sidechain.
func (s *Store) NewWriter(sessionID, agentID string) *Writer {
	w := &Writer{store: s, sessionID: sessionID, agentID: agentID, now: time.Now}
	if agentID == "" {
		w.path = s.MainPath(sessionID)
	} else {
		w.path = s.AgentPath(sessionID, agentID)
		w.isSidechain = true
	}
	w.own = newID()
	return w
}

// ResumeWriter returns a Writer that continues an existing main-session file,
// chaining new records after lastUUID.
func (s *Store) ResumeWriter(sessionID, lastUUID string) *Writer {
	w := s.NewWriter(sessionID, "")
	w.last = lastUUID
	return w
}

// Err returns the first append error encountered, if any.
func (w *Writer) Err() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

// WriterSnapshot captures the append position and parent-link state of a
// Writer at the start of a turn, so records written by an aborted turn can be
// removed and the chain pointer restored.
type WriterSnapshot struct {
	offset int64
	last   string
	err    error
}

// Snapshot records the current transcript file size and parent link.
func (w *Writer) Snapshot() WriterSnapshot {
	w.rollbackMu.Lock()
	defer w.rollbackMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	snap := WriterSnapshot{last: w.last, err: w.err}
	if fi, err := os.Stat(w.path); err == nil {
		snap.offset = fi.Size()
	}
	return snap
}

// Rollback removes the records THIS writer appended since snap, and restores
// the parent link. It scans the file tail after snap and drops every record
// carrying this writer's id; records from other writers are preserved and
// re-parented onto the nearest surviving predecessor. The rewrite is atomic
// (temp file + rename), so a crash never leaves a half-written transcript.
func (w *Writer) Rollback(snap WriterSnapshot) {
	w.rollbackMu.Lock()
	defer w.rollbackMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	w.truncateOwnTail(snap)
	// w.last is set by truncateOwnTail: snap.last when nothing external
	// survived, or the last surviving record when external records remain.
	w.err = snap.err
}

// truncateOwnTail removes the records this writer appended after snap, wherever
// they sit in the tail. Records written by other writers stay; if one of them
// was parented to a dropped record its ParentUUID is re-pointed at the nearest
// surviving predecessor so the chain stays walkable. The rewrite is atomic
// (temp file + rename) so a crash never leaves a half-written transcript.
func (w *Writer) truncateOwnTail(snap WriterSnapshot) {
	snapOffset := snap.offset
	f, err := os.Open(w.path)
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() <= snapOffset {
		return
	}
	// Only read the tail: transcripts can hold very large tool results, and
	// loading the whole file on every aborted turn is wasteful.
	tail, err := io.ReadAll(io.NewSectionReader(f, snapOffset, fi.Size()-snapOffset))
	if err != nil {
		return
	}
	lines := splitLines(tail)
	if len(lines) == 0 {
		return
	}
	type tailRec struct {
		raw []byte
		rec Record
		ok  bool // json.Unmarshal succeeded; only then may ParentUUID be rewritten
	}
	recs := make([]tailRec, 0, len(lines))
	dropped := false
	for _, line := range lines {
		var r Record
		if err := json.Unmarshal(line, &r); err != nil {
			// Corrupt line: keep verbatim, never re-marshal it.
			recs = append(recs, tailRec{raw: line})
			continue
		}
		if w.isOwnRecord(r) {
			dropped = true
			continue
		}
		recs = append(recs, tailRec{raw: line, rec: r, ok: true})
	}
	if !dropped {
		return
	}
	w.last = snap.last
	if len(recs) == 0 {
		if snapOffset == 0 {
			_ = os.Remove(w.path)
		} else {
			_ = os.Truncate(w.path, snapOffset)
		}
		return
	}
	// Re-chain the surviving external records so none points at a dropped UUID.
	// The writer's own chain pointer moves to the surviving tail, so the next
	// record it appends parents on the last kept record (the external one),
	// not on a UUID that no longer exists on disk.
	lastKept := snap.last
	tmp, err := os.CreateTemp(filepath.Dir(w.path), ".transcript-rollback-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	// Stream the untouched prefix straight from the source file instead of
	// buffering it in memory alongside the tail.
	if _, err := io.CopyN(tmp, f, snapOffset); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	for i := range recs {
		r := recs[i]
		if r.ok && r.rec.ParentUUID != lastKept {
			r.rec.ParentUUID = lastKept
			if b, merr := json.Marshal(r.rec); merr == nil {
				r.raw = b
			}
		}
		if _, err := tmp.Write(r.raw); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return
		}
		if _, err := tmp.Write([]byte{'\n'}); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return
		}
		if r.ok {
			lastKept = r.rec.UUID
		}
	}
	if lastKept != snap.last {
		w.last = lastKept
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return
	}
	if err := os.Rename(tmpName, w.path); err != nil {
		_ = os.Remove(tmpName)
	}
}

// splitLines returns the non-empty lines of b without their trailing newline.
func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] == '\n' {
			if i > start {
				out = append(out, b[start:i])
			}
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

// isOwnRecord reports whether r was written by this Writer instance. Records
// written before this feature existed carry no marker and are treated as
// external (never truncated), which is the conservative choice.
func (w *Writer) isOwnRecord(r Record) bool {
	return r.WriterID != "" && r.WriterID == w.own
}

func (w *Writer) write(r Record) {
	w.rollbackMu.Lock()
	defer w.rollbackMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	r.SessionID = w.sessionID
	r.AgentID = w.agentID
	r.IsSidechain = w.isSidechain
	r.WriterID = w.own
	r.UUID = newID()
	r.ParentUUID = w.last
	r.Timestamp = w.now().UTC().Format(time.RFC3339Nano)
	if err := w.store.Append(w.path, r); err != nil {
		if w.err == nil {
			w.err = err
		}
		return
	}
	w.last = r.UUID
}

// RecordMessage persists a conversation message. usage is attributed to this
// turn (zero for non-assistant messages).
func (w *Writer) RecordMessage(m llm.Message, usage llm.Usage) {
	rec := Record{Type: "message", Message: &m}
	if usage != (llm.Usage{}) {
		u := usage
		rec.Usage = &u
	}
	w.write(rec)
}

// RecordBoundary persists a compaction boundary for observability.
func (w *Writer) RecordBoundary(meta llm.BoundaryMeta) {
	m := meta
	w.write(Record{Type: "boundary", Boundary: &m})
}

// newID returns a random 128-bit hex identifier.
func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand should never fail; fall back to a time-based id to stay unique-ish.
		return hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(b[:])
}

// NewSessionID returns a fresh session identifier.
func NewSessionID() string { return newID() }

// NewAgentID returns a fresh subagent identifier.
func NewAgentID() string { return newID() }
