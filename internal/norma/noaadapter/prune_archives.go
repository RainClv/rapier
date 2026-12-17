package noaadapter

import (
	"os"
	"path/filepath"
	"time"
)

// ArchivePruneReport counts what one retention pass reclaimed.
//
// Missing is tracked separately from Blocks on purpose: a block whose file was
// already gone still gets marked pruned (otherwise every later pass retries the
// same lookup forever), but it reclaimed no bytes and must not be reported as a
// win.
type ArchivePruneReport struct {
	Blocks  int
	Bytes   int64
	Missing int
}

// PruneArchives reclaims archive files for blocks that are older than cutoff and
// no longer part of the session's active view.
//
// Why only inactive blocks: an active block's summary is in the request right
// now, so its pointer has to keep working. Inactive ones are already outside the
// view; their originals are the tail of the session's history, which is exactly
// what a retention window is supposed to bound.
//
// The summary always survives. What is reclaimed is the original text, and the
// block records that in ArchivePrunedAt while both path fields are cleared —
// pointing at a deleted file would be worse than saying "pruned", because the
// model would spend a tool call to discover the loss.
//
// Idempotent: a block that already carries ArchivePrunedAt is skipped, so a
// sweep that runs every few hours costs a directory read, not work.
func PruneArchives(o Options, cutoff, now time.Time) (ArchivePruneReport, error) {
	var rep ArchivePruneReport
	if o.ArchiveBaseDir == "" || o.SessionID == "" {
		return rep, ErrNoArchiveDir
	}
	root := filepath.Join(o.ArchiveBaseDir, o.SessionID)
	store := NewStateStore(root)
	st, err := store.Load(o.SessionID, root)
	if err != nil {
		return rep, err
	}
	if len(st.Blocks) == 0 {
		return rep, nil
	}

	changed := false
	for i := range st.Blocks {
		b := &st.Blocks[i]
		// Active blocks are in the view; pruned ones are already done; an
		// unknown creation time is not evidence of age.
		if b.Active || b.ArchivePrunedAt > 0 || b.CreatedAt == 0 {
			continue
		}
		if !time.Unix(b.CreatedAt, 0).Before(cutoff) {
			continue
		}
		path := b.ArchivePath
		if path == "" && b.ArchiveRel != "" {
			path = filepath.Join(root, b.ArchiveRel)
		}
		var size int64
		if path != "" {
			info, statErr := os.Stat(path)
			switch {
			case statErr == nil:
				size = info.Size()
				if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
					// Transient (permissions, busy): leave the block unmarked so
					// the next pass can retry instead of forgetting the file.
					continue
				}
			case os.IsNotExist(statErr):
				rep.Missing++
			default:
				continue
			}
		}
		b.ArchivePath = ""
		b.ArchiveRel = ""
		b.ArchivePrunedAt = now.Unix()
		rep.Blocks++
		rep.Bytes += size
		changed = true
	}
	if !changed {
		return rep, nil
	}
	if err := store.Save(st); err != nil {
		return rep, err
	}
	return rep, nil
}
