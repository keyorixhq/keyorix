package auditverify

import (
	"fmt"
	"strings"
)

// `verify-audit --anchor-dir` (ADR-127 §5.4): the directories of
// export-checkpoint files the server publishes into
// (audit.anchor_publication.dir) or an operator's export-checkpoint runs
// fill. Each file is authenticated under the supplied checkpoint key and each
// --previous-checkpoint-key-file, and under every seal list the trail holds
// (none, the first record, ..., all of them). The newest that authenticates,
// by HighWaterOrder (more seals first, then the count), becomes the external
// anchor, so everything --anchor checks applies to it (a trail below its
// count or with another head hash is BROKEN; one from before a later seal is
// checked against what that seal recorded). A file that claims the key
// version the supplied key signs under but authenticates under none of the
// seal lists the trail holds is BROKEN: the trail, seal record included, was
// rolled back past an accepted loss the anchor was published under, or the
// file was altered (the rule accept-loss applies). Files signed under
// another key version, or that are not anchors, are reported and never
// trusted. When the directories hold no anchor that authenticates, the run
// cannot rule out a rollback of the whole trail and the verdict is at best
// INDETERMINATE.

// useAnchorDirs picks the external anchor from opts.AnchorDirs. It runs
// after the seal records are loaded and before the walk.
func useAnchorDirs(opts *Options, seals *loadedSeals, result *Result) {
	if len(opts.AnchorDirs) == 0 || opts.ExternalAnchor != nil {
		return
	}
	var paths []string
	for _, d := range opts.AnchorDirs {
		paths = append(paths, d.Path)
	}
	note := func(format string, a ...any) {
		result.AnchorDirNotes = append(result.AnchorDirNotes, fmt.Sprintf(format, a...))
	}
	note("anchors read from: %s", strings.Join(paths, ", "))
	if len(opts.CheckpointKey) == 0 {
		result.escalate(VerdictIndeterminate, "--anchor-dir needs --checkpoint-key-file: an anchor that cannot be authenticated is not evidence")
		return
	}
	bindings := AnchorBindings(seals.recs)
	keys := append([][]byte{opts.CheckpointKey}, opts.PreviousCheckpointKeys...)
	// currentKIDs are the key versions the supplied (current) key is known to
	// sign under: those of the anchors it authenticates and of the seal
	// records it authenticated.
	currentKIDs := map[string]bool{}
	if seals.authenticated {
		for _, r := range seals.recs {
			currentKIDs[r.KeyVersion()] = true
		}
	}
	type dirAnchor struct {
		f     *AnchorDirFile
		seals int
	}
	var (
		newest *dirAnchor
		unheld []*AnchorDirFile
		total  int
	)
	for _, d := range opts.AnchorDirs {
		if d.Ignored > 0 {
			note("%s: %d entr(ies) that are not *.json files ignored", d.Path, d.Ignored)
		}
		for i := range d.Files {
			f := &d.Files[i]
			total++
			if f.Bundle == nil {
				note("%s: not an anchor (%s)", f.Path, f.Problem)
				continue
			}
			key, k, ok := AuthenticateAnchor(f.Bundle, keys, bindings)
			switch {
			case !ok:
				unheld = append(unheld, f)
				continue
			case key == 0:
				currentKIDs[f.Bundle.KeyVersion] = true
			default:
				note("%s: authenticates under --previous-checkpoint-key-file #%d (an earlier key epoch)", f.Path, key)
			}
			if k < len(seals.recs) {
				note("%s: exported under %d of the trail's %d seal(s), before a later accepted loss", f.Path, k, len(seals.recs))
			}
			if newest == nil || anchorDirNewer(f.Bundle, k, newest.f.Bundle, newest.seals) {
				newest = &dirAnchor{f: f, seals: k}
			}
		}
	}
	for _, f := range unheld {
		if seals.problem == "" && currentKIDs[f.Bundle.KeyVersion] {
			result.escalate(VerdictBroken, fmt.Sprintf("--anchor-dir: anchor %s claims the key version %q the supplied checkpoint key signs under, but authenticates under none of the %d seal list(s) the trail holds, so it is signed under a seal list this database does not hold: the trail, seal record included, was rolled back past an accepted loss, or the file was altered",
				f.Path, f.Bundle.KeyVersion, len(bindings)))
		}
		note("%s: does not authenticate under the supplied checkpoint key(s) and any seal list the trail holds (another key epoch, or altered); not trusted", f.Path)
	}
	if newest == nil {
		reason := fmt.Sprintf("--anchor-dir: none of the %d file(s) in %s is an anchor that authenticates under the supplied checkpoint key(s) and a seal list the trail holds, so a rollback of the whole trail cannot be ruled out", total, strings.Join(paths, ", "))
		result.escalate(VerdictIndeterminate, reason)
		return
	}
	note("newest authenticated anchor: %s (%d events, head #%d, %d seal(s))", newest.f.Path, newest.f.Bundle.ChainedEvents, newest.f.Bundle.HeadID, newest.seals)
	opts.ExternalAnchor = newest.f.Bundle
	opts.ExternalAnchorSHA256 = newest.f.SHA256
}

// anchorDirNewer orders anchors exported under aSeals and bSeals seal
// records by HighWaterOrder (more seals first, then the certified count),
// then by head id.
func anchorDirNewer(a *ExternalAnchorBundle, aSeals int, b *ExternalAnchorBundle, bSeals int) bool {
	if o := HighWaterOrder(&Checkpoint{Seals: aSeals, ChainedEvents: a.ChainedEvents}, &Checkpoint{Seals: bSeals, ChainedEvents: b.ChainedEvents}); o != 0 {
		return o > 0
	}
	return a.HeadID > b.HeadID
}
