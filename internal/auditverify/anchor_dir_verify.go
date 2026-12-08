package auditverify

import (
	"fmt"
	"strings"
)

// `verify-audit --anchor-dir` (ADR-127 §5.4): the directories of
// export-checkpoint files the server publishes into
// (audit.anchor_publication.dir) or an operator's export-checkpoint runs
// fill. The newest anchor that authenticates under the supplied checkpoint
// key and the trail's current seal list becomes the external anchor, so
// everything --anchor checks applies to it (a trail below its count or with
// another head hash is BROKEN). Files signed under another key version or
// seal list, or that are not anchors, are reported and never trusted. When
// the directories hold no anchor that authenticates, the run cannot rule out
// a rollback of the whole trail and the verdict is at best INDETERMINATE.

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
	current := bindings[len(bindings)-1:]
	keys := [][]byte{opts.CheckpointKey}
	var (
		newest *AnchorDirFile
		total  int
	)
	for _, d := range opts.AnchorDirs {
		if d.Ignored > 0 {
			note("%s: %d entr(ies) that are not *.json files ignored", d.Path, d.Ignored)
		}
		for i := range d.Files {
			f := &d.Files[i]
			total++
			switch {
			case f.Bundle == nil:
				note("%s: not an anchor (%s)", f.Path, f.Problem)
			case !anchorAuthenticates(f.Bundle, keys, current):
				note("%s: does not authenticate under the supplied checkpoint key and the trail's current seal list (another key epoch, a replica's older seal list, or altered); not trusted", f.Path)
			case newest == nil || anchorBundleNewer(f.Bundle, newest.Bundle):
				newest = f
			}
		}
	}
	if newest == nil {
		reason := fmt.Sprintf("--anchor-dir: none of the %d file(s) in %s is an anchor that authenticates under the supplied checkpoint key and the trail's current seal list, so a rollback of the whole trail cannot be ruled out", total, strings.Join(paths, ", "))
		result.escalate(VerdictIndeterminate, reason)
		return
	}
	note("newest authenticated anchor: %s (%d events, head #%d)", newest.Path, newest.Bundle.ChainedEvents, newest.Bundle.HeadID)
	opts.ExternalAnchor = newest.Bundle
	opts.ExternalAnchorSHA256 = newest.SHA256
}

func anchorAuthenticates(b *ExternalAnchorBundle, keys [][]byte, bindings []AnchorBinding) bool {
	_, _, ok := AuthenticateAnchor(b, keys, bindings)
	return ok
}

// anchorBundleNewer orders anchors under one seal list: by certified count,
// then head id.
func anchorBundleNewer(a, b *ExternalAnchorBundle) bool {
	if a.ChainedEvents != b.ChainedEvents {
		return a.ChainedEvents > b.ChainedEvents
	}
	return a.HeadID > b.HeadID
}
