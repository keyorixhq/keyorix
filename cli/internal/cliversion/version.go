// Package cliversion holds the build identity of the thin CLI, injected at build time via
// -ldflags -X (see the root Makefile's cli-build target). Mirrors internal/version's shape
// on the server side, but is a wholly separate copy: this module must not import anything
// from the main module (ADR-108 Decision A, enforced by internal/depguard).
package cliversion

import "runtime/debug"

// Version is this CLI build's own release semver (e.g. "1.4.2"), or "dev" for an
// un-injected build.
var Version = "dev"

// commit is the short git commit, injectable with -ldflags -X like Version. When it is
// empty, Commit falls back to the revision the Go toolchain stamps into every build made
// inside a git checkout, so release and developer builds both report one.
var commit = ""

// shortCommitLen is the abbreviation length of the vcs.* fallback. Release builds do not use
// it: the Makefile injects `git rev-parse --short HEAD`, the same value the server prints.
const shortCommitLen = 9

// Commit returns the git commit this binary was built from (shortened, with "-dirty"
// appended when the tree had local modifications), or "none" when the build carries no
// VCS information (go build -buildvcs=false, or a build outside a checkout).
func Commit() string {
	if commit != "" {
		return commit
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "none"
	}
	return commitFromSettings(info.Settings)
}

func commitFromSettings(settings []debug.BuildSetting) string {
	rev, modified := "", false
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if rev == "" {
		return "none"
	}
	if len(rev) > shortCommitLen {
		rev = rev[:shortCommitLen]
	}
	if modified {
		rev += "-dirty"
	}
	return rev
}

// TargetAPIVersion is the server REST API version (the server's internal/version.APIVersion)
// this CLI build was written against. Bumped by hand whenever the CLI is updated to handle a
// breaking change introduced on a new server api_version. Compared with the server's
// Keyorix-Api-Version header by apiclient's version signal, which only reports a difference
// (ADR-108 Amendment 2); nothing is refused because of it.
const TargetAPIVersion = 1
