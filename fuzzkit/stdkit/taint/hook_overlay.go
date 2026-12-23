// Code generated from internal/fuzzutil/taint/hook_overlay.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

//go:build taintoverlay

package taint

import "runtime/taintsink"

const overlayActive = true

func init() { taintsink.Hook = hook }
