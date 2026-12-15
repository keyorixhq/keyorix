//go:build e2e && !unix

package harness

import "os/exec"

// No process groups or registry off unix: servers are killed one by one, as before.

func setNewProcessGroup(*exec.Cmd) {}
func prepareServerStart()          {}
func ReapOrphanedServers()         {}
func trackProcessGroup(*exec.Cmd)  {}

func stopProcessGroup(cmd *exec.Cmd) { _ = cmd.Process.Kill() }
