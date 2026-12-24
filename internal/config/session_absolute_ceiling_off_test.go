package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestSessionConfig_DefaultAbsoluteTTLConstant(t *testing.T) {
	assert.Equal(t, 12*time.Hour, DefaultAbsoluteTTL)
}

// AbsoluteCeilingOff reports the explicit "0" only: the unset default is a ceiling.
func TestSessionConfig_AbsoluteCeilingOff(t *testing.T) {
	assert.False(t, (&SessionConfig{}).AbsoluteCeilingOff())
	assert.False(t, (&SessionConfig{AbsoluteTTL: "12h"}).AbsoluteCeilingOff())
	assert.True(t, (&SessionConfig{AbsoluteTTL: "0"}).AbsoluteCeilingOff())
	assert.True(t, (&SessionConfig{AbsoluteTTL: "0s"}).AbsoluteCeilingOff())
}
