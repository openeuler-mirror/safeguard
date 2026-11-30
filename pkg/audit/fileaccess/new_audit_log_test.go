package fileaccess

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewAuditLog_BlockedEvent(t *testing.T) {
	var event auditLog
	event.PID = 1234
	event.UID = 5678
	event.Ret = -1
	copy(event.Nodename[:], "testnode")
	copy(event.Command[:], "cat")
	copy(event.Path[:], "/etc/passwd")
	result := newAuditLog(event)
	assert.Equal(t, "BLOCKED", result.Action)
	assert.Equal(t, "/etc/passwd", result.Path)
	assert.Equal(t, uint32(1234), result.PID)
}

func TestNewAuditLog_RenamePaths(t *testing.T) {
	var event auditLog
	copy(event.Path[:], "/blocked/old")
	copy(event.SourcePath[:], "/blocked/old")
	copy(event.DestinationPath[:], "/allowed/new")
	result := newAuditLog(event)
	assert.Equal(t, "/blocked/old", result.Path)
	assert.Equal(t, "/blocked/old", result.SourcePath)
	assert.Equal(t, "/allowed/new", result.DestinationPath)
}
