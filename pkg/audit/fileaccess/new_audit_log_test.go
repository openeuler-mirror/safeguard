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
	event.DestinationInode, event.DestinationState = 123, 2
	event.DestinationDev, event.DestinationDevOK = 42, 1
	copy(event.Path[:], "/blocked/old")
	copy(event.SourcePath[:], "/blocked/old")
	copy(event.DestinationPath[:], "/allowed/new")
	result := newAuditLog(event)
	assert.Equal(t, "/blocked/old", result.Path)
	assert.Equal(t, "/blocked/old", result.SourcePath)
	assert.Equal(t, "/allowed/new", result.DestinationPath)
	assert.Equal(t, uint64(123), result.DestinationInode)
	assert.Equal(t, "present", result.DestinationState)
	assert.Equal(t, uint32(42), result.DestinationDev)
	assert.True(t, result.DestinationDevOK)
	assert.Equal(t, "absent", destinationState(1))
	assert.Equal(t, "unknown", destinationState(0))
	assert.Equal(t, "unlink", fileOperation(1))
	assert.Equal(t, "rmdir", fileOperation(2))
	assert.Equal(t, "open", fileOperation(3))
	assert.Equal(t, "receive", fileOperation(4))
	assert.Equal(t, "truncate", fileOperation(5))
	assert.Equal(t, "rename", fileOperation(6))
	assert.Equal(t, "unknown", fileOperation(0))
}
