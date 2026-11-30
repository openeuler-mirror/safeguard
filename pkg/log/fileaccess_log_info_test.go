package logger

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

func TestRestrictedFileAccessLog_Info_DoesNotPanic(t *testing.T) {
	log := RestrictedFileAccessLog{
		AuditEventLog: AuditEventLog{Module: "access", Action: "BLOCKED", PID: 1},
		Path:          "/etc/passwd",
	}
	assert.NotPanics(t, func() { log.Info() })
}

func TestRestrictedFileAccessLog_RenameFields(t *testing.T) {
	previous := Logger
	t.Cleanup(func() { Logger = previous })
	var output bytes.Buffer
	backend := logrus.New()
	backend.SetOutput(&output)
	backend.SetFormatter(&logrus.JSONFormatter{})
	Logger = logrus.NewEntry(backend)
	for _, operation := range []string{"rename", "open"} {
		output.Reset()
		event := RestrictedFileAccessLog{Operation: operation, SourcePath: "/old", DestinationPath: "/new", DestinationDev: 42, DestinationDevOK: true}
		event.Info()
		var fields map[string]interface{}
		assert.NoError(t, json.Unmarshal(output.Bytes(), &fields))
		assert.Equal(t, operation, fields["Operation"])
		if operation == "rename" {
			assert.Equal(t, "/old", fields["SourcePath"])
			assert.Equal(t, "/new", fields["DestinationPath"])
			assert.Contains(t, fields, "DestinationState")
			assert.Equal(t, float64(42), fields["DestinationDevice"])
		} else {
			assert.NotContains(t, fields, "SourcePath")
			assert.NotContains(t, fields, "DestinationState")
			assert.NotContains(t, fields, "DestinationDevice")
		}
	}
}
