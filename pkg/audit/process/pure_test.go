package process

import (
	"errors"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestByteToProcessKey_PadsToTaskCommLen(t *testing.T) {
	input := []byte("bash")
	result := byteToProcessKey(input)
	assert.Equal(t, TASK_COMM_LEN, len(result))
	assert.Equal(t, []byte("bash"), result[:4])
	assert.Equal(t, byte(0), result[4])
}

func TestByteToProcessKey_LongInput(t *testing.T) {
	input := []byte("verylongprocessname")
	result := byteToProcessKey(input)
	assert.Equal(t, TASK_COMM_LEN, len(result))
}

type failingProcessMap struct {
	keys []string
	err  error
}

func (m *failingProcessMap) Update(key, value unsafe.Pointer) error {
	m.keys = append(m.keys, string(unsafe.Slice((*byte)(key), 16)))
	if len(m.keys) == 2 {
		return m.err
	}
	return nil
}

func TestWriteAllowedProcessListReportsFailedRule(t *testing.T) {
	failure := errors.New("map full")
	m := &failingProcessMap{err: failure}
	err := writeAllowedProcessList(m, []string{"first", "second", "third"})
	require.ErrorIs(t, err, failure)
	require.ErrorContains(t, err, `process.allow rule "second"`)
	require.Len(t, m.keys, 2)
	assert.Equal(t, byteToProcessKey([]byte("first")), []byte(m.keys[0]))
	assert.Equal(t, byteToProcessKey([]byte("second")), []byte(m.keys[1]))
}
