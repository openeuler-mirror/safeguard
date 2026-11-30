package fileaccess

import (
	"C"

	"culinux/pkg/bpf"
	log "culinux/pkg/log"

	"github.com/aquasecurity/libbpfgo"
)
import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"sync"

	"culinux/pkg/audit/helpers"
	"culinux/pkg/config"
)

const (
	BPF_OBJECT_NAME        = "restricted-file"
	BPF_PROGRAM_NAME       = "restricted_file_open"
	ALLOWED_FILES_MAP_NAME = "allowed_access_files"
	DENIED_FILES_MAP_NAME  = "denied_access_files"
	MODULE                 = "access"

	NEW_UTS_LEN   = 64
	PATH_MAX      = 255
	TASK_COMM_LEN = 16
)

type auditLog struct {
	DestinationInode uint64
	CGroupID         uint64
	PID              uint32
	UID              uint32
	Ret              int32
	DestinationState uint32
	Operation        uint32
	DestinationDev   uint32
	DestinationDevOK uint32
	Nodename         [NEW_UTS_LEN + 1]byte
	Command          [TASK_COMM_LEN]byte
	ParentCommand    [TASK_COMM_LEN]byte
	Path             [PATH_MAX]byte
	SourcePath       [PATH_MAX]byte
	DestinationPath  [PATH_MAX]byte
}

func setupBPFProgram(ctx context.Context) (*libbpfgo.Module, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bytecode, err := bpf.EmbedFS.ReadFile("bytecode/restricted-file.bpf.o")
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	mod, err := libbpfgo.NewModuleFromBuffer(bytecode, BPF_OBJECT_NAME)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		mod.Close()
		return nil, err
	}
	if err = mod.BPFLoadObject(); err != nil {
		mod.Close()
		return nil, err
	}

	return mod, nil
}

func RunAudit(ctx context.Context, wg *sync.WaitGroup, conf *config.Config) error {
	defer wg.Done()

	if !conf.RestrictedFileAccessConfig.Enable {
		log.Info("fileaccess audit is disable. shutdown...")
		return nil
	}

	mod, err := setupBPFProgram(ctx)
	if err != nil {
		return helpers.During("fileaccess", "load", err)
	}

	mgr := Manager{
		mod:    mod,
		config: conf,
	}
	defer helpers.Own(ctx, func() { mgr.Close(); mod.Close() })()

	if err := helpers.StartStage(ctx, "fileaccess", "configure", mgr.SetConfigToMap); err != nil {
		return err
	}

	if err := helpers.StartStage(ctx, "fileaccess", "attach", mgr.Attach); err != nil {
		return err
	}

	log.Info("Start the fileaccess audit.")
	eventChannel := make(chan []byte)
	lostChannel := make(chan uint64)
	if err := helpers.StartStage(ctx, "fileaccess", "buffer", func() error { return mgr.Start(eventChannel, lostChannel) }); err != nil {
		return err
	}

	var consumers helpers.Consumers
	consumers.Go(func() { helpers.ReportLost(lostChannel, MODULE) })
	helpers.ReportReady(ctx)
	consumers.Go(func() {
		for {
			eventBytes, open := helpers.NextEvent(eventChannel)
			if !open {
				return
			}
			event, err := parseEvent(eventBytes)
			if err != nil {
				if err == io.EOF {
					return
				}
				log.Error(err)
				continue
			}

			auditLog := newAuditLog(event)
			auditLog.Info()
		}
	})

	consumers.Await(ctx)
	mgr.Stop()
	consumerErr := consumers.Wait()
	mgr.Close()
	log.Info("Terminated the fileaccess audit.")

	return helpers.During("fileaccess", "consume", consumerErr)
}

func newAuditLog(event auditLog) log.RestrictedFileAccessLog {
	auditEvent := log.AuditEventLog{
		Module:     MODULE,
		Action:     retToaction(event.Ret),
		Hostname:   helpers.NodenameToString(event.Nodename),
		PID:        event.PID,
		UID:        event.UID,
		Comm:       helpers.CommToString(event.Command),
		ParentComm: helpers.CommToString(event.ParentCommand),
	}

	fileAccessLog := log.RestrictedFileAccessLog{
		AuditEventLog:    auditEvent,
		Path:             pathToString(event.Path),
		SourcePath:       pathToString(event.SourcePath),
		DestinationPath:  pathToString(event.DestinationPath),
		DestinationInode: event.DestinationInode,
		DestinationState: destinationState(event.DestinationState),
		Operation:        fileOperation(event.Operation),
		DestinationDev:   event.DestinationDev,
		DestinationDevOK: event.DestinationDevOK != 0,
	}

	return fileAccessLog
}

func fileOperation(operation uint32) string {
	switch operation {
	case 1:
		return "unlink"
	case 2:
		return "rmdir"
	case 3:
		return "open"
	case 4:
		return "receive"
	case 5:
		return "truncate"
	case 6:
		return "rename"
	default:
		return "unknown"
	}
}

func destinationState(state uint32) string {
	switch state {
	case 1:
		return "absent"
	case 2:
		return "present"
	default:
		return "unknown"
	}
}

func parseEvent(eventBytes []byte) (auditLog, error) {
	buf := bytes.NewBuffer(eventBytes)
	var event auditLog
	err := binary.Read(buf, binary.LittleEndian, &event)
	if err == io.EOF {
		// An empty event is a truncated frame, not the end of the channel.
		return auditLog{}, io.ErrUnexpectedEOF
	}
	if err != nil {
		return auditLog{}, err
	}

	return event, nil
}

func retToaction(ret int32) string {
	if ret == 0 {
		return "ALLOWED"
	} else if ret > 0 {
		return "MONITOR"
	} else {
		return "BLOCKED"
	}
}

func pathToString(path [PATH_MAX]byte) string {
	end := bytes.IndexByte(path[:], 0)
	if end < 0 {
		end = len(path)
	}
	return string(path[:end])
}
