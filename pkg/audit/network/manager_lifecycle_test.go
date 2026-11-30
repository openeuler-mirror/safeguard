package network

import (
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"testing"
	"unsafe"
)

type networkConfigProbe struct {
	writes int
	value  [MAP_SIZE]byte
}

type failingNetworkRuleMap struct{ err error }

func (failingNetworkRuleMap) KeySize() int                       { return 4 }
func (failingNetworkRuleMap) ValueSize() int                     { return 4 }
func (m failingNetworkRuleMap) Update(_, _ unsafe.Pointer) error { return m.err }

func TestNetworkRuleWriteError(t *testing.T) {
	want := errors.New("map full")
	err := writeNetworkRule(failingNetworkRuleMap{want}, make([]byte, 4), "uid.deny", uint(1234))
	if !errors.Is(err, want) || !strings.Contains(err.Error(), "network.uid.deny") || !strings.Contains(err.Error(), "1234") {
		t.Fatalf("unexpected error: %v", err)
	}
	err = writeNetworkRule(failingNetworkRuleMap{want}, make([]byte, 4), "command.allow", "curl")
	if !errors.Is(err, want) || !strings.Contains(err.Error(), "network.command.allow") || !strings.Contains(err.Error(), "curl") {
		t.Fatalf("unexpected command error: %v", err)
	}
	if err := writeNetworkRule(failingNetworkRuleMap{}, make([]byte, 4), "uid.allow", uint(1)); err != nil {
		t.Fatalf("successful write: %v", err)
	}
}

func TestNetworkCIDRWriteError(t *testing.T) {
	want := errors.New("map full")
	for _, cidr := range []string{"192.0.2.0/24", "2001:db8::/32"} {
		addr, err := cidrToBPFMapKey(cidr)
		if err != nil {
			t.Fatal(err)
		}
		err = writeNetworkCIDR(failingNetworkRuleMap{want}, addr, "denied_cidr")
		if !errors.Is(err, want) || !strings.Contains(err.Error(), cidr) || !strings.Contains(err.Error(), "denied_cidr") {
			t.Fatalf("unexpected error: %v", err)
		}
		if err := writeNetworkCIDR(failingNetworkRuleMap{}, addr, "allowed_cidr"); err != nil {
			t.Fatalf("successful write: %v", err)
		}
	}
}

func (*networkConfigProbe) KeySize() int   { return 4 }
func (*networkConfigProbe) ValueSize() int { return MAP_SIZE }
func (p *networkConfigProbe) Update(_, value unsafe.Pointer) error {
	p.writes++
	p.value = *(*[MAP_SIZE]byte)(value)
	return nil
}

func TestNetworkHostNamespaceConfig(t *testing.T) {
	p := new(networkConfigProbe)
	value := make([]byte, MAP_SIZE)
	wantErr := errors.New("namespace unavailable")
	if err := writeNetworkConfigMap(p, value, true, func() (uint32, error) { return 0, wantErr }); !errors.Is(err, wantErr) || p.writes != 0 {
		t.Fatalf("namespace error=%v writes=%d", err, p.writes)
	}
	if err := writeNetworkConfigMap(p, value[:24], true, nil); err == nil || p.writes != 0 {
		t.Fatalf("short value error=%v writes=%d", err, p.writes)
	}
	if err := writeNetworkConfigMap(p, value, true, func() (uint32, error) { return 0xf0000001, nil }); err != nil {
		t.Fatal(err)
	}
	if p.writes != 1 || binary.LittleEndian.Uint32(p.value[24:28]) != 0xf0000001 {
		t.Fatalf("writes=%d value=%x", p.writes, p.value)
	}
	if err := writeNetworkConfigMap(p, make([]byte, MAP_SIZE), false, nil); err != nil || p.writes != 2 {
		t.Fatalf("host config error=%v writes=%d", err, p.writes)
	}
}

type lifecycleBuffer struct{ stops, closes int }

func (b *lifecycleBuffer) Start() {}
func (b *lifecycleBuffer) Stop()  { b.stops++ }
func (b *lifecycleBuffer) Close() { b.closes++ }

func TestManagerLifecycleSafety(t *testing.T) {
	var empty Manager
	empty.Stop()
	empty.Close()
	empty.Close()
	buffer := new(lifecycleBuffer)
	mgr := Manager{rb: buffer}
	var workers sync.WaitGroup
	for i := 0; i < 20; i++ {
		workers.Add(1)
		go func() { defer workers.Done(); mgr.Stop(); mgr.Close() }()
	}
	workers.Wait()
	if buffer.stops != 1 || buffer.closes != 1 {
		t.Fatalf("stops=%d closes=%d", buffer.stops, buffer.closes)
	}
	if err := mgr.Start(nil); err == nil {
		t.Fatal("started closed manager")
	}
}
