package network

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"unsafe"

	"culinux/pkg/audit/helpers"
	"culinux/pkg/config"
	log "culinux/pkg/log"

	"github.com/aquasecurity/libbpfgo"
	"github.com/miekg/dns"
)

const (
	MODE_MONITOR uint32 = 0
	MODE_BLOCK   uint32 = 1

	TARGET_HOST      uint32 = 0
	TARGET_CONTAINER uint32 = 1

	POLICY_BLACKLIST uint32 = 0
	POLICY_WHITELIST uint32 = 1

	// BPF Map Names
	RESTRICT_NETWORK_CONFIG_MAP_NAME = "network_safeguard_config_map"
	ALLOWED_V4_CIDR_LIST_MAP_NAME    = "allowed_v4_cidr_list"
	ALLOWED_V6_CIDR_LIST_MAP_NAME    = "allowed_v6_cidr_list"
	DENIED_V4_CIDR_LIST_MAP_NAME     = "denied_v4_cidr_list"
	DENIED_V6_CIDR_LIST_MAP_NAME     = "denied_v6_cidr_list"
	ALLOWED_UID_LIST_MAP_NAME        = "allowed_uid_list"
	DENIED_UID_LIST_MAP_NAME         = "denied_uid_list"
	ALLOWED_GID_LIST_MAP_NAME        = "allowed_gid_list"
	DENIED_GID_LIST_MAP_NAME         = "denied_gid_list"
	ALLOWED_COMMAND_LIST_MAP_NAME    = "allowed_command_list"
	DENIED_COMMAND_LIST_MAP_NAME     = "denied_command_list"

	/*
	   +---------------+---------------+---------------+-------------------+-------------------+-------------------+
	   | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |10 |11 |12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24 |
	   +---------------+---------------+---------------+-------------------+-------------------+-------------------+
	   |      MODE     |     TARGET    |    POLICY     | Allow Command Size|  Allow UID Size   | Allow GID Size    |
	   +---------------+---------------+---------------+-------------------+-------------------+-------------------+
	*/

	MAP_SIZE                = 28
	MAP_MODE_START          = 0
	MAP_MODE_END            = 4
	MAP_TARGET_START        = 4
	MAP_TARGET_END          = 8
	MAP_POLICY_START        = 8
	MAP_POLICY_END          = 12
	MAP_ALLOW_COMMAND_INDEX = 12
	MAP_ALLOW_UID_INDEX     = 16
	MAP_ALLOW_GID_INDEX     = 20
	MAP_HOST_MNT_INDEX      = 24
)

// Manager manages network audit events and BPF map operations for network restriction.
type Manager struct {
	lifecycleMu sync.Mutex
	stopped     bool
	closed      bool
	mod         *libbpfgo.Module
	config      *config.Config
	rb          helpers.Buffer
	dnsContext  context.Context
	stopDNS     context.CancelFunc
	refreshWG   sync.WaitGroup
	dnsResolver DNSResolver
	dnsCache    *dnsNameCache
}

// IPAddress represents an IP address with BPF map key conversion capabilities.
type IPAddress struct {
	address  net.IP
	cidrMask net.IPMask
	key      []byte
}

// isV6address checks whether the IP address is an IPv6 address.
func (i *IPAddress) isV6address() bool {
	return i.address.To4() == nil
}

// ipAddressToBPFMapKey converts the IP address to a BPF map key byte slice.
func (i *IPAddress) ipAddressToBPFMapKey() []byte {
	ip := net.IPNet{IP: i.address.Mask(i.cidrMask), Mask: i.cidrMask}

	if i.isV6address() {
		i.key = ipv6ToKey(ip)
	} else {
		i.key = ipv4ToKey(ip)
	}

	return i.key
}

// DNSResolver defines the interface for DNS resolution operations.
type DNSResolver interface {
	Resolve(host string, recordType uint16) (*DNSAnswer, error)
}

// DefaultResolver implements DNSResolver using the standard Go DNS resolver.
type DefaultResolver struct {
	config        *dns.ClientConfig
	client        *dns.Client
	message       *dns.Msg
	mux           sync.Mutex
	oldResolvConf []byte
}

func (m *Manager) SetConfigToMap() error {
	if m.dnsCache == nil {
		m.dnsCache = newDNSCache()
	}

	if err := m.setConfigMap(); err != nil {
		return err
	}
	if err := m.setAllowedCIDRList(); err != nil {
		return err
	}
	if err := m.setDeniedCIDRList(); err != nil {
		return err
	}

	if !m.config.DNSProxyConfig.Enable {
		if err := m.initDomainList(); err != nil {
			return err
		}
	}

	if err := m.setAllowedCommandList(); err != nil {
		return err
	}
	if err := m.setDeniedCommandList(); err != nil {
		return err
	}
	if err := m.setAllowedUIDList(); err != nil {
		return err
	}
	if err := m.setDeniedUIDList(); err != nil {
		return err
	}
	if err := m.setAllowedGIDList(); err != nil {
		return err
	}
	if err := m.setDeniedGIDList(); err != nil {
		return err
	}
	return nil
}

func (m *Manager) Start(eventsChannel chan []byte) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.closed || m.stopped || m.rb != nil {
		return fmt.Errorf("network buffer cannot be restarted")
	}
	rb, err := helpers.StartBuffer("audit_events", func() (helpers.Buffer, error) {
		return m.mod.InitRingBuf("audit_events", eventsChannel)
	})

	if err != nil {
		return err
	}

	m.rb = rb

	return nil
}

func (m *Manager) Stop() {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.stopLocked()
}

func (m *Manager) stopLocked() {
	if m.stopped {
		return
	}
	m.stopped = true
	if m.stopDNS != nil {
		m.stopDNS()
	}
	m.refreshWG.Wait()
	if m.rb != nil {
		m.rb.Stop()
	}
}

func (m *Manager) Close() {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	m.stopLocked()
	if m.rb != nil {
		m.rb.Close()
	}
}

func (m *Manager) Attach() error {
	return helpers.AttachAll([]string{"socket_connect", "socket_bind"}, func(name string) (helpers.Link, error) {
		prog, err := m.mod.GetProgram(name)
		if err != nil {
			return nil, err
		}
		link, err := prog.AttachLSM()
		if err == nil {
			log.Debug(fmt.Sprintf("%s attached.", name))
		}
		return link, err
	})
}

func (m *Manager) setMode(table *libbpfgo.BPFMap, key []byte) []byte {
	if m.config.IsRestrictedMode("network") {
		binary.LittleEndian.PutUint32(key[MAP_MODE_START:MAP_MODE_END], MODE_BLOCK)
	} else {
		binary.LittleEndian.PutUint32(key[MAP_MODE_START:MAP_MODE_END], MODE_MONITOR)
	}

	return key
}

func (m *Manager) setTarget(table *libbpfgo.BPFMap, key []byte) []byte {
	if m.config.IsOnlyContainer("network") {
		binary.LittleEndian.PutUint32(key[MAP_TARGET_START:MAP_TARGET_END], TARGET_CONTAINER)
	} else {
		binary.LittleEndian.PutUint32(key[MAP_TARGET_START:MAP_TARGET_END], TARGET_HOST)
	}

	return key
}

func (m *Manager) setConfigMap() error {
	configMap, err := m.mod.GetMap(RESTRICT_NETWORK_CONFIG_MAP_NAME)
	if err != nil {
		return err
	}

	key := make([]byte, MAP_SIZE)

	key = m.setMode(configMap, key)
	key = m.setTarget(configMap, key)

	// 设置 policy 值
	if m.config.Policy == "whitelist" {
		binary.LittleEndian.PutUint32(key[MAP_POLICY_START:MAP_POLICY_END], POLICY_WHITELIST)
	} else {
		binary.LittleEndian.PutUint32(key[MAP_POLICY_START:MAP_POLICY_END], POLICY_BLACKLIST)
	}

	binary.LittleEndian.PutUint32(key[MAP_ALLOW_COMMAND_INDEX:MAP_ALLOW_COMMAND_INDEX+4], uint32(len(m.config.RestrictedNetworkConfig.Command.Allow)))
	binary.LittleEndian.PutUint32(key[MAP_ALLOW_UID_INDEX:MAP_ALLOW_UID_INDEX+4], uint32(len(m.config.RestrictedNetworkConfig.UID.Allow)))
	binary.LittleEndian.PutUint32(key[MAP_ALLOW_GID_INDEX:MAP_ALLOW_GID_INDEX+4], uint32(len(m.config.RestrictedNetworkConfig.GID.Allow)))

	return writeNetworkConfigMap(configMap, key, m.config.IsOnlyContainer("network"), helpers.HostMountNamespace)
}

func writeNetworkConfigMap(m interface {
	KeySize() int
	ValueSize() int
	Update(unsafe.Pointer, unsafe.Pointer) error
}, value []byte, container bool, hostNamespace func() (uint32, error)) error {
	if container {
		if len(value) < MAP_HOST_MNT_INDEX+4 {
			return fmt.Errorf("network configuration payload is too short")
		}
		inode, err := hostNamespace()
		if err != nil {
			return fmt.Errorf("identify host mount namespace: %w", err)
		}
		binary.LittleEndian.PutUint32(value[MAP_HOST_MNT_INDEX:MAP_HOST_MNT_INDEX+4], inode)
	}
	return helpers.UpdateConfigMap(m, value)
}

func (m *Manager) setAllowedCommandList() error {
	commands, err := m.mod.GetMap(ALLOWED_COMMAND_LIST_MAP_NAME)
	if err != nil {
		return err
	}

	for _, c := range m.config.RestrictedNetworkConfig.Command.Allow {
		key := byteToKey([]byte(c))
		err = writeNetworkRule(commands, key, "command.allow", c)
		if err != nil {
			return err
		}
	}

	return nil
}

func (m *Manager) setDeniedCommandList() error {
	commands, err := m.mod.GetMap(DENIED_COMMAND_LIST_MAP_NAME)
	if err != nil {
		return err
	}

	for _, c := range m.config.RestrictedNetworkConfig.Command.Deny {
		key := byteToKey([]byte(c))
		err = writeNetworkRule(commands, key, "command.deny", c)
		if err != nil {
			return err
		}
	}

	return nil
}

func (m *Manager) setAllowedUIDList() error {
	uids, err := m.mod.GetMap(ALLOWED_UID_LIST_MAP_NAME)
	if err != nil {
		return err
	}
	for _, uid := range m.config.RestrictedNetworkConfig.UID.Allow {
		key := uintToKey(uid)
		err = writeNetworkRule(uids, key, "uid.allow", uid)
		if err != nil {
			return err
		}
	}

	return nil
}

func (m *Manager) setDeniedUIDList() error {
	uids, err := m.mod.GetMap(DENIED_UID_LIST_MAP_NAME)
	if err != nil {
		return err
	}
	for _, uid := range m.config.RestrictedNetworkConfig.UID.Deny {
		key := uintToKey(uid)
		err = writeNetworkRule(uids, key, "uid.deny", uid)
		if err != nil {
			return err
		}
	}

	return nil
}

func (m *Manager) setAllowedGIDList() error {
	gids, err := m.mod.GetMap(ALLOWED_GID_LIST_MAP_NAME)
	if err != nil {
		return err
	}
	for _, gid := range m.config.RestrictedNetworkConfig.GID.Allow {
		key := uintToKey(gid)
		err = writeNetworkRule(gids, key, "gid.allow", gid)
		if err != nil {
			return err
		}
	}

	return nil
}

func (m *Manager) setDeniedGIDList() error {
	gids, err := m.mod.GetMap(DENIED_GID_LIST_MAP_NAME)
	if err != nil {
		return err
	}
	for _, gid := range m.config.RestrictedNetworkConfig.GID.Deny {
		key := uintToKey(gid)
		err = writeNetworkRule(gids, key, "gid.deny", gid)
		if err != nil {
			return err
		}
	}

	return nil
}

func writeNetworkRule(m interface {
	KeySize() int
	ValueSize() int
	Update(unsafe.Pointer, unsafe.Pointer) error
}, key []byte, kind string, rule interface{}) error {
	if err := helpers.UpdateUint32MapValue(m, key); err != nil {
		return fmt.Errorf("write network.%s rule %v: %w", kind, rule, err)
	}
	return nil
}

func (m *Manager) setAllowedCIDRList() error {
	for _, addr := range m.config.RestrictedNetworkConfig.CIDR.Allow {
		allowedAddress, err := cidrToBPFMapKey(addr)
		if err != nil {
			return err
		}
		if allowedAddress.isV6address() {
			err = m.cidrListUpdate(allowedAddress, ALLOWED_V6_CIDR_LIST_MAP_NAME)
			if err != nil {
				return err
			}
		} else {
			err = m.cidrListUpdate(allowedAddress, ALLOWED_V4_CIDR_LIST_MAP_NAME)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func (m *Manager) setDeniedCIDRList() error {
	for _, addr := range m.config.RestrictedNetworkConfig.CIDR.Deny {
		deniedAddress, err := cidrToBPFMapKey(addr)
		if err != nil {
			return err
		}
		if deniedAddress.isV6address() {
			err = m.cidrListUpdate(deniedAddress, DENIED_V6_CIDR_LIST_MAP_NAME)
			if err != nil {
				return err
			}
		} else {
			err = m.cidrListUpdate(deniedAddress, DENIED_V4_CIDR_LIST_MAP_NAME)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func (m *Manager) initDomainList() error {
	for _, domain := range m.config.RestrictedNetworkConfig.Domain.Deny {
		answer, err := m.ResolveAddressv4(domain)
		ipv4Err := err
		if err != nil {
			log.Debug(fmt.Sprintf("%s (A) resolve failed. %s\n", domain, err))
		} else {
			log.Debug(fmt.Sprintf("%s (A) is %#v, TTL is %d\n", answer.Domain, answer.Addresses, answer.TTL))
			if err = m.updateDeniedFQDNList(answer); err != nil {
				return err
			}
		}

		answer, err = m.ResolveAddressv6(domain)
		if err != nil {
			log.Debug(fmt.Sprintf("%s (AAAA) resolve failed. %s\n", domain, err))
			warnUnresolvedDomain(m.dnsContext, domain, ipv4Err, err)
			continue
		}

		log.Debug(fmt.Sprintf("%s (AAAA) is %#v, TTL is %d\n", answer.Domain, answer.Addresses, answer.TTL))
		err = m.updateDeniedFQDNList(answer)
		if err != nil {
			return err
		}
	}

	for _, domain := range m.config.RestrictedNetworkConfig.Domain.Allow {
		answer, err := m.ResolveAddressv4(domain)
		ipv4Err := err
		if err != nil {
			log.Debug(fmt.Sprintf("%s (A) resolve failed. %s\n", domain, err))
		} else {
			log.Debug(fmt.Sprintf("%s (A) is %#v, TTL is %d\n", answer.Domain, answer.Addresses, answer.TTL))
			if err = m.updateAllowedFQDNist(answer); err != nil {
				return err
			}
		}

		answer, err = m.ResolveAddressv6(domain)
		if err != nil {
			log.Debug(fmt.Sprintf("%s (AAAA) resolve failed. %s\n", domain, err))
			warnUnresolvedDomain(m.dnsContext, domain, ipv4Err, err)
			continue
		}

		log.Debug(fmt.Sprintf("%s (AAAA) is %#v, TTL is %d\n", answer.Domain, answer.Addresses, answer.TTL))
		err = m.updateAllowedFQDNist(answer)
		if err != nil {
			return err
		}
	}

	return nil
}

func warnUnresolvedDomain(ctx context.Context, domain string, ipv4Err, ipv6Err error) {
	if ctx != nil && ctx.Err() != nil {
		return
	}
	if ipv4Err != nil && ipv6Err != nil {
		log.Logger.Warnf("network domain %q has no resolved addresses at startup (A: %v; AAAA: %v)", domain, ipv4Err, ipv6Err)
	}
}

func (m *Manager) updateAllowedFQDNist(answer *DNSAnswer) error {
	if m.dnsContext != nil && m.dnsContext.Err() != nil {
		return m.dnsContext.Err()
	}
	allowedAddresses, err := domainNameToBPFMapKey(answer.Domain, answer.Addresses)
	if err != nil {
		return err
	}

	for _, addr := range allowedAddresses {
		if addr.isV6address() {
			if err = m.cidrListUpdate(addr, ALLOWED_V6_CIDR_LIST_MAP_NAME); err != nil {
				return err
			}
		} else {
			if err = m.cidrListUpdate(addr, ALLOWED_V4_CIDR_LIST_MAP_NAME); err != nil {
				return err
			}
		}
	}

	return nil
}

func (m *Manager) updateDeniedFQDNList(answer *DNSAnswer) error {
	if m.dnsContext != nil && m.dnsContext.Err() != nil {
		return m.dnsContext.Err()
	}
	deniedAddresses, err := domainNameToBPFMapKey(answer.Domain, answer.Addresses)
	if err != nil {
		return err
	}

	for _, addr := range deniedAddresses {
		if addr.isV6address() {
			err = m.cidrListUpdate(addr, DENIED_V6_CIDR_LIST_MAP_NAME)
			if err != nil {
				return err
			}
		} else {
			err = m.cidrListUpdate(addr, DENIED_V4_CIDR_LIST_MAP_NAME)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func (m *Manager) cidrListDeleteKey(mapName string, key []byte) error {
	cidr_list, err := m.mod.GetMap(mapName)
	if err != nil {
		return err
	}

	if err := cidr_list.DeleteKey(unsafe.Pointer(&key[0])); err != nil {
		return err
	}
	return nil
}

func (m *Manager) cidrListUpdate(addr IPAddress, mapName string) error {
	cidr_list, err := m.mod.GetMap(mapName)
	if err != nil {
		return fmt.Errorf("open network CIDR map %s: %w", mapName, err)
	}
	return writeNetworkCIDR(cidr_list, addr, mapName)
}

func writeNetworkCIDR(m interface {
	Update(unsafe.Pointer, unsafe.Pointer) error
}, addr IPAddress, mapName string) error {
	value := uint8(0)
	// NOTE: Slices and arrays are supported but references should be passed to the first element in the slice or array.
	if err := m.Update(unsafe.Pointer(&addr.key[0]), unsafe.Pointer(&value)); err != nil {
		network := net.IPNet{IP: addr.address, Mask: addr.cidrMask}
		return fmt.Errorf("write network CIDR %s to %s: %w", network.String(), mapName, err)
	}
	return nil
}

func cidrToBPFMapKey(cidr string) (IPAddress, error) {
	ipaddr := IPAddress{}
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return ipaddr, err
	}
	if ones, bits := n.Mask.Size(); bits == 128 && n.IP.To4() != nil {
		n.IP = n.IP.To4()
		n.Mask = net.CIDRMask(ones-96, 32)
	}
	ipaddr.address = n.IP
	ipaddr.cidrMask = n.Mask
	ipaddr.ipAddressToBPFMapKey()
	return ipaddr, nil
}

func domainNameToBPFMapKey(host string, addresses []net.IP) ([]IPAddress, error) {
	var addrs = []IPAddress{}
	for i, addr := range addresses {
		if addr.To16() == nil {
			return nil, fmt.Errorf("invalid DNS address %d for %s", i, host)
		}
		ipaddr := IPAddress{address: addr}
		if ipaddr.isV6address() {
			ipaddr.cidrMask = net.CIDRMask(128, 128)
		} else {
			ipaddr.cidrMask = net.CIDRMask(32, 32)
		}
		ipaddr.ipAddressToBPFMapKey()
		addrs = append(addrs, ipaddr)
	}

	return addrs, nil
}

func ipv4ToKey(n net.IPNet) []byte {
	// struct ipv4_trie_key { u32 prefixlen; struct in_addr addr; }
	// 总大小: 4 + 4 = 8 字节
	key := make([]byte, 8)
	prefixLen, _ := n.Mask.Size()

	binary.LittleEndian.PutUint32(key[0:4], uint32(prefixLen))
	// IPv4地址只占4字节
	copy(key[4:8], n.IP.To4())

	return key
}

func ipv6ToKey(n net.IPNet) []byte {
	key := make([]byte, 20)
	prefixLen, _ := n.Mask.Size()

	binary.LittleEndian.PutUint32(key[0:4], uint32(prefixLen))
	copy(key[4:], n.IP)

	return key
}

func byteToKey(b []byte) []byte {
	key := make([]byte, 16)
	copy(key[0:], b)
	return key
}

func uintToKey(i uint) []byte {
	key := make([]byte, 4)
	binary.LittleEndian.PutUint32(key[0:4], uint32(i))
	return key
}
