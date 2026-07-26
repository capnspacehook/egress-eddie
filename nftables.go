package egresseddie

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"

	"github.com/google/nftables"
	"go.uber.org/zap"
)

type nftEnforcer struct {
	name string

	table  *nftables.Table
	logger *zap.Logger
}

type nftSubEnforcer struct {
	name string

	setV4 *nftables.Set
	setV6 *nftables.Set
}

type nftConn struct {
	nft    *nftables.Conn
	logger *zap.Logger
}

func findOrCreateSet(table *nftables.Table, name string, ipv6 bool) (*nftables.Set, error) {
	nft, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("creating nftables connection: %w", err)
	}

	setName := name
	var keyType nftables.SetDatatype
	if ipv6 {
		setName += "-v6"
		keyType = nftables.TypeIP6Addr
	} else {
		setName += "-v4"
		keyType = nftables.TypeIPAddr
	}

	var needCreate bool
	set, err := nft.GetSetByName(table, setName)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			set = &nftables.Set{
				Table:      table,
				Name:       setName,
				KeyType:    keyType,
				HasTimeout: true,
			}
			if err := nft.AddSet(set, []nftables.SetElement{}); err != nil {
				return nil, fmt.Errorf("creating set %q: %w", setName, err)
			}
			needCreate = true
		} else {
			return nil, fmt.Errorf("getting set %q: %w", setName, err)
		}
	}

	if !needCreate {
		if !set.HasTimeout {
			return nil, fmt.Errorf("set %q has no timeout", setName)
		}
		if set.KeyType != keyType {
			return nil, fmt.Errorf("set %q has wrong key type", setName)
		}
		if set.Interval {
			return nil, fmt.Errorf("set %q has interval", setName)
		}
		if set.IsMap {
			return nil, fmt.Errorf("set %q is a map", setName)
		}

		return set, nil
	}

	if err := nft.Flush(); err != nil {
		return nil, fmt.Errorf("creating set %q: %w", setName, err)
	}

	return set, nil
}

func newNFTSets(table *nftables.Table, name string) (*nftables.Set, *nftables.Set, error) {
	setV4, err := findOrCreateSet(table, name, false)
	if err != nil {
		return nil, nil, err
	}
	setV6, err := findOrCreateSet(table, name, true)
	if err != nil {
		return nil, nil, err
	}

	return setV4, setV6, nil
}

func newNFTEnforcer(name string, table *nftables.Table, logger *zap.Logger) *nftEnforcer {
	return &nftEnforcer{
		name:   name,
		table:  table,
		logger: logger,
	}
}

func (s *nftSubEnforcer) Name() string {
	return s.name
}

func (s *nftSubEnforcer) IPv4Set() *nftables.Set {
	return s.setV4
}

func (s *nftSubEnforcer) IPv6Set() *nftables.Set {
	return s.setV6
}

func (e *nftEnforcer) AddSubEnforcer(name string) (SubEnforcer, error) {
	combinedName := createSetName(e.name, name)
	setV4, setV6, err := newNFTSets(e.table, combinedName)
	if err != nil {
		return nil, err
	}

	return &nftSubEnforcer{
		name:  name,
		setV4: setV4,
		setV6: setV6,
	}, nil
}

func (e *nftEnforcer) Begin() (EnforcerBatch, error) {
	nft, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("creating nftables connection: %w", err)
	}
	return &nftConn{nft: nft, logger: e.logger}, nil
}

func (c *nftConn) Allow(se SubEnforcer, ipsToAllow map[netip.Addr]uint32) error {
	ipv4Elems := make([]nftables.SetElement, 0, len(ipsToAllow)/2)
	ipv6Elems := make([]nftables.SetElement, 0, len(ipsToAllow)/2)
	for ip, ttl := range ipsToAllow {
		if ttl == 0 {
			return fmt.Errorf("IP address %s has a zero TTL", ip)
		}

		if ip.Is4() {
			ipv4Elems = append(ipv4Elems, nftables.SetElement{
				Key:     ip.AsSlice(),
				Timeout: time.Duration(ttl) * time.Second,
			})
			c.logger.Debug("adding IPv4 addr", zap.String("sub.name", se.Name()), zap.Stringer("ip", ip), zap.Duration("ttl", time.Duration(ttl)*time.Second))
		} else {
			ipv6Elems = append(ipv6Elems, nftables.SetElement{
				Key:     ip.AsSlice(),
				Timeout: time.Duration(ttl) * time.Second,
			})
			c.logger.Debug("adding IPv6 addr", zap.String("sub.name", se.Name()), zap.Stringer("ip", ip), zap.Duration("ttl", time.Duration(ttl)*time.Second))
		}
	}

	if err := c.nft.SetAddElements(se.IPv4Set(), ipv4Elems); err != nil {
		return fmt.Errorf("creating IPv4 elements: %w", err)
	}
	if err := c.nft.SetAddElements(se.IPv6Set(), ipv6Elems); err != nil {
		return fmt.Errorf("creating IPv6 elements: %w", err)
	}

	return nil
}

func (c *nftConn) Commit() error {
	if err := c.nft.Flush(); err != nil {
		return fmt.Errorf("setting nftables set elements: %w", err)
	}
	return nil
}
