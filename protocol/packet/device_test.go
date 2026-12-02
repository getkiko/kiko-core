//go:build with_gvisor

package packet

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/stretchr/testify/require"
)

func ipv4Packet(dst [4]byte, size int, flags uint8) []byte {
	packet := make([]byte, size)
	ip := header.IPv4(packet)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(size), TTL: 64, Protocol: uint8(header.UDPProtocolNumber), Flags: flags,
		SrcAddr: tcpip.AddrFrom4([4]byte{10, 9, 0, 1}), DstAddr: tcpip.AddrFrom4(dst)})
	ip.SetChecksum(^ip.CalculateChecksum())
	return packet
}

// A packet larger than the MTU goes in IPv4 fragments; IPv6, one that
// may not be fragmented, and those to multicast, broadcast or link-local
// addresses are dropped; once closed, no peer is live.
func TestDeviceSend(t *testing.T) {
	d := newDevice(1500)
	a, b := net.Pipe()
	defer b.Close()
	p := &peer{conn: a, queue: make(chan []byte, 64), done: make(chan struct{})}
	d.setPeer(p)
	frames := func() [][]byte {
		var out [][]byte
		for {
			select {
			case f := <-p.queue:
				out = append(out, f)
			default:
				return out
			}
		}
	}
	_, _ = d.Write(ipv4Packet([4]byte{1, 1, 1, 1}, 1000, 0))
	require.Len(t, frames(), 1)
	_, _ = d.Write(ipv4Packet([4]byte{1, 1, 1, 1}, 4000, 0))
	fragments := frames()
	require.Len(t, fragments, 3)
	total := 0
	for i, f := range fragments {
		require.Equal(t, len(f)-2, int(binary.BigEndian.Uint16(f)))
		require.LessOrEqual(t, len(f)-2, 1500)
		ip := header.IPv4(f[2:])
		require.True(t, ip.IsChecksumValid())
		require.Equal(t, i < 2, ip.More())
		total += len(ip.Payload())
	}
	require.Equal(t, 4000-header.IPv4MinimumSize, total)
	_, _ = d.Write(ipv4Packet([4]byte{1, 1, 1, 1}, 4000, header.IPv4FlagDontFragment))
	for _, dst := range [][4]byte{{224, 0, 0, 251}, {255, 255, 255, 255}, {169, 254, 1, 1}} {
		_, _ = d.Write(ipv4Packet(dst, 100, 0))
	}
	big6 := make([]byte, 2000)
	big6[0] = 0x60
	_, _ = d.Write(big6)
	link6 := make([]byte, 100)
	link6[0], link6[24], link6[25] = 0x60, 0xfe, 0x80
	_, _ = d.Write(link6)
	require.Empty(t, frames())

	d.close()
	late := &peer{conn: b, queue: make(chan []byte, 1), done: make(chan struct{})}
	d.setPeer(late)
	select {
	case <-late.done:
	default:
		t.Fatal("a peer after close stays")
	}
	_, _ = d.Write(ipv4Packet([4]byte{1, 1, 1, 1}, 100, 0))
	require.Empty(t, frames())
}

// A fragment carries the payload up to the total length, not padding.
func TestFragmentPadding(t *testing.T) {
	packet := ipv4Packet([4]byte{1, 1, 1, 1}, 3000, 0)
	padded := append(packet, make([]byte, 100)...)
	frames, ok := fragmentIPv4Packet(header.IPv4(padded), 1500)
	require.True(t, ok)
	total := 0
	for _, f := range frames {
		total += len(header.IPv4(f[2:]).Payload())
	}
	require.Equal(t, 3000-header.IPv4MinimumSize, total)
}
