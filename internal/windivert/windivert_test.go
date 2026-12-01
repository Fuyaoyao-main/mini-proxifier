package windivert

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

func TestAddressABILayout(t *testing.T) {
	if got := unsafe.Sizeof(Address{}); got != 80 {
		t.Fatalf("Address size = %d, want 80 (WinDivert 2.2 WINDIVERT_ADDRESS)", got)
	}

	var a Address
	a.Flags = uint32(LayerSocket) | (uint32(EventSocketConnect) << 8) | (1 << 16) | (1 << 17)
	if a.Layer() != LayerSocket {
		t.Fatalf("Layer = %d, want %d", a.Layer(), LayerSocket)
	}
	if a.Event() != EventSocketConnect {
		t.Fatalf("Event = %d, want %d", a.Event(), EventSocketConnect)
	}
	if !a.Sniffed() || !a.Outbound() || a.Loopback() || a.IPv6() {
		t.Fatalf("unexpected bitfields: sniffed=%v outbound=%v loopback=%v ipv6=%v",
			a.Sniffed(), a.Outbound(), a.Loopback(), a.IPv6())
	}

	a.SetOutbound(false)
	if a.Outbound() {
		t.Fatalf("SetOutbound(false) did not clear bit 17")
	}

	// Verify SocketData decoding (IPv4 192.168.1.10 = 0xC0A8010A host order).
	binary.LittleEndian.PutUint32(a.Data[16:20], 13768)
	binary.LittleEndian.PutUint32(a.Data[20:24], 0xC0A8010A)
	binary.LittleEndian.PutUint16(a.Data[52:54], 54321)
	binary.LittleEndian.PutUint16(a.Data[54:56], 443)
	a.Data[56] = 6

	sd := a.Socket()
	if sd.ProcessID != 13768 || sd.LocalPort != 54321 || sd.RemotePort != 443 || sd.Protocol != 6 {
		t.Fatalf("unexpected SocketData: %+v", sd)
	}
	if got := a.SocketLocalIP().String(); got != "192.168.1.10" {
		t.Fatalf("SocketLocalIP = %s, want 192.168.1.10", got)
	}
}
