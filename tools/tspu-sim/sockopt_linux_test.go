//go:build linux

package main

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"testing"
)

func TestParseSockaddrIn(t *testing.T) {
	var raw [16]byte
	binary.NativeEndian.PutUint16(raw[0:2], syscall.AF_INET)
	binary.BigEndian.PutUint16(raw[2:4], 443)
	copy(raw[4:8], []byte{87, 250, 250, 242})

	got, err := parseSockaddrIn(raw[:])
	if err != nil {
		t.Fatalf("parseSockaddrIn: %v", err)
	}
	want := netip.MustParseAddrPort("87.250.250.242:443")
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}

	if _, err := parseSockaddrIn(raw[:4]); err == nil {
		t.Fatalf("expected error for short sockaddr")
	}
	binary.NativeEndian.PutUint16(raw[0:2], syscall.AF_INET6)
	if _, err := parseSockaddrIn(raw[:]); err == nil {
		t.Fatalf("expected error for non-AF_INET family")
	}
}
