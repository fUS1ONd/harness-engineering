package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func buildIPv4Packet(protocol, icmpType byte, dst string, options []byte) []byte {
	d := netip.MustParseAddr(dst).As4()
	ihl := 20 + len(options)
	packet := make([]byte, ihl+8)
	packet[0] = 0x40 | byte(ihl/4)
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = protocol
	copy(packet[12:16], []byte{10, 0, 0, 1})
	copy(packet[16:20], d[:])
	copy(packet[20:ihl], options)
	packet[ihl] = icmpType
	return packet
}

func buildNFLOGPacketMessage(payload []byte) []byte {
	attrs := appendNFNLAttr(nil, 1, []byte{0, 0, 0, 0})
	attrs = appendNFNLAttr(attrs, 3, make([]byte, 16))
	attrs = appendNFNLAttr(attrs, nfulnlAttrPayload, payload)
	attrs = appendNFNLAttr(attrs, 10, []byte("fixture\x00"))
	return buildNFNLMessage(nfulnlPacketType, 0, 2, 42, 7, attrs)
}

func buildNLMSGError(seq uint32, errno int32) []byte {
	body := make([]byte, nlmsgHeaderLen+nlattrHeaderLen)
	binary.NativeEndian.PutUint32(body[0:4], uint32(errno))
	binary.NativeEndian.PutUint16(body[4:6], nlmsgRequest)
	msg := make([]byte, nlmsgHeaderLen+len(body))
	binary.NativeEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:6], nlmsgErrorType)
	binary.NativeEndian.PutUint32(msg[8:12], seq)
	copy(msg[nlmsgHeaderLen:], body)
	return msg
}

func decodeNFNLAttrs(t *testing.T, msg []byte) map[uint16][]byte {
	t.Helper()
	if len(msg) < nlmsgHeaderLen+4 {
		t.Fatalf("short netlink message: %d", len(msg))
	}
	attrs := msg[nlmsgHeaderLen+4:]
	result := make(map[uint16][]byte)
	for len(attrs) >= nlattrHeaderLen {
		attrLen := int(binary.NativeEndian.Uint16(attrs[0:2]))
		attrType := binary.NativeEndian.Uint16(attrs[2:4]) & nlattrTypeMask
		if attrLen < nlattrHeaderLen || attrLen > len(attrs) {
			t.Fatalf("broken attribute: len=%d remaining=%d", attrLen, len(attrs))
		}
		result[attrType] = attrs[nlattrHeaderLen:attrLen]
		aligned := nlmsgAlign(attrLen)
		if aligned > len(attrs) {
			break
		}
		attrs = attrs[aligned:]
	}
	return result
}

func TestExtractICMPEchoDstIP(t *testing.T) {
	cases := []struct {
		name   string
		packet []byte
		want   netip.Addr
		ok     bool
	}{
		{
			name:   "echo request",
			packet: buildIPv4Packet(1, 8, "198.51.100.7", nil),
			want:   ip("198.51.100.7"),
			ok:     true,
		},
		{
			name:   "echo request with ip options",
			packet: buildIPv4Packet(1, 8, "203.0.113.9", []byte{1, 1, 1, 0}),
			want:   ip("203.0.113.9"),
			ok:     true,
		},
		{
			name:   "echo reply is not tracked",
			packet: buildIPv4Packet(1, 0, "198.51.100.7", nil),
			ok:     false,
		},
		{
			name:   "tcp is not tracked",
			packet: buildIPv4Packet(6, 8, "198.51.100.7", nil),
			ok:     false,
		},
		{
			name:   "ipv6 is not tracked",
			packet: append([]byte{0x60}, make([]byte, 39)...),
			ok:     false,
		},
		{
			name:   "truncated ip header",
			packet: buildIPv4Packet(1, 8, "198.51.100.7", nil)[:19],
			ok:     false,
		},
		{
			name:   "ihl below minimum",
			packet: buildIPv4Packet(1, 8, "198.51.100.7", nil),
			ok:     false,
		},
		{
			name:   "truncated icmp header",
			packet: buildIPv4Packet(1, 8, "198.51.100.7", nil)[:24],
			ok:     false,
		},
		{
			name:   "declared length shorter than icmp header",
			packet: buildIPv4Packet(1, 8, "198.51.100.7", nil),
			ok:     false,
		},
		{
			name:   "non-first fragment is not tracked",
			packet: buildIPv4Packet(1, 8, "198.51.100.7", nil),
			ok:     false,
		},
	}
	cases[6].packet[0] = 0x44
	binary.BigEndian.PutUint16(cases[8].packet[2:4], 26)
	binary.BigEndian.PutUint16(cases[9].packet[6:8], 185)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ExtractICMPEchoDstIP(tc.packet)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (packet=%v)", ok, tc.ok, tc.packet)
			}
			if ok && got != tc.want {
				t.Fatalf("dst = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestParseNFLOGPacket(t *testing.T) {
	payload := buildIPv4Packet(1, 8, "198.51.100.7", nil)

	t.Run("multiple attributes", func(t *testing.T) {
		msg := buildNFLOGPacketMessage(payload)
		got, ok := ParseNFLOGPacket(msg)
		if !ok {
			t.Fatalf("packet not parsed")
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch: %v", got)
		}
	})

	t.Run("attribute flags are masked", func(t *testing.T) {
		attrs := appendNFNLAttr(nil, 0x8000|nfulnlAttrPayload, payload)
		msg := buildNFNLMessage(nfulnlPacketType, 0, 2, 42, 1, attrs)
		if _, ok := ParseNFLOGPacket(msg); !ok {
			t.Fatalf("flagged payload attribute was not parsed")
		}
	})

	t.Run("config message is not a packet", func(t *testing.T) {
		msg := buildNFLOGConfigCmdMessage(1, 2, 0, nfulnlCfgCmdPFBind)
		if _, ok := ParseNFLOGPacket(msg); ok {
			t.Fatalf("config message parsed as packet")
		}
	})

	t.Run("missing payload", func(t *testing.T) {
		attrs := appendNFNLAttr(nil, 1, []byte{0, 0, 0, 0})
		msg := buildNFNLMessage(nfulnlPacketType, 0, 2, 42, 1, attrs)
		if _, ok := ParseNFLOGPacket(msg); ok {
			t.Fatalf("message without payload parsed")
		}
	})

	t.Run("truncated message", func(t *testing.T) {
		msg := buildNFLOGPacketMessage(payload)
		if _, ok := ParseNFLOGPacket(msg[:12]); ok {
			t.Fatalf("truncated header parsed")
		}
		msg[0] = 0xff
		msg[1] = 0xff
		if _, ok := ParseNFLOGPacket(msg); ok {
			t.Fatalf("oversized message parsed")
		}
	})

	t.Run("broken attribute length", func(t *testing.T) {
		attrs := appendNFNLAttr(nil, nfulnlAttrPayload, payload)
		msg := buildNFNLMessage(nfulnlPacketType, 0, 2, 42, 1, attrs)
		binary.NativeEndian.PutUint16(msg[nlmsgHeaderLen+4:], 1)
		if _, ok := ParseNFLOGPacket(msg); ok {
			t.Fatalf("attribute with zero length parsed")
		}
	})
}

func TestParseNFLOGPacketsBuffer(t *testing.T) {
	first := buildIPv4Packet(1, 8, "198.51.100.1", nil)
	second := buildIPv4Packet(1, 8, "203.0.113.2", []byte{1, 1, 1, 0})
	buf := buildNFLOGPacketMessage(first)
	buf = append(buf, buildNFLOGConfigCmdMessage(9, 2, 0, nfulnlCfgCmdPFBind)...)
	buf = append(buf, buildNFLOGPacketMessage(second)...)

	payloads := ParseNFLOGPackets(buf)
	if len(payloads) != 2 {
		t.Fatalf("payloads = %d, want 2", len(payloads))
	}
	if !bytes.Equal(payloads[0], first) || !bytes.Equal(payloads[1], second) {
		t.Fatalf("payload order mismatch")
	}

	got, ok := ExtractICMPEchoDstIP(payloads[1])
	if !ok || got != ip("203.0.113.2") {
		t.Fatalf("second payload dst = %s, ok=%v", got, ok)
	}

	if messages := SplitNLMessages(buf); len(messages) != 3 {
		t.Fatalf("split messages = %d, want 3", len(messages))
	}
	if messages := SplitNLMessages(buf[:len(buf)-3]); len(messages) != 2 {
		t.Fatalf("truncated buffer split = %d, want 2", len(messages))
	}
}

func TestParseNLMSGError(t *testing.T) {
	seq, errno, ok := ParseNLMSGError(buildNLMSGError(17, 0))
	if !ok || seq != 17 || errno != 0 {
		t.Fatalf("ack parse = seq %d errno %d ok %v", seq, errno, ok)
	}

	seq, errno, ok = ParseNLMSGError(buildNLMSGError(18, -1))
	if !ok || seq != 18 || errno != -1 {
		t.Fatalf("error parse = seq %d errno %d ok %v", seq, errno, ok)
	}

	if _, _, ok := ParseNLMSGError(buildNFLOGPacketMessage(nil)); ok {
		t.Fatalf("packet message parsed as nlmsgerr")
	}
	if _, _, ok := ParseNLMSGError([]byte{0, 1, 2}); ok {
		t.Fatalf("short message parsed as nlmsgerr")
	}
}

func TestNFLOGConfigMessages(t *testing.T) {
	msg := buildNFLOGConfigCmdMessage(5, 2, 0, nfulnlCfgCmdPFBind)
	if got := binary.NativeEndian.Uint16(msg[4:6]); got != nfulnlConfigType {
		t.Fatalf("type = 0x%x, want 0x%x", got, nfulnlConfigType)
	}
	if flags := binary.NativeEndian.Uint16(msg[6:8]); flags&nlmsgRequest == 0 || flags&nlmFACK == 0 {
		t.Fatalf("flags = 0x%x, want request|ack", flags)
	}
	if seq := binary.NativeEndian.Uint32(msg[8:12]); seq != 5 {
		t.Fatalf("seq = %d, want 5", seq)
	}
	if msg[16] != 2 {
		t.Fatalf("family = %d, want AF_INET", msg[16])
	}
	if resID := binary.BigEndian.Uint16(msg[18:20]); resID != 0 {
		t.Fatalf("pf command res_id = %d, want 0", resID)
	}
	attrs := decodeNFNLAttrs(t, msg)
	if cmd := attrs[nfulnlAttrCfgCmd]; len(cmd) != 1 || cmd[0] != nfulnlCfgCmdPFBind {
		t.Fatalf("command attribute = %v", cmd)
	}

	bind := buildNFLOGConfigCmdMessage(6, 0, 42, nfulnlCfgCmdBind)
	if resID := binary.BigEndian.Uint16(bind[18:20]); resID != 42 {
		t.Fatalf("bind res_id = %d, want 42", resID)
	}

	mode := buildNFLOGConfigModeMessage(7, 42, nflogCopyRange)
	attrs = decodeNFNLAttrs(t, mode)
	cfgMode := attrs[nfulnlAttrCfgMode]
	if len(cfgMode) != 6 {
		t.Fatalf("mode attribute length = %d, want 6", len(cfgMode))
	}
	if copyRange := binary.BigEndian.Uint32(cfgMode[0:4]); copyRange != nflogCopyRange {
		t.Fatalf("copy range = %d, want %d", copyRange, nflogCopyRange)
	}
	if cfgMode[4] != nfulnlCopyPacket {
		t.Fatalf("copy mode = %d, want %d", cfgMode[4], nfulnlCopyPacket)
	}
}

func TestValidateNFLOGGroup(t *testing.T) {
	if err := validateNFLOGGroup(1); err != nil {
		t.Fatalf("group 1: %v", err)
	}
	if err := validateNFLOGGroup(42); err != nil {
		t.Fatalf("group 42: %v", err)
	}
	if err := validateNFLOGGroup(65535); err != nil {
		t.Fatalf("group 65535: %v", err)
	}
	for _, group := range []int{-1, 0, 65536} {
		if err := validateNFLOGGroup(group); err == nil {
			t.Fatalf("group %d: expected error", group)
		}
	}
}
