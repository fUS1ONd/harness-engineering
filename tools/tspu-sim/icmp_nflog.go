package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	nfnlSubsysULog = 4

	nfulnlMsgPacket = 0
	nfulnlMsgConfig = 1

	nfulnlCfgCmdBind     = 1
	nfulnlCfgCmdUnbind   = 2
	nfulnlCfgCmdPFBind   = 3
	nfulnlCfgCmdPFUnbind = 4

	nfulnlCopyPacket = 2

	nfulnlAttrCfgCmd  = 1
	nfulnlAttrCfgMode = 2
	nfulnlAttrPayload = 9

	nlmsgHeaderLen  = 16
	nlattrHeaderLen = 4
	nlmsgAlignTo    = 4
	nlattrTypeMask  = 0x3fff
	nlmsgRequest    = 0x1
	nlmFACK         = 0x4
	nlmsgErrorType  = 2
	nfnetlinkV0     = 0
)

var (
	nfulnlPacketType = uint16(nfnlSubsysULog<<8) | uint16(nfulnlMsgPacket)
	nfulnlConfigType = uint16(nfnlSubsysULog<<8) | uint16(nfulnlMsgConfig)
)

func ParseNFLOGPacket(msg []byte) ([]byte, bool) {
	if len(msg) < nlmsgHeaderLen {
		return nil, false
	}
	msgLen := int(binary.NativeEndian.Uint32(msg[0:4]))
	if msgLen < nlmsgHeaderLen || msgLen > len(msg) {
		return nil, false
	}
	if binary.NativeEndian.Uint16(msg[4:6]) != nfulnlPacketType {
		return nil, false
	}

	body := msg[nlmsgHeaderLen:msgLen]
	if len(body) < 4 {
		return nil, false
	}
	attrs := body[4:]
	for len(attrs) >= nlattrHeaderLen {
		attrLen := int(binary.NativeEndian.Uint16(attrs[0:2]))
		attrType := binary.NativeEndian.Uint16(attrs[2:4]) & nlattrTypeMask
		if attrLen < nlattrHeaderLen || attrLen > len(attrs) {
			return nil, false
		}
		if attrType == nfulnlAttrPayload {
			return attrs[nlattrHeaderLen:attrLen], true
		}
		aligned := nlmsgAlign(attrLen)
		if aligned > len(attrs) {
			break
		}
		attrs = attrs[aligned:]
	}
	return nil, false
}

func ParseNFLOGPackets(buf []byte) [][]byte {
	var payloads [][]byte
	for _, msg := range SplitNLMessages(buf) {
		if payload, ok := ParseNFLOGPacket(msg); ok {
			payloads = append(payloads, payload)
		}
	}
	return payloads
}

func SplitNLMessages(buf []byte) [][]byte {
	var messages [][]byte
	for len(buf) >= nlmsgHeaderLen {
		msgLen := int(binary.NativeEndian.Uint32(buf[0:4]))
		if msgLen < nlmsgHeaderLen || msgLen > len(buf) {
			break
		}
		messages = append(messages, buf[:msgLen])
		aligned := nlmsgAlign(msgLen)
		if aligned > len(buf) {
			break
		}
		buf = buf[aligned:]
	}
	return messages
}

func ParseNLMSGError(msg []byte) (seq uint32, errno int32, ok bool) {
	if len(msg) < nlmsgHeaderLen+nlattrHeaderLen {
		return 0, 0, false
	}
	msgLen := int(binary.NativeEndian.Uint32(msg[0:4]))
	if msgLen < nlmsgHeaderLen+nlattrHeaderLen || msgLen > len(msg) {
		return 0, 0, false
	}
	if binary.NativeEndian.Uint16(msg[4:6]) != nlmsgErrorType {
		return 0, 0, false
	}
	seq = binary.NativeEndian.Uint32(msg[8:12])
	errno = int32(binary.NativeEndian.Uint32(msg[nlmsgHeaderLen : nlmsgHeaderLen+nlattrHeaderLen]))
	return seq, errno, true
}

func ExtractICMPEchoDstIP(packet []byte) (netip.Addr, bool) {
	if len(packet) < 20 {
		return netip.Addr{}, false
	}
	if packet[0]>>4 != 4 {
		return netip.Addr{}, false
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < 20 || len(packet) < ihl {
		return netip.Addr{}, false
	}
	if binary.BigEndian.Uint16(packet[6:8])&0x1fff != 0 {
		return netip.Addr{}, false
	}
	if packet[9] != 1 {
		return netip.Addr{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen < ihl+8 || len(packet) < ihl+8 {
		return netip.Addr{}, false
	}
	if packet[ihl] != 8 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{packet[16], packet[17], packet[18], packet[19]}), true
}

func buildNFLOGConfigCmdMessage(seq uint32, family uint8, resID uint16, cmd uint8) []byte {
	attrs := appendNFNLAttr(nil, nfulnlAttrCfgCmd, []byte{cmd})
	return buildNFNLMessage(nfulnlConfigType, nlmsgRequest|nlmFACK, family, resID, seq, attrs)
}

func buildNFLOGConfigModeMessage(seq uint32, group uint16, copyRange uint32) []byte {
	// struct nfulnl_msg_config_mode: __be32 copy_range; __u8 copy_mode; __u8 _pad.
	payload := make([]byte, 6)
	binary.BigEndian.PutUint32(payload[0:4], copyRange)
	payload[4] = nfulnlCopyPacket
	attrs := appendNFNLAttr(nil, nfulnlAttrCfgMode, payload)
	return buildNFNLMessage(nfulnlConfigType, nlmsgRequest|nlmFACK, 0, group, seq, attrs)
}

func buildNFNLMessage(msgType uint16, flags uint16, family uint8, resID uint16, seq uint32, attrs []byte) []byte {
	total := nlmsgHeaderLen + 4 + len(attrs)
	msg := make([]byte, nlmsgHeaderLen+4, total)
	binary.NativeEndian.PutUint32(msg[0:4], uint32(total))
	binary.NativeEndian.PutUint16(msg[4:6], msgType)
	binary.NativeEndian.PutUint16(msg[6:8], flags)
	binary.NativeEndian.PutUint32(msg[8:12], seq)
	binary.NativeEndian.PutUint32(msg[12:16], 0)
	msg[16] = family
	msg[17] = nfnetlinkV0
	binary.BigEndian.PutUint16(msg[18:20], resID)
	return append(msg, attrs...)
}

func appendNFNLAttr(buf []byte, attrType uint16, payload []byte) []byte {
	attrLen := nlattrHeaderLen + len(payload)
	var hdr [nlattrHeaderLen]byte
	binary.NativeEndian.PutUint16(hdr[0:2], uint16(attrLen))
	binary.NativeEndian.PutUint16(hdr[2:4], attrType)
	buf = append(buf, hdr[:]...)
	buf = append(buf, payload...)
	for len(buf)%nlmsgAlignTo != 0 {
		buf = append(buf, 0)
	}
	return buf
}

func nlmsgAlign(n int) int {
	return (n + nlmsgAlignTo - 1) &^ (nlmsgAlignTo - 1)
}

func validateNFLOGGroup(group int) error {
	if group < 1 || group > 65535 {
		return fmt.Errorf("nflog group must be in [1, 65535], got %d", group)
	}
	return nil
}
