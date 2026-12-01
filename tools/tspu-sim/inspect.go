package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/url"
	"strings"
)

const (
	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	tlsExtServerName        = 0x0000
	tlsNameTypeHostName     = 0x00

	maxClientHelloRecord = 32768
	maxHTTPHeaderLen     = 16384
)

var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("HEAD "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
	[]byte("TRACE "),
}

func ReadAndInspectFirstMessage(r io.Reader) ([]byte, []byte, InspectResult, error) {
	buf := make([]byte, 0, 2048)
	tmp := make([]byte, 2048)

	n, rerr := r.Read(tmp)
	if n > 0 {
		buf = append(buf, tmp[:n]...)
	}
	if len(buf) == 0 {
		return nil, nil, InspectResult{Kind: TrafficUnknown}, rerr
	}

	if buf[0] == tlsContentTypeHandshake {
		ensure := func(target int) bool {
			for len(buf) < target {
				if rerr != nil {
					return false
				}
				need := target - len(buf)
				if need > len(tmp) {
					need = len(tmp)
				}
				n, rerr = r.Read(tmp[:need])
				if n > 0 {
					buf = append(buf, tmp[:n]...)
				}
				if n == 0 && rerr == nil {
					return false
				}
			}
			return true
		}

		var hs []byte
		offset := 0
		for {
			if !ensure(offset + 5) {
				return buf, nil, InspectResult{Kind: TrafficUnknown}, nil
			}
			if buf[offset] != tlsContentTypeHandshake || buf[offset+1] != 0x03 {
				return buf, nil, InspectResult{Kind: TrafficUnknown}, nil
			}
			recLen := int(binary.BigEndian.Uint16(buf[offset+3 : offset+5]))
			if recLen == 0 || len(hs)+recLen > maxClientHelloRecord || offset+5+recLen > maxClientHelloRecord {
				return buf, nil, InspectResult{Kind: TrafficUnknown}, nil
			}
			recEnd := offset + 5 + recLen
			if !ensure(recEnd) {
				return buf, nil, InspectResult{Kind: TrafficUnknown}, nil
			}
			hs = append(hs, buf[offset+5:recEnd]...)
			offset = recEnd

			if len(hs) < 4 {
				continue
			}
			if hs[0] != tlsHandshakeClientHello {
				return buf, nil, InspectResult{Kind: TrafficUnknown}, nil
			}
			hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if hsLen < 38 || 4+hsLen > maxClientHelloRecord {
				return buf, nil, InspectResult{Kind: TrafficUnknown}, nil
			}
			if len(hs) < 4+hsLen {
				continue
			}

			initial := buf[:offset:offset]
			var trailing []byte
			if len(buf) > offset {
				trailing = buf[offset:]
			}
			return initial, trailing, parseTLSClientHelloHandshake(hs[:4+hsLen]), nil
		}
	}

	if couldBeHTTP(buf) {
		for len(buf) < maxHTTPHeaderLen {
			if !couldBeHTTP(buf) {
				return buf, nil, InspectResult{Kind: TrafficUnknown}, nil
			}
			if hasHTTPMethod(buf) && hasHTTPHeaderEnd(buf) {
				break
			}
			if rerr != nil {
				break
			}
			need := maxHTTPHeaderLen - len(buf)
			if need > len(tmp) {
				need = len(tmp)
			}
			n, rerr = r.Read(tmp[:need])
			if n > 0 {
				buf = append(buf, tmp[:n]...)
			}
			if n == 0 && rerr == nil {
				break
			}
		}
		if hasHTTPMethod(buf) && hasHTTPHeaderEnd(buf) {
			return buf, nil, ParseHTTPHost(buf), nil
		}
	}

	return buf, nil, InspectResult{Kind: TrafficUnknown}, nil
}

func ParseTLSClientHello(data []byte) InspectResult {
	var hs []byte
	offset := 0
	for offset < len(data) {
		if len(data)-offset < 5 {
			return InspectResult{Kind: TrafficUnknown}
		}
		if data[offset] != tlsContentTypeHandshake || data[offset+1] != 0x03 {
			return InspectResult{Kind: TrafficUnknown}
		}
		recLen := int(binary.BigEndian.Uint16(data[offset+3 : offset+5]))
		if recLen == 0 || len(hs)+recLen > maxClientHelloRecord || offset+5+recLen > len(data) {
			return InspectResult{Kind: TrafficUnknown}
		}
		hs = append(hs, data[offset+5:offset+5+recLen]...)
		offset += 5 + recLen

		if len(hs) < 4 {
			continue
		}
		if hs[0] != tlsHandshakeClientHello {
			return InspectResult{Kind: TrafficUnknown}
		}
		hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if hsLen < 38 || 4+hsLen > maxClientHelloRecord {
			return InspectResult{Kind: TrafficUnknown}
		}
		if len(hs) >= 4+hsLen {
			return parseTLSClientHelloHandshake(hs[:4+hsLen])
		}
	}
	return InspectResult{Kind: TrafficUnknown}
}

func parseTLSClientHelloHandshake(hs []byte) InspectResult {
	if len(hs) < 4 || hs[0] != tlsHandshakeClientHello {
		return InspectResult{Kind: TrafficUnknown}
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen < 38 || 4+hsLen > len(hs) {
		return InspectResult{Kind: TrafficUnknown}
	}

	body := hs[4 : 4+hsLen]
	pos := 2 + 32 // client_version (2) + random (32)
	if pos >= len(body) {
		return InspectResult{Kind: TrafficUnknown}
	}

	// session_id
	sessionIDLen := int(body[pos])
	pos++
	if pos+sessionIDLen > len(body) {
		return InspectResult{Kind: TrafficUnknown}
	}
	pos += sessionIDLen

	// cipher_suites
	if pos+2 > len(body) {
		return InspectResult{Kind: TrafficUnknown}
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+cipherSuitesLen > len(body) {
		return InspectResult{Kind: TrafficUnknown}
	}
	pos += cipherSuitesLen

	// compression_methods
	if pos+1 > len(body) {
		return InspectResult{Kind: TrafficUnknown}
	}
	compLen := int(body[pos])
	pos++
	if pos+compLen > len(body) {
		return InspectResult{Kind: TrafficUnknown}
	}
	pos += compLen

	// Нет блока расширений — валидный ClientHello без SNI.
	if pos == len(body) {
		return InspectResult{Kind: TrafficTLSClientHello, HasSNI: false}
	}

	if pos+2 > len(body) {
		return InspectResult{Kind: TrafficUnknown}
	}
	extsLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extsLen > len(body) {
		return InspectResult{Kind: TrafficUnknown}
	}
	exts := body[pos : pos+extsLen]

	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			return InspectResult{Kind: TrafficUnknown}
		}
		extData := exts[:extLen]
		exts = exts[extLen:]

		if extType != tlsExtServerName {
			continue
		}
		if len(extData) < 2 {
			return InspectResult{Kind: TrafficUnknown}
		}
		listLen := int(binary.BigEndian.Uint16(extData[0:2]))
		if 2+listLen > len(extData) {
			return InspectResult{Kind: TrafficUnknown}
		}
		list := extData[2 : 2+listLen]
		for len(list) >= 3 {
			nameType := list[0]
			nameLen := int(binary.BigEndian.Uint16(list[1:3]))
			list = list[3:]
			if nameLen > len(list) {
				return InspectResult{Kind: TrafficUnknown}
			}
			name := list[:nameLen]
			list = list[nameLen:]
			if nameType == tlsNameTypeHostName && len(name) > 0 {
				return InspectResult{
					Kind:   TrafficTLSClientHello,
					HasSNI: true,
					SNI:    normalizeDomain(string(name)),
				}
			}
		}
	}

	return InspectResult{Kind: TrafficTLSClientHello, HasSNI: false}
}

func ParseHTTPHost(data []byte) InspectResult {
	headerBlock := data
	if idx := bytes.Index(data, []byte("\r\n\r\n")); idx >= 0 {
		headerBlock = data[:idx]
	} else if idx := bytes.Index(data, []byte("\n\n")); idx >= 0 {
		headerBlock = data[:idx]
	}

	lines := strings.Split(string(headerBlock), "\n")
	if len(lines) == 0 {
		return InspectResult{Kind: TrafficUnknown}
	}

	reqLine := strings.TrimRight(lines[0], "\r")
	fields := strings.Fields(reqLine)
	if len(fields) < 2 {
		return InspectResult{Kind: TrafficUnknown}
	}
	method, target := fields[0], fields[1]

	var targetHost string
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			return InspectResult{Kind: TrafficUnknown}
		}
		targetHost = normalizeDomain(u.Hostname())
		if targetHost == "" {
			return InspectResult{Kind: TrafficUnknown}
		}
	} else if method == "CONNECT" && !strings.HasPrefix(target, "/") {
		targetHost = extractHTTPHost(target)
		if targetHost == "" {
			return InspectResult{Kind: TrafficUnknown}
		}
	}

	var headerHost string
	seenHost := false
	for i := 1; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], "\r")
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if !strings.EqualFold(name, "Host") {
			continue
		}
		val := extractHTTPHost(line[colon+1:])
		if val == "" {
			return InspectResult{Kind: TrafficUnknown}
		}
		if seenHost && val != headerHost {
			return InspectResult{Kind: TrafficUnknown}
		}
		headerHost = val
		seenHost = true
	}

	if targetHost != "" {
		return InspectResult{
			Kind: TrafficHTTP,
			Host: targetHost,
		}
	}
	return InspectResult{
		Kind: TrafficHTTP,
		Host: headerHost,
	}
}

func extractHTTPHost(raw string) string {
	val := strings.TrimSpace(raw)
	if val == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(val); err == nil {
		val = host
	} else {
		val = strings.TrimPrefix(strings.TrimSuffix(val, "]"), "[")
	}
	return normalizeDomain(val)
}

func couldBeHTTP(buf []byte) bool {
	for _, m := range httpMethods {
		if len(buf) < len(m) {
			if bytes.HasPrefix(m, buf) {
				return true
			}
		} else if bytes.HasPrefix(buf, m) {
			return true
		}
	}
	return false
}

func hasHTTPMethod(buf []byte) bool {
	for _, m := range httpMethods {
		if bytes.HasPrefix(buf, m) {
			return true
		}
	}
	return false
}

func hasHTTPHeaderEnd(buf []byte) bool {
	return bytes.Contains(buf, []byte("\r\n\r\n")) || bytes.Contains(buf, []byte("\n\n"))
}
