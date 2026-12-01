package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func buildClientHelloRecord(t *testing.T, serverName string) []byte {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	errCh := make(chan error, 1)
	go func() {
		tlsClient := tls.Client(clientConn, &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true,
		})
		errCh <- tlsClient.Handshake()
	}()

	hdr := make([]byte, 5)
	if _, err := io.ReadFull(serverConn, hdr); err != nil {
		t.Fatalf("read TLS header: %v", err)
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, recLen)
	if _, err := io.ReadFull(serverConn, body); err != nil {
		t.Fatalf("read TLS body: %v", err)
	}
	_ = serverConn.Close()
	<-errCh

	return append(hdr, body...)
}

func splitTLSRecordIntoTwo(t *testing.T, record []byte, splitAt int) []byte {
	t.Helper()
	if len(record) < 5 {
		t.Fatalf("record too short: %d", len(record))
	}
	payload := record[5:]
	if splitAt <= 0 || splitAt >= len(payload) {
		t.Fatalf("invalid splitAt %d for payload len %d", splitAt, len(payload))
	}
	part1 := payload[:splitAt]
	part2 := payload[splitAt:]

	makeRec := func(p []byte) []byte {
		out := make([]byte, 5+len(p))
		out[0] = record[0]
		out[1] = record[1]
		out[2] = record[2]
		binary.BigEndian.PutUint16(out[3:5], uint16(len(p)))
		copy(out[5:], p)
		return out
	}

	return append(makeRec(part1), makeRec(part2)...)
}

type chunkedReader struct {
	data      []byte
	chunkSize int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := c.chunkSize
	if n > len(c.data) {
		n = len(c.data)
	}
	if n > len(p) {
		n = len(p)
	}
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func TestReadAndInspectTLSClientHelloWithSNI(t *testing.T) {
	raw := buildClientHelloRecord(t, "Example.COM")
	gotInitial, gotTrailing, info, err := ReadAndInspectFirstMessage(&chunkedReader{data: raw, chunkSize: 3})
	if err != nil {
		t.Fatalf("ReadAndInspectFirstMessage: %v", err)
	}
	if !bytes.Equal(gotInitial, raw) {
		t.Fatalf("initial mismatch: got %d bytes, want %d", len(gotInitial), len(raw))
	}
	if len(gotTrailing) != 0 {
		t.Fatalf("expected empty trailing, got %d bytes", len(gotTrailing))
	}
	if info.Kind != TrafficTLSClientHello || !info.HasSNI || info.SNI != "example.com" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestReadAndInspectTLSClientHelloWithoutSNI(t *testing.T) {
	raw := buildClientHelloRecord(t, "")
	gotInitial, gotTrailing, info, err := ReadAndInspectFirstMessage(&chunkedReader{data: raw, chunkSize: 7})
	if err != nil {
		t.Fatalf("ReadAndInspectFirstMessage: %v", err)
	}
	if !bytes.Equal(gotInitial, raw) {
		t.Fatalf("initial mismatch: got %d bytes, want %d", len(gotInitial), len(raw))
	}
	if len(gotTrailing) != 0 {
		t.Fatalf("expected empty trailing, got %d bytes", len(gotTrailing))
	}
	if info.Kind != TrafficTLSClientHello || info.HasSNI || info.SNI != "" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestReadAndInspectTLSClientHelloFragmentedAcrossTwoRecords(t *testing.T) {
	t.Run("with-sni-mid-split", func(t *testing.T) {
		single := buildClientHelloRecord(t, "Sub.Example.COM")
		twoRecs := splitTLSRecordIntoTwo(t, single, len(single[5:])/2)

		gotInitial, gotTrailing, info, err := ReadAndInspectFirstMessage(&chunkedReader{data: twoRecs, chunkSize: 5})
		if err != nil {
			t.Fatalf("ReadAndInspectFirstMessage: %v", err)
		}
		if !bytes.Equal(gotInitial, twoRecs) {
			t.Fatalf("initial mismatch: got %d bytes, want %d", len(gotInitial), len(twoRecs))
		}
		if len(gotTrailing) != 0 {
			t.Fatalf("expected empty trailing, got %d bytes", len(gotTrailing))
		}
		if info.Kind != TrafficTLSClientHello || !info.HasSNI || info.SNI != "sub.example.com" {
			t.Fatalf("unexpected info: %+v", info)
		}
		if direct := ParseTLSClientHello(twoRecs); direct != info {
			t.Fatalf("ParseTLSClientHello mismatch: got %+v, want %+v", direct, info)
		}
	})

	t.Run("with-sni-header-split", func(t *testing.T) {
		single := buildClientHelloRecord(t, "ya.ru")
		twoRecs := splitTLSRecordIntoTwo(t, single, 2)

		gotInitial, gotTrailing, info, err := ReadAndInspectFirstMessage(bytes.NewReader(twoRecs))
		if err != nil {
			t.Fatalf("ReadAndInspectFirstMessage: %v", err)
		}
		if !bytes.Equal(gotInitial, twoRecs) {
			t.Fatalf("initial mismatch: got %d bytes, want %d", len(gotInitial), len(twoRecs))
		}
		if len(gotTrailing) != 0 {
			t.Fatalf("expected empty trailing, got %d bytes", len(gotTrailing))
		}
		if info.Kind != TrafficTLSClientHello || !info.HasSNI || info.SNI != "ya.ru" {
			t.Fatalf("unexpected info: %+v", info)
		}
	})

	t.Run("without-sni", func(t *testing.T) {
		single := buildClientHelloRecord(t, "")
		twoRecs := splitTLSRecordIntoTwo(t, single, len(single[5:])/2)

		gotInitial, gotTrailing, info, err := ReadAndInspectFirstMessage(&chunkedReader{data: twoRecs, chunkSize: 9})
		if err != nil {
			t.Fatalf("ReadAndInspectFirstMessage: %v", err)
		}
		if !bytes.Equal(gotInitial, twoRecs) {
			t.Fatalf("initial mismatch: got %d bytes, want %d", len(gotInitial), len(twoRecs))
		}
		if len(gotTrailing) != 0 {
			t.Fatalf("expected empty trailing, got %d bytes", len(gotTrailing))
		}
		if info.Kind != TrafficTLSClientHello || info.HasSNI || info.SNI != "" {
			t.Fatalf("unexpected info: %+v", info)
		}
		if direct := ParseTLSClientHello(twoRecs); direct != info {
			t.Fatalf("ParseTLSClientHello mismatch: got %+v, want %+v", direct, info)
		}
	})
}

func TestReadAndInspectTLSClientHelloWithCoalescedRound2(t *testing.T) {
	ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}

	t.Run("single-record", func(t *testing.T) {
		ch := buildClientHelloRecord(t, "")
		coalesced := append(append([]byte(nil), ch...), ccs...)

		gotInitial, gotTrailing, info, err := ReadAndInspectFirstMessage(bytes.NewReader(coalesced))
		if err != nil {
			t.Fatalf("ReadAndInspectFirstMessage: %v", err)
		}
		if !bytes.Equal(gotInitial, ch) {
			t.Fatalf("initial mismatch: got %d bytes, want %d", len(gotInitial), len(ch))
		}
		if !bytes.Equal(gotTrailing, ccs) {
			t.Fatalf("trailing mismatch: got %x, want %x", gotTrailing, ccs)
		}
		if info.Kind != TrafficTLSClientHello || info.HasSNI {
			t.Fatalf("unexpected info: %+v", info)
		}
	})

	t.Run("two-records", func(t *testing.T) {
		single := buildClientHelloRecord(t, "ya.ru")
		twoRecs := splitTLSRecordIntoTwo(t, single, len(single[5:])/2)
		coalesced := append(append([]byte(nil), twoRecs...), ccs...)

		gotInitial, gotTrailing, info, err := ReadAndInspectFirstMessage(bytes.NewReader(coalesced))
		if err != nil {
			t.Fatalf("ReadAndInspectFirstMessage: %v", err)
		}
		if !bytes.Equal(gotInitial, twoRecs) {
			t.Fatalf("initial mismatch: got %d bytes, want %d", len(gotInitial), len(twoRecs))
		}
		if !bytes.Equal(gotTrailing, ccs) {
			t.Fatalf("trailing mismatch: got %x, want %x", gotTrailing, ccs)
		}
		if info.Kind != TrafficTLSClientHello || !info.HasSNI || info.SNI != "ya.ru" {
			t.Fatalf("unexpected info: %+v", info)
		}
	})
}

func TestReadAndInspectHTTP(t *testing.T) {
	req := []byte("GET /path HTTP/1.1\r\nUser-Agent: test\r\nhOsT: Ya.RU:8080\r\n\r\n")
	gotInitial, gotTrailing, info, err := ReadAndInspectFirstMessage(&chunkedReader{data: req, chunkSize: 4})
	if err != nil {
		t.Fatalf("ReadAndInspectFirstMessage: %v", err)
	}
	if !bytes.Equal(gotInitial, req) {
		t.Fatalf("bytes mismatch: got %q, want %q", gotInitial, req)
	}
	if len(gotTrailing) != 0 {
		t.Fatalf("expected empty trailing, got %d bytes", len(gotTrailing))
	}
	if info.Kind != TrafficHTTP || info.Host != "ya.ru" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestReadAndInspectHTTPAbsoluteFormAndConflictingHosts(t *testing.T) {
	cases := []struct {
		name string
		req  string
		want InspectResult
	}{
		{
			name: "absolute-form overrides Host header",
			req:  "GET http://evil.example:8080/path HTTP/1.1\r\nHost: ya.ru\r\n\r\n",
			want: InspectResult{Kind: TrafficHTTP, Host: "evil.example"},
		},
		{
			name: "absolute-form without Host header",
			req:  "GET http://YA.RU/path HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
			want: InspectResult{Kind: TrafficHTTP, Host: "ya.ru"},
		},
		{
			name: "conflicting Host headers rejected as unknown",
			req:  "GET / HTTP/1.1\r\nHost: ya.ru\r\nHost: evil.example\r\n\r\n",
			want: InspectResult{Kind: TrafficUnknown},
		},
		{
			name: "absolute-form with conflicting Host headers rejected as unknown",
			req:  "GET http://ya.ru/path HTTP/1.1\r\nHost: ya.ru\r\nHost: evil.example\r\n\r\n",
			want: InspectResult{Kind: TrafficUnknown},
		},
		{
			name: "empty Host header rejected as unknown",
			req:  "GET / HTTP/1.1\r\nHost:   \r\n\r\n",
			want: InspectResult{Kind: TrafficUnknown},
		},
		{
			name: "truncated HTTP without header terminator rejected as unknown",
			req:  "GET / HTTP/1.1\r\nHost: ya.ru\r\n",
			want: InspectResult{Kind: TrafficUnknown},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotInitial, _, info, err := ReadAndInspectFirstMessage(&chunkedReader{data: []byte(tc.req), chunkSize: 5})
			if err != nil {
				t.Fatalf("ReadAndInspectFirstMessage: %v", err)
			}
			if string(gotInitial) != tc.req {
				t.Fatalf("bytes mismatch: got %q, want %q", gotInitial, tc.req)
			}
			if info != tc.want {
				t.Fatalf("got %+v, want %+v", info, tc.want)
			}
		})
	}
}

func TestReadAndInspectTruncatedAndMalformedNoPanic(t *testing.T) {
	valid := buildClientHelloRecord(t, "ya.ru")
	for cut := 1; cut < len(valid); cut++ {
		raw := valid[:cut]
		_, _, _, _ = ReadAndInspectFirstMessage(bytes.NewReader(raw))
		_ = ParseTLSClientHello(raw)
	}

	malformed := [][]byte{
		{0x16, 0x03, 0x01, 0x00, 0x00},
		{0x16, 0x03, 0x01, 0xff, 0xff, 0x01, 0x00, 0x00, 0x01},
		{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0xff, 0xff, 0xff, 0x00},
		{0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb},
		[]byte("SSH-2.0-OpenSSH_9.0\r\n"),
		[]byte("GET / HTTP/1.1\r\nNoHost: 1\r\n\r\n"),
	}
	for _, m := range malformed {
		gotInitial, _, info, err := ReadAndInspectFirstMessage(bytes.NewReader(m))
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			t.Fatalf("unexpected err for %x: %v", m, err)
		}
		if len(gotInitial) == 0 {
			t.Fatalf("expected non-empty bytes for %x", m)
		}
		if m[0] == 0x16 && info.HasSNI {
			t.Fatalf("expected no SNI for malformed %x, got %+v", m, info)
		}
	}
}
