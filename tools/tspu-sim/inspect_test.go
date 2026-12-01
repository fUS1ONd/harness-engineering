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
	gotBytes, info, err := ReadAndInspectFirstMessage(&chunkedReader{data: raw, chunkSize: 3})
	if err != nil {
		t.Fatalf("ReadAndInspectFirstMessage: %v", err)
	}
	if !bytes.Equal(gotBytes, raw) {
		t.Fatalf("bytes mismatch: got %d bytes, want %d", len(gotBytes), len(raw))
	}
	if info.Kind != TrafficTLSClientHello || !info.HasSNI || info.SNI != "example.com" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestReadAndInspectTLSClientHelloWithoutSNI(t *testing.T) {
	raw := buildClientHelloRecord(t, "")
	gotBytes, info, err := ReadAndInspectFirstMessage(&chunkedReader{data: raw, chunkSize: 7})
	if err != nil {
		t.Fatalf("ReadAndInspectFirstMessage: %v", err)
	}
	if !bytes.Equal(gotBytes, raw) {
		t.Fatalf("bytes mismatch: got %d bytes, want %d", len(gotBytes), len(raw))
	}
	if info.Kind != TrafficTLSClientHello || info.HasSNI || info.SNI != "" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestReadAndInspectHTTP(t *testing.T) {
	req := []byte("GET /path HTTP/1.1\r\nUser-Agent: test\r\nhOsT: Ya.RU:8080\r\n\r\n")
	gotBytes, info, err := ReadAndInspectFirstMessage(&chunkedReader{data: req, chunkSize: 4})
	if err != nil {
		t.Fatalf("ReadAndInspectFirstMessage: %v", err)
	}
	if !bytes.Equal(gotBytes, req) {
		t.Fatalf("bytes mismatch: got %q, want %q", gotBytes, req)
	}
	if info.Kind != TrafficHTTP || info.Host != "ya.ru" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestReadAndInspectTruncatedAndMalformedNoPanic(t *testing.T) {
	valid := buildClientHelloRecord(t, "ya.ru")
	for cut := 1; cut < len(valid); cut++ {
		raw := valid[:cut]
		_, _, _ = ReadAndInspectFirstMessage(bytes.NewReader(raw))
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
		gotBytes, info, err := ReadAndInspectFirstMessage(bytes.NewReader(m))
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			t.Fatalf("unexpected err for %x: %v", m, err)
		}
		if len(gotBytes) == 0 {
			t.Fatalf("expected non-empty bytes for %x", m)
		}
		if m[0] == 0x16 && info.HasSNI {
			t.Fatalf("expected no SNI for malformed %x, got %+v", m, info)
		}
	}
}
