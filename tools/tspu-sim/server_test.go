package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type staticResolver struct {
	dst netip.AddrPort
}

func (r staticResolver) Resolve(net.Conn) (netip.AddrPort, error) {
	return r.dst, nil
}

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mock-upstream"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"ya.ru", "*.ya.ru", "a.invalid", "example.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func startMockTLSUpstream(t *testing.T) string {
	t.Helper()
	cert := generateSelfSignedCert(t)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				_, _ = tlsConn.Write([]byte("OK-TLS"))
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startMockHTTPUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK-HTTP:" + r.Host))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func startTestProxy(t *testing.T, policy *Policy, origDst netip.AddrPort, upstreamAddr string) (string, *Server) {
	t.Helper()
	return startTestProxyWithLimiter(t, policy, origDst, upstreamAddr, nil)
}

func startTestProxyWithLimiter(t *testing.T, policy *Policy, origDst netip.AddrPort, upstreamAddr string, limiter *TCPPenaltyBox) (string, *Server) {
	t.Helper()
	srv := NewServer(ServerConfig{
		Policy:   policy,
		Resolver: staticResolver{dst: origDst},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upstreamAddr)
		},
		DialTimeout:      3 * time.Second,
		BlackholeTimeout: 5 * time.Second,
		RateLimiter:      limiter,
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-done
	})

	return ln.Addr().String(), srv
}

func assertBlackholeTimeout(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if n != 0 {
		t.Fatalf("expected 0 bytes in blackhole, got %d bytes (%x)", n, buf[:n])
	}
	if err == nil {
		t.Fatalf("expected timeout error in blackhole, got nil")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("expected timeout (silence), not EOF/RST; got %T: %v", err, err)
	}
}

func TestNonWhiteIPClientHelloNoSNIPassesRound1ThenBlackholesRound2(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	proxyAddr, _ := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), upstream)

	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	// Отправляем фрагментированный ClientHello без SNI, чтобы проверить склейку TCP-сегментов.
	ch := buildClientHelloRecord(t, "")
	for off := 0; off < len(ch); off += 11 {
		end := off + 11
		if end > len(ch) {
			end = len(ch)
		}
		if _, err := conn.Write(ch[off:end]); err != nil {
			t.Fatalf("write ClientHello chunk: %v", err)
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Раунд 1: должны получить TLS ServerHello (record type 0x16, handshake type 0x02).
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatalf("expected ServerHello header in round 1, got err: %v", err)
	}
	if hdr[0] != 0x16 || hdr[1] != 0x03 {
		t.Fatalf("expected TLS Handshake record, got %x", hdr)
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, recLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		t.Fatalf("read ServerHello body: %v", err)
	}
	if len(body) < 1 || body[0] != 0x02 {
		t.Fatalf("expected ServerHello (0x02), got handshake type 0x%02x", body[0])
	}

	// Дочитываем остаток 1-го раунда (Certificate/ServerKeyExchange/ServerHelloDone), пока сервер ждёт 2-й раунд.
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	drain := make([]byte, 8192)
	for {
		_, err := conn.Read(drain)
		if err != nil {
			break
		}
	}

	// Раунд 2: отправляем ChangeCipherSpec (0x14 0x03 0x03 0x00 0x01 0x01) -> должен наступить blackhole.
	ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
	if _, err := conn.Write(ccs); err != nil {
		t.Fatalf("write round 2 ChangeCipherSpec: %v", err)
	}

	assertBlackholeTimeout(t, conn)
}

func TestNonWhiteIPClientHelloWithSNIBlackholes(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	proxyAddr, _ := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), upstream)

	for _, sni := range []string{"a.invalid", "example.com", "ya.ru"} {
		t.Run(sni, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer conn.Close()

			ch := buildClientHelloRecord(t, sni)
			if _, err := conn.Write(ch); err != nil {
				t.Fatalf("write ClientHello: %v", err)
			}
			assertBlackholeTimeout(t, conn)
		})
	}
}

func TestNonWhiteIPHTTPBlackholes(t *testing.T) {
	upstream := startMockHTTPUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	proxyAddr, _ := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:80"), upstream)

	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	req := "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write HTTP request: %v", err)
	}
	assertBlackholeTimeout(t, conn)
}

func TestWhiteIPIPOnlyPassesTLSAndHTTP(t *testing.T) {
	tlsUpstream := startMockTLSUpstream(t)
	httpUpstream := startMockHTTPUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	tlsProxy, _ := startTestProxy(t, policy, netip.MustParseAddrPort("87.250.250.242:443"), tlsUpstream)
	for _, sni := range []string{"a.invalid", "ya.ru", ""} {
		name := sni
		if name == "" {
			name = "no-sni"
		}
		t.Run("tls-"+name, func(t *testing.T) {
			rawConn, err := net.DialTimeout("tcp", tlsProxy, time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			tlsConn := tls.Client(rawConn, &tls.Config{
				ServerName:         sni,
				InsecureSkipVerify: true,
			})
			defer tlsConn.Close()

			_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
			data, err := io.ReadAll(tlsConn)
			if err != nil {
				t.Fatalf("TLS read: %v", err)
			}
			if string(data) != "OK-TLS" {
				t.Fatalf("got %q, want OK-TLS", string(data))
			}
		})
	}

	httpProxy, _ := startTestProxy(t, policy, netip.MustParseAddrPort("87.250.250.242:80"), httpUpstream)
	t.Run("http", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", httpProxy, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = conn.Write([]byte("GET / HTTP/1.1\r\nHost: a.invalid\r\nConnection: close\r\n\r\n"))
		if err != nil {
			t.Fatalf("write HTTP: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "OK-HTTP:a.invalid") {
			t.Fatalf("unexpected HTTP response: %d %q", resp.StatusCode, string(body))
		}
	})
}

func TestWhiteIPStrictSNI(t *testing.T) {
	tlsUpstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyStrictSNI, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	tlsProxy, _ := startTestProxy(t, policy, netip.MustParseAddrPort("87.250.250.242:443"), tlsUpstream)

	for _, sni := range []string{"ya.ru", "sub.ya.ru"} {
		t.Run("allow-"+sni, func(t *testing.T) {
			rawConn, err := net.DialTimeout("tcp", tlsProxy, time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			tlsConn := tls.Client(rawConn, &tls.Config{
				ServerName:         sni,
				InsecureSkipVerify: true,
			})
			defer tlsConn.Close()

			_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
			data, err := io.ReadAll(tlsConn)
			if err != nil {
				t.Fatalf("TLS read: %v", err)
			}
			if string(data) != "OK-TLS" {
				t.Fatalf("got %q, want OK-TLS", string(data))
			}
		})
	}

	for _, sni := range []string{"a.invalid", ""} {
		name := sni
		if name == "" {
			name = "no-sni"
		}
		t.Run("block-"+name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", tlsProxy, time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer conn.Close()

			ch := buildClientHelloRecord(t, sni)
			if _, err := conn.Write(ch); err != nil {
				t.Fatalf("write ClientHello: %v", err)
			}
			assertBlackholeTimeout(t, conn)
		})
	}
}

func TestBlackholeClientCloseCleansUpGoroutine(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	proxyAddr, srv := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), upstream)

	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	ch := buildClientHelloRecord(t, "a.invalid")
	if _, err := conn.Write(ch); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	assertBlackholeTimeout(t, conn)

	if err := conn.Close(); err != nil {
		t.Fatalf("close client: %v", err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if srv.ActiveConns() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutine leak: ActiveConns() = %d, want 0", srv.ActiveConns())
}

type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *recordingConn) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	if n > 0 {
		r.mu.Lock()
		r.buf.Write(p[:n])
		r.mu.Unlock()
	}
	return n, err
}

func (r *recordingConn) Recorded() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.buf.Bytes()...)
}

func TestNonWhiteIPCoalescedRound2NotForwardedToUpstream(t *testing.T) {
	cert := generateSelfSignedCert(t)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	recordedCh := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		rc := &recordingConn{Conn: c}
		defer func() {
			_ = c.Close()
			recordedCh <- rc.Recorded()
		}()
		tlsConn := tls.Server(rc, tlsCfg)
		_ = tlsConn.Handshake()
	}()

	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	proxyAddr, _ := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), ln.Addr().String())

	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	ch := buildClientHelloRecord(t, "")
	ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
	coalesced := append(append([]byte(nil), ch...), ccs...)
	if _, err := conn.Write(coalesced); err != nil {
		t.Fatalf("write coalesced ClientHello+CCS: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatalf("expected ServerHello header in round 1, got err: %v", err)
	}
	if hdr[0] != 0x16 || hdr[1] != 0x03 {
		t.Fatalf("expected TLS Handshake record, got %x", hdr)
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, recLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		t.Fatalf("read ServerHello body: %v", err)
	}
	if len(body) < 1 || body[0] != 0x02 {
		t.Fatalf("expected ServerHello (0x02), got handshake type 0x%02x", body[0])
	}

	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	drain := make([]byte, 8192)
	for {
		if _, err := conn.Read(drain); err != nil {
			break
		}
	}

	assertBlackholeTimeout(t, conn)
	_ = conn.Close()

	select {
	case got := <-recordedCh:
		if !bytes.Equal(got, ch) {
			t.Fatalf("upstream received %d bytes, want exact ClientHello (%d bytes); trailing leaked?", len(got), len(ch))
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for upstream to finish")
	}
}

func TestWhiteIPCoalescedTrailingForwardedInProxyFull(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	ch := buildClientHelloRecord(t, "ya.ru")
	trailing := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
	coalesced := append(append([]byte(nil), ch...), trailing...)

	receivedCh := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, len(coalesced))
		_, _ = io.ReadFull(c, buf)
		receivedCh <- buf
	}()

	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	proxyAddr, _ := startTestProxy(t, policy, netip.MustParseAddrPort("87.250.250.242:443"), ln.Addr().String())

	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write(coalesced); err != nil {
		t.Fatalf("write coalesced: %v", err)
	}

	select {
	case got := <-receivedCh:
		if !bytes.Equal(got, coalesced) {
			t.Fatalf("upstream received %d bytes, want %d bytes", len(got), len(coalesced))
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for upstream bytes")
	}
}

func TestNonWhiteIPFragmentedClientHelloAcrossRecords(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	proxyAddr, _ := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), upstream)

	t.Run("with-sni-blackholes", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()

		single := buildClientHelloRecord(t, "ya.ru")
		twoRecs := splitTLSRecordIntoTwo(t, single, len(single[5:])/2)
		if _, err := conn.Write(twoRecs); err != nil {
			t.Fatalf("write fragmented ClientHello: %v", err)
		}
		assertBlackholeTimeout(t, conn)
	})

	t.Run("without-sni-passes-round1", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()

		single := buildClientHelloRecord(t, "")
		twoRecs := splitTLSRecordIntoTwo(t, single, len(single[5:])/2)
		if _, err := conn.Write(twoRecs); err != nil {
			t.Fatalf("write fragmented ClientHello: %v", err)
		}

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			t.Fatalf("expected ServerHello header in round 1, got err: %v", err)
		}
		if hdr[0] != 0x16 || hdr[1] != 0x03 {
			t.Fatalf("expected TLS Handshake record, got %x", hdr)
		}
	})
}

func TestWhiteIPStrictSNIHTTPAbsoluteFormAndConflictingHosts(t *testing.T) {
	httpUpstream := startMockHTTPUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyStrictSNI, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	httpProxy, _ := startTestProxy(t, policy, netip.MustParseAddrPort("87.250.250.242:80"), httpUpstream)

	t.Run("absolute-form-non-white-blackholes", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", httpProxy, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()

		req := "GET http://evil.example/path HTTP/1.1\r\nHost: ya.ru\r\nConnection: close\r\n\r\n"
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatalf("write HTTP: %v", err)
		}
		assertBlackholeTimeout(t, conn)
	})

	t.Run("conflicting-hosts-blackholes", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", httpProxy, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()

		req := "GET / HTTP/1.1\r\nHost: ya.ru\r\nHost: evil.example\r\nConnection: close\r\n\r\n"
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatalf("write HTTP: %v", err)
		}
		assertBlackholeTimeout(t, conn)
	})

	t.Run("absolute-form-white-allows", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", httpProxy, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()

		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		req := "GET http://ya.ru/path HTTP/1.1\r\nHost: ya.ru\r\nConnection: close\r\n\r\n"
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatalf("write HTTP: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("unexpected HTTP status: %d", resp.StatusCode)
		}
	})
}

func mustTestPenaltyBox(t *testing.T, cfg TCPLimitConfig) *TCPPenaltyBox {
	t.Helper()
	box, err := NewTCPPenaltyBox(cfg, nil)
	if err != nil {
		t.Fatalf("NewTCPPenaltyBox: %v", err)
	}
	return box
}

func TestServerCountsBlockedTCPAttempts(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	limiter := mustTestPenaltyBox(t, TCPLimitConfig{
		Cap:         10,
		ReactionLag: time.Second,
		Block:       10 * time.Second,
		Window:      60 * time.Second,
	})
	proxyAddr, _ := startTestProxyWithLimiter(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), upstream, limiter)

	for i := 1; i <= 2; i++ {
		conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		ch := buildClientHelloRecord(t, "a.invalid")
		if _, err := conn.Write(ch); err != nil {
			t.Fatalf("write ClientHello: %v", err)
		}
		assertBlackholeTimeout(t, conn)
		_ = conn.Close()

		if got := limiter.Snapshot().Entries; got != i {
			t.Fatalf("entries after blocked attempt #%d = %d, want %d", i, got, i)
		}
	}
	if snap := limiter.Snapshot(); snap.HardScheduled {
		t.Fatalf("HARD scheduled below cap: %+v", snap)
	}
}

func TestServerDoesNotSpendBudgetOnWhiteIPAllows(t *testing.T) {
	tlsUpstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	limiter := mustTestPenaltyBox(t, TCPLimitConfig{
		Cap:         2,
		ReactionLag: time.Second,
		Block:       10 * time.Second,
		Window:      60 * time.Second,
	})
	proxyAddr, _ := startTestProxyWithLimiter(t, policy, netip.MustParseAddrPort("87.250.250.242:443"), tlsUpstream, limiter)

	for i := 0; i < 4; i++ {
		rawConn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		tlsConn := tls.Client(rawConn, &tls.Config{ServerName: "ya.ru", InsecureSkipVerify: true})
		_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
		data, err := io.ReadAll(tlsConn)
		_ = tlsConn.Close()
		if err != nil {
			t.Fatalf("TLS read #%d: %v", i, err)
		}
		if string(data) != "OK-TLS" {
			t.Fatalf("TLS read #%d = %q, want OK-TLS", i, string(data))
		}
	}
	snap := limiter.Snapshot()
	if snap.Entries != 0 || snap.HardScheduled || snap.HardActive {
		t.Fatalf("white IP allows spent budget: %+v", snap)
	}
}

func TestServerHardBlackholesWhiteIPAndResetRestoresIt(t *testing.T) {
	tlsUpstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"))
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	limiter := mustTestPenaltyBox(t, TCPLimitConfig{
		Cap:         1,
		ReactionLag: 0,
		Block:       30 * time.Second,
		Window:      60 * time.Second,
	})
	proxyAddr, _ := startTestProxyWithLimiter(t, policy, netip.MustParseAddrPort("87.250.250.242:443"), tlsUpstream, limiter)

	assertWhiteIPAllowed := func(t *testing.T) {
		t.Helper()
		rawConn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		tlsConn := tls.Client(rawConn, &tls.Config{ServerName: "ya.ru", InsecureSkipVerify: true})
		_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
		data, err := io.ReadAll(tlsConn)
		_ = tlsConn.Close()
		if err != nil {
			t.Fatalf("TLS read: %v", err)
		}
		if string(data) != "OK-TLS" {
			t.Fatalf("got %q, want OK-TLS", string(data))
		}
	}

	assertWhiteIPAllowed(t)

	if got := limiter.Evaluate(DecisionBlackhole); got != DecisionBlackhole {
		t.Fatalf("trigger returned %v", got)
	}
	if !limiter.Snapshot().HardActive {
		t.Fatalf("HARD not active after reaching cap with zero lag")
	}

	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	if _, err := conn.Write(buildClientHelloRecord(t, "ya.ru")); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	assertBlackholeTimeout(t, conn)
	_ = conn.Close()

	limiter.Reset()
	assertWhiteIPAllowed(t)
}

func assertConnReset(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			t.Fatalf("expected no payload on reset connection, got %d bytes (%x)", n, buf[:n])
		}
		if err == nil {
			continue
		}
		if errors.Is(err, syscall.ECONNRESET) {
			return
		}
		t.Fatalf("expected ECONNRESET, got %T: %v", err, err)
	}
}

func assertCleanFIN(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if n != 0 {
		t.Fatalf("expected 0 bytes on FIN, got %d bytes (%x)", n, buf[:n])
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected clean io.EOF (FIN), got %T: %v", err, err)
	}
}

func TestBlockActionRSTResetsAfterClientHello(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicyWithOptions(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"), PolicyOptions{
		BlockAction: BlockActionRST,
	})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions: %v", err)
	}
	proxyAddr, srv := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), upstream)

	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	ch := buildClientHelloRecord(t, "a.invalid")
	if _, err := conn.Write(ch); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	assertConnReset(t, conn)

	if got := srv.ResetConns(); got != 1 {
		t.Fatalf("ResetConns() = %d, want 1", got)
	}
}

func TestBlockActionRSTPassRound1ThenReset(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")

	t.Run("no-sni-round2-reset", func(t *testing.T) {
		policy, err := NewPolicyWithOptions(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"), PolicyOptions{
			BlockAction: BlockActionRST,
		})
		if err != nil {
			t.Fatalf("NewPolicyWithOptions: %v", err)
		}
		proxyAddr, srv := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), upstream)

		conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()

		ch := buildClientHelloRecord(t, "")
		if _, err := conn.Write(ch); err != nil {
			t.Fatalf("write ClientHello: %v", err)
		}

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			t.Fatalf("expected ServerHello header in round 1, got err: %v", err)
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		body := make([]byte, recLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatalf("read ServerHello body: %v", err)
		}
		if len(body) < 1 || body[0] != 0x02 {
			t.Fatalf("expected ServerHello (0x02), got handshake type 0x%02x", body[0])
		}

		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		drain := make([]byte, 8192)
		for {
			if _, err := conn.Read(drain); err != nil {
				break
			}
		}

		ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
		if _, err := conn.Write(ccs); err != nil {
			t.Fatalf("write round 2 ChangeCipherSpec: %v", err)
		}
		assertConnReset(t, conn)
		if got := srv.ResetConns(); got != 1 {
			t.Fatalf("ResetConns() = %d, want 1", got)
		}
	})

	t.Run("with-sni-pass-round1-coalesced-round2-reset", func(t *testing.T) {
		policy, err := NewPolicyWithOptions(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"), PolicyOptions{
			BlockAction:       BlockActionRST,
			PassRound1WithSNI: true,
		})
		if err != nil {
			t.Fatalf("NewPolicyWithOptions: %v", err)
		}
		proxyAddr, srv := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), upstream)

		conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()

		ch := buildClientHelloRecord(t, "a.invalid")
		ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
		coalesced := append(append([]byte(nil), ch...), ccs...)
		if _, err := conn.Write(coalesced); err != nil {
			t.Fatalf("write coalesced ClientHello+CCS: %v", err)
		}

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			t.Fatalf("expected ServerHello header in round 1, got err: %v", err)
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		body := make([]byte, recLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatalf("read ServerHello body: %v", err)
		}
		if len(body) < 1 || body[0] != 0x02 {
			t.Fatalf("expected ServerHello (0x02), got handshake type 0x%02x", body[0])
		}

		buf := make([]byte, 8192)
		for {
			_, rerr := conn.Read(buf)
			if rerr != nil {
				if !errors.Is(rerr, syscall.ECONNRESET) {
					t.Fatalf("expected ECONNRESET after round 1 with coalesced round 2, got %T: %v", rerr, rerr)
				}
				break
			}
		}
		if got := srv.ResetConns(); got != 1 {
			t.Fatalf("ResetConns() = %d, want 1", got)
		}
	})
}

func TestBlockActionFINClosesCleanly(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicyWithOptions(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"), PolicyOptions{
		BlockAction: BlockActionFIN,
	})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions: %v", err)
	}
	proxyAddr, srv := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), upstream)

	t.Run("with-sni-fin", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()

		if _, err := conn.Write(buildClientHelloRecord(t, "a.invalid")); err != nil {
			t.Fatalf("write ClientHello: %v", err)
		}
		assertCleanFIN(t, conn)
	})

	t.Run("no-sni-pass-round1-then-fin", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()

		if _, err := conn.Write(buildClientHelloRecord(t, "")); err != nil {
			t.Fatalf("write ClientHello: %v", err)
		}

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			t.Fatalf("expected ServerHello header in round 1, got err: %v", err)
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		body := make([]byte, recLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatalf("read ServerHello body: %v", err)
		}

		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		drain := make([]byte, 8192)
		for {
			if _, err := conn.Read(drain); err != nil {
				break
			}
		}

		if _, err := conn.Write([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}); err != nil {
			t.Fatalf("write round 2 ChangeCipherSpec: %v", err)
		}
		assertCleanFIN(t, conn)
	})

	if got := srv.ResetConns(); got != 0 {
		t.Fatalf("ResetConns() = %d, want 0 for FIN", got)
	}
}

func startEchoUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startTestProxyWithOptions(t *testing.T, cfg ServerConfig, upstreamAddr string) (string, *Server) {
	t.Helper()
	cfg.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, upstreamAddr)
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 3 * time.Second
	}
	if cfg.BlackholeTimeout <= 0 {
		cfg.BlackholeTimeout = 5 * time.Second
	}
	srv := NewServer(cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-done
	})
	return ln.Addr().String(), srv
}

func TestServerShaperAppliesDelayAndRateLimit(t *testing.T) {
	upstream := startEchoUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	shaper, err := NewShaper(ShaperConfig{
		RateBps: 50_000,
		Delay:   40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewShaper: %v", err)
	}
	proxyAddr, _ := startTestProxyWithOptions(t, ServerConfig{
		Policy:   policy,
		Resolver: staticResolver{dst: netip.MustParseAddrPort("87.250.250.242:443")},
		Shaper:   shaper,
	}, upstream)

	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	payload := bytes.Repeat([]byte("Z"), 8000)
	start := time.Now()
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	elapsed := time.Since(start)
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	if elapsed < 180*time.Millisecond {
		t.Fatalf("shaped echo finished too fast: %s (want >= 180ms)", elapsed)
	}
}

func TestServerCGNATCapDegradesWhiteIPAndRecoversAfterCooldown(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	clock := newFakeClock()
	cgnat, err := NewCGNATTable(CGNATConfig{
		MaxTuples:  1,
		Cooldown:   5 * time.Second,
		OverAction: CGNATOverRST,
	}, clock)
	if err != nil {
		t.Fatalf("NewCGNATTable: %v", err)
	}
	proxyAddr, srv := startTestProxyWithOptions(t, ServerConfig{
		Policy:   policy,
		Resolver: staticResolver{dst: netip.MustParseAddrPort("87.250.250.242:443")},
		CGNAT:    cgnat,
	}, upstream)

	// 1-е соединение к белому IP проходит и после закрытия оставляет 4-tuple в cooldown.
	tlsConn1, err := tls.Dial("tcp", proxyAddr, &tls.Config{InsecureSkipVerify: true, ServerName: "ya.ru"})
	if err != nil {
		t.Fatalf("1st white TLS dial: %v", err)
	}
	buf := make([]byte, 32)
	n, err := tlsConn1.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("1st white TLS read: %v", err)
	}
	if string(buf[:n]) != "OK-TLS" {
		t.Fatalf("1st white TLS body = %q, want OK-TLS", buf[:n])
	}
	_ = tlsConn1.Close()

	// Ждём завершения handleConn, чтобы 4-tuple точно перешёл из active в cooldown.
	deadline := time.Now().Add(time.Second)
	for srv.ActiveConns() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// 2-е соединение к белому IP во время cooldown должно получить RST.
	conn2, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial 2nd conn: %v", err)
	}
	defer conn2.Close()
	_, werr := conn2.Write(buildClientHelloRecord(t, "ya.ru"))
	if werr == nil {
		assertConnReset(t, conn2)
	} else if !errors.Is(werr, syscall.ECONNRESET) && !errors.Is(werr, syscall.EPIPE) {
		t.Fatalf("2nd conn write error = %v, want ECONNRESET/EPIPE", werr)
	}
	if got := cgnat.Snapshot().Drops; got != 1 {
		t.Fatalf("cgnat drops = %d, want 1", got)
	}

	// После истечения cooldown белая канарейка снова проходит.
	clock.Advance(5 * time.Second)
	tlsConn3, err := tls.Dial("tcp", proxyAddr, &tls.Config{InsecureSkipVerify: true, ServerName: "ya.ru"})
	if err != nil {
		t.Fatalf("3rd white TLS dial after cooldown: %v", err)
	}
	defer tlsConn3.Close()
	n, err = tlsConn3.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("3rd white TLS read: %v", err)
	}
	if string(buf[:n]) != "OK-TLS" {
		t.Fatalf("3rd white TLS body = %q, want OK-TLS", buf[:n])
	}
}

func TestServerCGNATOverActionDelayDegradesWhiteIP(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	clock := newFakeClock()
	cgnat, err := NewCGNATTable(CGNATConfig{
		MaxTuples:  1,
		Cooldown:   5 * time.Second,
		OverAction: CGNATOverDelay,
		OverDelay:  120 * time.Millisecond,
	}, clock)
	if err != nil {
		t.Fatalf("NewCGNATTable: %v", err)
	}
	proxyAddr, _ := startTestProxyWithOptions(t, ServerConfig{
		Policy:   policy,
		Resolver: staticResolver{dst: netip.MustParseAddrPort("87.250.250.242:443")},
		CGNAT:    cgnat,
	}, upstream)

	// Занимаем 1 слот через Table напрямую? Нет — открываем реальное соединение и держим его.
	held, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial held conn: %v", err)
	}
	defer held.Close()
	// Ждём пока сервер примет held и захватит слот.
	deadline := time.Now().Add(time.Second)
	for cgnat.Snapshot().ActiveTuples < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	start := time.Now()
	tlsConn, err := tls.Dial("tcp", proxyAddr, &tls.Config{InsecureSkipVerify: true, ServerName: "ya.ru"})
	if err != nil {
		t.Fatalf("delayed white TLS dial: %v", err)
	}
	defer tlsConn.Close()
	elapsed := time.Since(start)
	if elapsed < 100*time.Millisecond {
		t.Fatalf("expected CGNATOverDelay >= 100ms, got %s", elapsed)
	}
	if cgnat.Snapshot().Drops != 1 {
		t.Fatalf("cgnat drops = %d, want 1", cgnat.Snapshot().Drops)
	}
}

func TestServerInstantResetResetsNonWhiteWithoutPayloadAndAllowsWhite(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicyWithOptions(allowIPs, SNIPolicyIPOnly, nil, PolicyOptions{
		BlockAction:  BlockActionRST,
		InstantReset: true,
	})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions: %v", err)
	}

	var upstreamDialed atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	nonWhiteProxy := ln.Addr().String()
	srv := NewServer(ServerConfig{
		Policy:   policy,
		Resolver: staticResolver{dst: netip.MustParseAddrPort("1.1.1.1:443")},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			upstreamDialed.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, upstream)
		},
		DialTimeout:      time.Second,
		BlackholeTimeout: 5 * time.Second,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-done
	})

	conn, err := net.DialTimeout("tcp", nonWhiteProxy, time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	assertConnReset(t, conn)
	if got := srv.ResetConns(); got != 1 {
		t.Fatalf("ResetConns() = %d, want 1", got)
	}
	if got := upstreamDialed.Load(); got != 0 {
		t.Fatalf("upstream dialed %d times on instant-reset, want 0", got)
	}

	whiteProxy, _ := startTestProxy(t, policy, netip.MustParseAddrPort("87.250.250.242:443"), upstream)
	rawConn, err := net.DialTimeout("tcp", whiteProxy, time.Second)
	if err != nil {
		t.Fatalf("dial white proxy: %v", err)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{ServerName: "ya.ru", InsecureSkipVerify: true})
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
	data, err := io.ReadAll(tlsConn)
	if err != nil {
		t.Fatalf("white TLS read: %v", err)
	}
	if string(data) != "OK-TLS" {
		t.Fatalf("white TLS body = %q, want OK-TLS", string(data))
	}
}

func TestBlockActionFINCleanEOFWithUnreadBytes(t *testing.T) {
	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")

	t.Run("cgnat-over-fin-with-unread-clienthello", func(t *testing.T) {
		policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, nil)
		if err != nil {
			t.Fatalf("NewPolicy: %v", err)
		}
		clock := newFakeClock()
		cgnat, err := NewCGNATTable(CGNATConfig{
			MaxTuples:  1,
			Cooldown:   5 * time.Second,
			OverAction: CGNATOverFIN,
		}, clock)
		if err != nil {
			t.Fatalf("NewCGNATTable: %v", err)
		}
		proxyAddr, _ := startTestProxyWithOptions(t, ServerConfig{
			Policy:   policy,
			Resolver: staticResolver{dst: netip.MustParseAddrPort("87.250.250.242:443")},
			CGNAT:    cgnat,
		}, upstream)

		held, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial held: %v", err)
		}
		defer held.Close()
		deadline := time.Now().Add(time.Second)
		for cgnat.Snapshot().ActiveTuples < 1 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}

		conn2, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial conn2: %v", err)
		}
		defer conn2.Close()
		if _, err := conn2.Write(buildClientHelloRecord(t, "ya.ru")); err != nil {
			t.Fatalf("write ClientHello: %v", err)
		}
		assertCleanFIN(t, conn2)
	})

	t.Run("round1-with-sni-coalesced-fin", func(t *testing.T) {
		policy, err := NewPolicyWithOptions(allowIPs, SNIPolicyIPOnly, ParseAllowSNI("ya.ru"), PolicyOptions{
			BlockAction:       BlockActionFIN,
			PassRound1WithSNI: true,
		})
		if err != nil {
			t.Fatalf("NewPolicyWithOptions: %v", err)
		}
		proxyAddr, _ := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), upstream)

		conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()

		ch := buildClientHelloRecord(t, "a.invalid")
		ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
		coalesced := append(append([]byte(nil), ch...), ccs...)
		if _, err := conn.Write(coalesced); err != nil {
			t.Fatalf("write coalesced: %v", err)
		}

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			t.Fatalf("expected ServerHello header in round 1, got err: %v", err)
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		body := make([]byte, recLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatalf("read ServerHello body: %v", err)
		}
		if len(body) < 1 || body[0] != 0x02 {
			t.Fatalf("expected ServerHello (0x02), got handshake type 0x%02x", body[0])
		}

		buf := make([]byte, 8192)
		for {
			_, rerr := conn.Read(buf)
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					t.Fatalf("expected clean io.EOF after round 1 FIN, got %T: %v", rerr, rerr)
				}
				break
			}
		}
	})
}

func TestProxyRound1ThenExitsFastAndReleasesCGNATWhenUpstreamClosesEarly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicy(allowIPs, SNIPolicyIPOnly, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	cgnat, err := NewCGNATTable(CGNATConfig{
		MaxTuples:  1,
		Cooldown:   0,
		OverAction: CGNATOverRST,
	}, newFakeClock())
	if err != nil {
		t.Fatalf("NewCGNATTable: %v", err)
	}
	proxyAddr, srv := startTestProxyWithOptions(t, ServerConfig{
		Policy:           policy,
		Resolver:         staticResolver{dst: netip.MustParseAddrPort("1.1.1.1:443")},
		BlackholeTimeout: 5 * time.Second,
		CGNAT:            cgnat,
	}, ln.Addr().String())

	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	start := time.Now()
	if _, err := conn.Write(buildClientHelloRecord(t, "")); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	assertCleanFIN(t, conn)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("proxyRound1Then took %s after upstream closed early, want < 1s", elapsed)
	}

	deadline := time.Now().Add(time.Second)
	for (srv.ActiveConns() != 0 || cgnat.Snapshot().OccupiedTuples != 0) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if srv.ActiveConns() != 0 || cgnat.Snapshot().OccupiedTuples != 0 {
		t.Fatalf("slot leaked after early upstream close: active=%d occupied=%d", srv.ActiveConns(), cgnat.Snapshot().OccupiedTuples)
	}
}
