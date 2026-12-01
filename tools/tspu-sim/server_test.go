package main

import (
	"bufio"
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
	srv := NewServer(ServerConfig{
		Policy:   policy,
		Resolver: staticResolver{dst: origDst},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upstreamAddr)
		},
		DialTimeout:      3 * time.Second,
		BlackholeTimeout: 5 * time.Second,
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
