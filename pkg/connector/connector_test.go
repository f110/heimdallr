package connector

import (
	"bufio"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"go.f110.dev/heimdallr/pkg/cert"
	"go.f110.dev/heimdallr/pkg/config/configv2"
	"go.f110.dev/heimdallr/pkg/database/memory"
	"go.f110.dev/heimdallr/pkg/logger"
	"go.f110.dev/heimdallr/pkg/rpc"
	"go.f110.dev/heimdallr/pkg/rpc/rpcclient"
)

type fakeCAClient struct {
	rpc.CertificateAuthorityClient
	certificate []byte
}

func (f *fakeCAClient) NewServerCert(_ context.Context, _ *rpc.RequestNewServerCert, _ ...grpc.CallOption) (*rpc.ResponseNewServerCert, error) {
	return &rpc.ResponseNewServerCert{Certificate: f.certificate}, nil
}

type testServer struct {
	*Server
	locator          *memory.RelayLocator
	ca               *x509.Certificate
	caPrivateKey     crypto.PrivateKey
	serverCert       *x509.Certificate
	serverPrivateKey crypto.PrivateKey
	// writeDelay delays returning from Write of the connection to the connector.
	writeDelay time.Duration
}

type slowConn struct {
	net.Conn
	writeDelay time.Duration
}

func (c *slowConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	time.Sleep(c.writeDelay)
	return n, err
}

func newTestServer(t *testing.T) *testServer {
	err := logger.Init(&configv2.Logger{Level: "error"})
	require.NoError(t, err)

	ca, caPrivateKey, err := cert.CreateCertificateAuthority("test", "", "", "jp", "ecdsa")
	require.NoError(t, err)
	serverCert, serverPrivateKey, err := cert.GenerateServerCertificate(ca, caPrivateKey, []string{"test.example.com"})
	require.NoError(t, err)

	conf := &configv2.Config{AccessProxy: &configv2.AccessProxy{ServerNameHost: "example.com", Credential: &configv2.Credential{}}}
	err = conf.AccessProxy.Setup([]*configv2.Backend{{Name: "test", Socket: &configv2.SocketBackend{Upstream: "tcp://127.0.0.1", Agent: true}}})
	require.NoError(t, err)
	locator := memory.NewRelayLocator()
	s := NewServer(conf, nil, locator)
	s.client = rpcclient.NewWithClient(nil, nil, &fakeCAClient{certificate: serverCert.Raw}, nil)

	return &testServer{Server: s, locator: locator, ca: ca, caPrivateKey: caPrivateKey, serverCert: serverCert, serverPrivateKey: serverPrivateKey}
}

// connect connects the connector to the server. The returned channel is closed when Accept returns.
func (s *testServer) connect(t *testing.T, name, backend string) <-chan struct{} {
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{s.serverCert.Raw}, PrivateKey: s.serverPrivateKey}},
		ClientAuth:   tls.RequestClientCert,
		NextProtos:   []string{ProtocolName},
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tlsConn := tls.Server(&slowConn{Conn: conn, writeDelay: s.writeDelay}, tlsConfig)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		s.Accept(nil, tlsConn, nil)
	}()

	agentCert, agentPrivateKey, err := cert.GenerateMutualTLSCertificate(s.ca, s.caPrivateKey, []string{name}, nil)
	require.NoError(t, err)
	agent := NewAgent(agentCert, agentPrivateKey, []*x509.Certificate{s.ca}, backend)
	err = agent.Connect(l.Addr().String(), "test.example.com")
	require.NoError(t, err)
	t.Cleanup(func() { agent.conn.Close() })
	go agent.Serve()

	return done
}

// waitForRelay waits until the relay of the connector is registered, and returns the address of it.
func (s *testServer) waitForRelay(t *testing.T, name, prevAddr string) string {
	var addr string
	require.Eventually(t, func() bool {
		r, ok := s.locator.Get(name)
		if !ok || r.Addr == prevAddr {
			return false
		}
		addr = r.Addr
		return true
	}, 5*time.Second, 10*time.Millisecond)
	return addr
}

func (s *testServer) dial(t *testing.T, name string) net.Conn {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := s.DialUpstream(ctx, name)
	require.NoError(t, err)
	return conn
}

// dialThroughRelay dials the backend as the other proxy which the connector doesn't connect to.
func (s *testServer) dialThroughRelay(t *testing.T, name string) net.Conn {
	upstream, ok := s.getUpstreamConn(name)
	require.True(t, ok)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{s.serverCert.Raw}, PrivateKey: s.serverPrivateKey}},
	})
	require.NoError(t, err)
	r := &Relay{Addr: l.Addr().(*net.TCPAddr), name: name, server: s.Server, conn: upstream, listener: l, accepted: make(map[string]net.Conn)}
	go r.Serve()
	t.Cleanup(r.Close)

	caPool := x509.NewCertPool()
	caPool.AddCert(s.ca)
	relayConn, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: "test.example.com", RootCAs: caPool})
	require.NoError(t, err)
	t.Cleanup(func() { relayConn.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := NewConnThroughRelay(ctx, relayConn)
	require.NoError(t, err)
	return conn
}

// startBackend starts the server which adds the prefix to the received line and sends it back.
func startBackend(t *testing.T, prefix string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				s := bufio.NewScanner(conn)
				for s.Scan() {
					fmt.Fprintf(conn, "%s%s\n", prefix, s.Text())
				}
			}()
		}
	}()
	return l.Addr().String()
}

// startBannerBackend starts the server which sends the banner as soon as it accepts the connection.
func startBannerBackend(t *testing.T, banner string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
			io.WriteString(conn, banner)
		}
	}()
	return l.Addr().String()
}

func readLine(t *testing.T, conn net.Conn) string {
	read := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(conn).ReadString('\n')
		read <- line
	}()
	return requireClosed(t, read, "No data from the backend")
}

func requireClosed[T any](t *testing.T, ch <-chan T, msg string) T {
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		require.Fail(t, msg)
	}
	panic("unreachable")
}

func TestServer_DialUpstream(t *testing.T) {
	s := newTestServer(t)
	conns := make(map[string]net.Conn)
	for _, name := range []string{"test/a", "test/b"} {
		s.connect(t, name, startBackend(t, name+":"))
		s.waitForRelay(t, name, "")
		conns[name] = s.dial(t, name)
	}

	for name, conn := range conns {
		read := make(chan string, 1)
		go func() {
			line, _ := bufio.NewReader(conn).ReadString('\n')
			read <- line
		}()
		_, err := conn.Write([]byte("hello\n"))
		require.NoError(t, err)
		assert.Equal(t, name+":hello\n", requireClosed(t, read, "No response from the backend of "+name))
	}
}

func TestServer_DialUpstream_RespondedBeforeWaiting(t *testing.T) {
	s := newTestServer(t)
	s.writeDelay = 100 * time.Millisecond
	s.connect(t, "test", startBackend(t, ""))
	s.waitForRelay(t, "test", "")

	t.Run("DialUpstream", func(t *testing.T) {
		s.dial(t, "test")
	})

	t.Run("DialUpstreamForRelay", func(t *testing.T) {
		_, w := io.Pipe()
		err := s.DialUpstreamForRelay(t.Context(), "test", w, 1)
		require.NoError(t, err)
	})
}

func TestServer_DialUpstream_Reconnected(t *testing.T) {
	s := newTestServer(t)
	first := s.connect(t, "test", startBackend(t, ""))
	addr := s.waitForRelay(t, "test", "")
	old, ok := s.getUpstreamConn("test")
	require.True(t, ok)
	s.connect(t, "test", startBackend(t, ""))
	s.waitForRelay(t, "test", addr)

	old.Close()
	requireClosed(t, first, "The old connection is not closed")
	_, ok = s.getUpstreamConn("test")
	require.True(t, ok, "The new connection is not registered")
	s.dial(t, "test")
}

func TestServer_DialUpstream_BackendSendsFirst(t *testing.T) {
	const banner = "banner\n"

	s := newTestServer(t)
	s.writeDelay = 100 * time.Millisecond
	backend := startBannerBackend(t, banner)
	s.connect(t, "test", backend)
	s.waitForRelay(t, "test", "")

	t.Run("Direct", func(t *testing.T) {
		conn := s.dial(t, "test")
		assert.Equal(t, banner, readLine(t, conn))
		assert.Equal(t, backend, conn.RemoteAddr().String())
	})

	t.Run("Through relay", func(t *testing.T) {
		conn := s.dialThroughRelay(t, "test")
		assert.Equal(t, banner, readLine(t, conn))
		assert.Equal(t, backend, conn.RemoteAddr().String())
	})
}

func TestServer_DialUpstream_Write(t *testing.T) {
	const line = "hello\n"

	s := newTestServer(t)
	s.connect(t, "test", startBackend(t, ""))
	s.waitForRelay(t, "test", "")

	for name, dial := range map[string]func(*testing.T, string) net.Conn{
		"Direct":        s.dial,
		"Through relay": s.dialThroughRelay,
	} {
		t.Run(name, func(t *testing.T) {
			conn := dial(t, "test")
			n, err := conn.Write([]byte(line))
			require.NoError(t, err)
			assert.Equal(t, len(line), n)
			assert.Equal(t, line, readLine(t, conn))
		})
	}
}

func TestServer_DialUpstream_Canceled(t *testing.T) {
	s := newTestServer(t)
	s.writeDelay = 100 * time.Millisecond
	s.connect(t, "test", startBannerBackend(t, "banner\n"))
	s.waitForRelay(t, "test", "")

	// The response is received while writing the request, so either the response or the cancellation is chosen randomly.
	for range 10 {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		conn, err := s.DialUpstream(ctx, "test")
		if err == nil {
			conn.Close()
		}
	}
	s.mu.Lock()
	assert.Empty(t, s.dials)
	s.mu.Unlock()

	assert.Equal(t, "banner\n", readLine(t, s.dial(t, "test")))
}

func TestServer_Shutdown(t *testing.T) {
	const notClosed = "The connection of the connector is not closed"

	t.Run("Accepted before Shutdown", func(t *testing.T) {
		s := newTestServer(t)
		done := s.connect(t, "test", "")
		s.waitForRelay(t, "test", "")

		s.Shutdown()
		requireClosed(t, done, notClosed)
		assert.Empty(t, s.locator.ListAllConnectedAgents())
	})

	t.Run("Accepted after Shutdown", func(t *testing.T) {
		s := newTestServer(t)
		s.Shutdown()

		requireClosed(t, s.connect(t, "test", ""), notClosed)
	})

	t.Run("Connected twice with the same name", func(t *testing.T) {
		s := newTestServer(t)
		first := s.connect(t, "test", "")
		addr := s.waitForRelay(t, "test", "")
		second := s.connect(t, "test", "")
		s.waitForRelay(t, "test", addr)

		s.Shutdown()
		requireClosed(t, first, notClosed)
		requireClosed(t, second, notClosed)
	})

	t.Run("Waiting for the response", func(t *testing.T) {
		s := newTestServer(t)
		done := s.connect(t, "test", startBackend(t, ""))
		s.waitForRelay(t, "test", "")
		conn := s.dial(t, "test")
		readErr := make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 1))
			readErr <- err
		}()

		s.Shutdown()
		requireClosed(t, done, notClosed)
		assert.ErrorIs(t, requireClosed(t, readErr, "The stream is not closed"), io.ErrUnexpectedEOF)
	})

	t.Run("Nobody reads the response", func(t *testing.T) {
		s := newTestServer(t)
		done := s.connect(t, "test", startBackend(t, ""))
		s.waitForRelay(t, "test", "")
		conn := s.dial(t, "test")
		_, err := conn.Write([]byte("hello\n"))
		require.NoError(t, err)
		_, err = io.ReadFull(conn, make([]byte, 1))
		require.NoError(t, err)

		s.Shutdown()
		requireClosed(t, done, notClosed)
	})
}

func TestRelay_Close(t *testing.T) {
	s := newTestServer(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	r := &Relay{Addr: l.Addr().(*net.TCPAddr), name: "test", server: s.Server, listener: l, accepted: make(map[string]net.Conn)}
	served := make(chan struct{})
	go func() {
		r.Serve()
		close(served)
	}()

	const numConns = 10
	conns := make([]net.Conn, numConns)
	for i := range conns {
		conns[i], err = net.Dial("tcp", l.Addr().String())
		require.NoError(t, err)
		defer conns[i].Close()
	}
	require.Eventually(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.accepted) == numConns
	}, 5*time.Second, 10*time.Millisecond)

	r.Close()
	requireClosed(t, served, "The listener is not closed")
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := c.Read(make([]byte, 1))
		assert.ErrorIs(t, err, io.EOF)
	}
}
