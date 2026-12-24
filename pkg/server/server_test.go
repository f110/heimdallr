package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"go.f110.dev/heimdallr/pkg/authproxy"
	"go.f110.dev/heimdallr/pkg/cert"
	"go.f110.dev/heimdallr/pkg/config/configv2"
	"go.f110.dev/heimdallr/pkg/connector"
	"go.f110.dev/heimdallr/pkg/database/memory"
	"go.f110.dev/heimdallr/pkg/logger"
	"go.f110.dev/heimdallr/pkg/netutil"
	"go.f110.dev/heimdallr/pkg/rpc"
)

type fakeCertificateAuthority struct {
	rpc.UnimplementedCertificateAuthorityServer
	certificate []byte
}

func (f *fakeCertificateAuthority) NewServerCert(_ context.Context, _ *rpc.RequestNewServerCert) (*rpc.ResponseNewServerCert, error) {
	return &rpc.ResponseNewServerCert{Certificate: f.certificate}, nil
}

func TestServer_Shutdown(t *testing.T) {
	err := logger.Init(&configv2.Logger{Level: "error"})
	require.NoError(t, err)

	ca, caPrivateKey, err := cert.CreateCertificateAuthority("test", "", "", "jp", "ecdsa")
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	caPool.AddCert(ca)
	serverCert, serverPrivateKey, err := cert.GenerateServerCertificate(ca, caPrivateKey, []string{"test.example.com"})
	require.NoError(t, err)
	clientCert, clientPrivateKey, err := cert.GenerateMutualTLSCertificate(ca, caPrivateKey, []string{"test"}, nil)
	require.NoError(t, err)

	dir := t.TempDir()
	b, err := x509.MarshalECPrivateKey(serverPrivateKey.(*ecdsa.PrivateKey))
	require.NoError(t, err)
	err = cert.PemEncode(filepath.Join(dir, "tls.key"), "EC PRIVATE KEY", b, nil)
	require.NoError(t, err)
	err = cert.PemEncode(filepath.Join(dir, "tls.crt"), "CERTIFICATE", serverCert.Raw, nil)
	require.NoError(t, err)
	certificate := &configv2.Certificate{CertFile: "./tls.crt", KeyFile: "./tls.key"}
	err = certificate.Load(dir)
	require.NoError(t, err)

	port, err := netutil.FindUnusedPort()
	require.NoError(t, err)
	conf := &configv2.Config{
		AccessProxy: &configv2.AccessProxy{
			HTTP:           &configv2.AuthProxyHTTP{Bind: fmt.Sprintf(":%d", port), Certificate: certificate},
			ServerNameHost: "example.com",
			Credential:     &configv2.Credential{},
		},
		CertificateAuthority: &configv2.CertificateAuthority{CertPool: caPool},
		Logger:               &configv2.Logger{},
	}
	err = conf.AccessProxy.Setup([]*configv2.Backend{{Name: "test", Socket: &configv2.SocketBackend{Upstream: "tcp://127.0.0.1", Agent: true}}})
	require.NoError(t, err)

	rpcListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	rpcServer := grpc.NewServer()
	rpc.RegisterCertificateAuthorityServer(rpcServer, &fakeCertificateAuthority{certificate: serverCert.Raw})
	go rpcServer.Serve(rpcListener)
	defer rpcServer.Stop()
	rpcConn, err := grpc.NewClient(rpcListener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer rpcConn.Close()

	relayLocator := memory.NewRelayLocator()
	c := connector.NewServer(conf, rpcConn, relayLocator)
	s := New(conf, memory.NewClusterDatabase(), authproxy.NewAuthProxy(conf, c, nil), c)
	startErr := make(chan error, 1)
	go func() {
		startErr <- s.Start()
	}()
	err = netutil.WaitListen(conf.AccessProxy.HTTP.Bind, 5*time.Second)
	require.NoError(t, err)

	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{
		ServerName:   "test.example.com",
		RootCAs:      caPool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{clientCert.Raw}, PrivateKey: clientPrivateKey}},
		NextProtos:   []string{authproxy.SocketProxyNextProto},
	})
	require.NoError(t, err)
	defer conn.Close()

	agent := connector.NewAgent(clientCert, clientPrivateKey, []*x509.Certificate{ca}, "")
	err = agent.Connect(fmt.Sprintf("127.0.0.1:%d", port), "test.example.com")
	require.NoError(t, err)
	agentErr := make(chan error, 1)
	go func() {
		agentErr <- agent.Serve()
	}()
	require.Eventually(t, func() bool {
		_, ok := relayLocator.Get("test")
		return ok
	}, 5*time.Second, 10*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = s.Shutdown(ctx)
	require.NoError(t, err, "Shutdown should close the connections of the socket proxy and the connector")
	require.NoError(t, <-startErr)
	assert.ErrorIs(t, <-agentErr, io.EOF)

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf, err := io.ReadAll(conn)
	require.NoError(t, err)
	require.NotEmpty(t, buf)
	assert.Equal(t, authproxy.TypeMessage, buf[0])
}

func TestServer_Start(t *testing.T) {
	err := logger.Init(&configv2.Logger{Level: "error"})
	require.NoError(t, err)

	t.Run("BindHttpIsInUse", func(t *testing.T) {
		inUse, err := net.Listen("tcp", ":0")
		require.NoError(t, err)
		defer inUse.Close()
		port, err := netutil.FindUnusedPort()
		require.NoError(t, err)

		conf := &configv2.Config{
			AccessProxy: &configv2.AccessProxy{
				HTTP: &configv2.AuthProxyHTTP{
					Bind:        fmt.Sprintf(":%d", port),
					BindHttp:    fmt.Sprintf(":%d", inUse.Addr().(*net.TCPAddr).Port),
					Certificate: &configv2.Certificate{},
				},
				Credential: &configv2.Credential{},
			},
			CertificateAuthority: &configv2.CertificateAuthority{},
			Logger:               &configv2.Logger{},
		}
		c := connector.NewServer(conf, nil, memory.NewRelayLocator())
		s := New(conf, memory.NewClusterDatabase(), authproxy.NewAuthProxy(conf, c, nil), c)
		err = s.Start()
		require.ErrorIs(t, err, syscall.EADDRINUSE)

		l, err := net.Listen("tcp", conf.AccessProxy.HTTP.Bind)
		require.NoError(t, err, "Start should close the listener when it fails")
		l.Close()
	})
}

func TestInternal_Start(t *testing.T) {
	err := logger.Init(&configv2.Logger{Level: "error"})
	require.NoError(t, err)

	t.Run("FailedToServe", func(t *testing.T) {
		s := NewInternal(&configv2.Config{
			AccessProxy: &configv2.AccessProxy{HTTP: &configv2.AuthProxyHTTP{BindInternalApi: "127.0.0.1:0"}},
		})
		var served []string
		s.server.BaseContext = func(l net.Listener) context.Context {
			served = append(served, l.Addr().String())
			l.Close()
			return context.Background()
		}

		err := s.Start()
		require.ErrorIs(t, err, net.ErrClosed)
		require.Len(t, served, 1, "Start should not listen again when it fails")
		assert.ErrorContains(t, err, served[0], "Start should return the first error")
	})
}
