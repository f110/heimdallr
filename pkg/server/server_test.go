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

	"go.f110.dev/heimdallr/pkg/authproxy"
	"go.f110.dev/heimdallr/pkg/cert"
	"go.f110.dev/heimdallr/pkg/config/configv2"
	"go.f110.dev/heimdallr/pkg/connector"
	"go.f110.dev/heimdallr/pkg/database/memory"
	"go.f110.dev/heimdallr/pkg/logger"
	"go.f110.dev/heimdallr/pkg/netutil"
)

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
	c := connector.NewServer(conf, nil, memory.NewRelayLocator())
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = s.Shutdown(ctx)
	require.NoError(t, err, "Shutdown should close the connection of the socket proxy")
	require.NoError(t, <-startErr)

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
