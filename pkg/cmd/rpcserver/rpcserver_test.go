package rpcserver

import (
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.f110.dev/heimdallr/pkg/cert"
	"go.f110.dev/heimdallr/pkg/config/configv2"
	"go.f110.dev/heimdallr/pkg/database/memory"
	"go.f110.dev/heimdallr/pkg/fsm"
	"go.f110.dev/heimdallr/pkg/logger"
	"go.f110.dev/heimdallr/pkg/rpc/rpcserver"
)

func TestMainProcess_Start(t *testing.T) {
	err := logger.Init(&configv2.Logger{Level: "error"})
	require.NoError(t, err)

	inUse, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer inUse.Close()

	caCert, caPrivateKey, err := cert.CreateCertificateAuthority("test", "test", "test", "jp", "ecdsa")
	require.NoError(t, err)
	conf := &configv2.Config{
		CertificateAuthority: &configv2.CertificateAuthority{
			Local:       &configv2.CertificateAuthorityLocal{PrivateKey: caPrivateKey},
			Certificate: caCert,
		},
		RPCServer: &configv2.RPCServer{Bind: inUse.Addr().String()},
	}
	ca, err := cert.NewCertificateAuthority(memory.NewCA(), conf.CertificateAuthority)
	require.NoError(t, err)

	m := &mainProcess{
		Config: conf,
		server: rpcserver.NewServer(
			conf,
			memory.NewUserDatabase(),
			memory.NewTokenDatabase(time.Hour),
			memory.NewClusterDatabase(),
			memory.NewRelayLocator(),
			ca,
			nil,
		),
	}
	m.FSM = fsm.NewFSM(
		map[fsm.State]fsm.StateFunc{
			stateStart:    m.start,
			stateShutdown: m.shutdown,
		},
		stateStart,
		stateShutdown,
	)

	loopErr := make(chan error, 1)
	go func() {
		loopErr <- m.Loop()
	}()
	select {
	case err := <-loopErr:
		require.ErrorIs(t, err, syscall.EADDRINUSE)
	case <-time.After(10 * time.Second):
		require.Fail(t, "The process should stop when the server fails to start")
	}
}
