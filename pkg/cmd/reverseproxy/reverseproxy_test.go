package reverseproxy

import (
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.f110.dev/heimdallr/pkg/authproxy"
	"go.f110.dev/heimdallr/pkg/config/configv2"
	"go.f110.dev/heimdallr/pkg/connector"
	"go.f110.dev/heimdallr/pkg/database/memory"
	"go.f110.dev/heimdallr/pkg/fsm"
	"go.f110.dev/heimdallr/pkg/logger"
	"go.f110.dev/heimdallr/pkg/netutil"
	"go.f110.dev/heimdallr/pkg/server"
)

func TestMainProcess_StartServer(t *testing.T) {
	err := logger.Init(&configv2.Logger{Level: "error"})
	require.NoError(t, err)

	inUse, err := net.Listen("tcp", ":0")
	require.NoError(t, err)
	defer inUse.Close()
	inUseAddr := fmt.Sprintf(":%d", inUse.Addr().(*net.TCPAddr).Port)

	cases := []struct {
		Name string
		HTTP configv2.AuthProxyHTTP
	}{
		{Name: "BindHttpIsInUse", HTTP: configv2.AuthProxyHTTP{BindHttp: inUseAddr}},
		{Name: "BindInternalApiIsInUse", HTTP: configv2.AuthProxyHTTP{BindInternalApi: inUseAddr}},
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			port, err := netutil.FindUnusedPort()
			require.NoError(t, err)
			tc.HTTP.Bind = fmt.Sprintf(":%d", port)
			if tc.HTTP.BindInternalApi == "" {
				port, err := netutil.FindUnusedPort()
				require.NoError(t, err)
				tc.HTTP.BindInternalApi = fmt.Sprintf(":%d", port)
			}
			tc.HTTP.Certificate = &configv2.Certificate{}
			conf := &configv2.Config{
				AccessProxy:          &configv2.AccessProxy{HTTP: &tc.HTTP, Credential: &configv2.Credential{}},
				CertificateAuthority: &configv2.CertificateAuthority{},
				Logger:               &configv2.Logger{},
				Dashboard:            &configv2.Dashboard{},
			}

			c := connector.NewServer(conf, nil, memory.NewRelayLocator())
			m := &mainProcess{
				config:      conf,
				server:      server.New(conf, memory.NewClusterDatabase(), authproxy.NewAuthProxy(conf, c, nil), c),
				internalApi: server.NewInternal(conf),
			}
			m.FSM = fsm.NewFSM(
				map[fsm.State]fsm.StateFunc{
					stateStartServer:             m.startServer,
					stateSetupDashboard:          m.setupDashboard,
					stateShuttingDown:            m.shuttingDown,
					stateWaitServerShutdown:      m.waitServerShutdown,
					stateShuttingDownRPCServer:   m.shuttingDownRPCServer,
					stateWaitRPCServerShutdown:   m.waitRPCServerShutdown,
					stateEmbedMiddlewareShutdown: m.embedMiddlewareShutdown,
					stateWaitMiddlewareShutdown:  m.waitMiddlewareShutdown,
				},
				stateStartServer,
				stateShuttingDown,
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
		})
	}
}
