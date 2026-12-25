package dashboard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"go.f110.dev/heimdallr/pkg/config/configv2"
	"go.f110.dev/heimdallr/pkg/fsm"
	"go.f110.dev/heimdallr/pkg/logger"
)

func TestMainProcess_Start(t *testing.T) {
	err := logger.Init(&configv2.Logger{Level: "error"})
	require.NoError(t, err)

	inUse, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer inUse.Close()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	publicKey, err := x509.MarshalPKIXPublicKey(privateKey.Public())
	require.NoError(t, err)
	publicKeyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pem.Encode(w, &pem.Block{Type: "PUBLIC KEY", Bytes: publicKey})
	}))
	defer publicKeyServer.Close()

	conn, err := grpc.NewClient("127.0.0.1:0", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)

	m := &mainProcess{
		config: &configv2.Config{
			Dashboard: &configv2.Dashboard{
				Bind:         inUse.Addr().String(),
				ProbeBind:    "127.0.0.1:0",
				PublicKeyUrl: publicKeyServer.URL,
			},
		},
		rpcServerConn: conn,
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
