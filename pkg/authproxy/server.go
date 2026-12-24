package authproxy

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"time"

	"go.f110.dev/heimdallr/pkg/config/configv2"
	"go.f110.dev/heimdallr/pkg/connector"
	"go.f110.dev/heimdallr/pkg/rpc/rpcclient"
)

type httpProxy interface {
	ServeHTTP(ctx context.Context, w http.ResponseWriter, req *http.Request)
	ServeGithubWebHook(ctx context.Context, w http.ResponseWriter, req *http.Request)
	ServeSlackWebHook(ctx context.Context, w http.ResponseWriter, req *http.Request)
}

type AuthProxy struct {
	Config *configv2.Config

	httpProxy   httpProxy
	socketProxy *SocketProxy
}

func NewAuthProxy(conf *configv2.Config, ct *connector.Server, c *rpcclient.Client) *AuthProxy {
	s := NewSocketProxy(conf, ct)
	h := NewHttpProxy(conf, ct, c)

	p := &AuthProxy{
		Config:      conf,
		httpProxy:   h,
		socketProxy: s,
	}

	return p
}

func (p *AuthProxy) Accept(server *http.Server, conn *tls.Conn, handler http.Handler) {
	p.socketProxy.Accept(server, conn, handler)
}

// Shutdown closes the connections passed to Accept.
// http.Server can't close them because it doesn't know the protocol of them.
func (p *AuthProxy) Shutdown() {
	p.socketProxy.Shutdown()
}

func (p *AuthProxy) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	requestId := p.requestId()
	ctx := context.WithValue(req.Context(), "dispatch_time", time.Now())
	ctx = context.WithValue(ctx, "request_id", requestId)

	switch {
	case req.Header.Get("X-Hub-Signature") != "":
		p.httpProxy.ServeGithubWebHook(ctx, w, req)
	case req.Header.Get("X-Slack-Signature") != "":
		p.httpProxy.ServeSlackWebHook(ctx, w, req)
	default:
		p.httpProxy.ServeHTTP(ctx, w, req)
	}
}

func (p *AuthProxy) requestId() string {
	buf := make([]byte, requestIdLength/2)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return ""
	}
	s := sha1.Sum(buf)
	return hex.EncodeToString(s[:])
}
