package connector

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	"go.f110.dev/xerrors"
	"google.golang.org/grpc"

	"go.f110.dev/heimdallr/pkg/config/configv2"
	"go.f110.dev/heimdallr/pkg/database"
	"go.f110.dev/heimdallr/pkg/logger"
	"go.f110.dev/heimdallr/pkg/rpc/rpcclient"
	"go.f110.dev/heimdallr/pkg/stat"
)

const (
	ProtocolName               = "lc1"
	DefaultCertificatePassword = "ZRechGaCSqBPdtTZ599Ivw"
)

const (
	OpcodeDial uint8 = 1 + iota
	OpcodeDialSuccess
	OpcodePacket
	OpcodeHeartbeat
)

var (
	heartbeatDuration = 30 * time.Second
)

type Stream struct{}

type Frame struct {
	msg    *bytes.Buffer
	header []byte
}

func NewFrame() *Frame {
	return &Frame{
		msg:    new(bytes.Buffer),
		header: make([]byte, 5),
	}
}

func (f *Frame) Write(b []byte) (n int, err error) {
	return f.msg.Write(b)
}

func (f *Frame) Reset() {
	f.msg.Reset()
}

func (f *Frame) EncodeTo(opCode uint8, w io.Writer) (n int, err error) {
	f.header[0] = opCode
	binary.BigEndian.PutUint32(f.header[1:5], uint32(f.msg.Len()))
	n, err = w.Write(append(f.header, f.msg.Bytes()...))
	f.Reset()
	return n, err
}

type Conn struct {
	conn       *tls.Conn
	r          io.ReadCloser
	remoteAddr *net.TCPAddr
	streamId   uint32
	idBuf      []byte
	f          *Frame
}

func NewConn(conn *tls.Conn, streamId uint32, r io.ReadCloser, remoteAddr *net.TCPAddr) *Conn {
	idBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(idBuf, streamId)
	return &Conn{
		conn:       conn,
		remoteAddr: remoteAddr,
		streamId:   streamId,
		f:          NewFrame(),
		r:          r,
		idBuf:      idBuf,
	}
}

func (c *Conn) Read(b []byte) (n int, err error) {
	return c.r.Read(b)
}

func (c *Conn) Write(b []byte) (n int, err error) {
	c.f.Write(c.idBuf)
	c.f.Write(b)
	n, err = c.f.EncodeTo(OpcodePacket, c.conn)
	if err == nil {
		return n - 9, nil
	}
	return n, err
}

func (c *Conn) Close() error {
	return c.r.Close()
}

func (c *Conn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *Conn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

type ConnThroughRelay struct {
	conn          *tls.Conn
	streamId      uint32
	remoteAddr    *net.TCPAddr
	idBuf         []byte
	f             *Frame
	reader        io.ReadCloser
	writer        io.Writer
	dialSuccessCh chan *dialSuccess
}

func NewConnThroughRelay(ctx context.Context, conn *tls.Conn) (*ConnThroughRelay, error) {
	reader, writer := io.Pipe()
	c := &ConnThroughRelay{
		conn:   conn,
		f:      NewFrame(),
		reader: reader,
		writer: writer,
	}
	go c.readUpstream()

	id := make([]byte, 4)
	i, err := rand.Int(rand.Reader, big.NewInt(math.MaxInt32))
	if err != nil {
		return nil, xerrors.WithStack(err)
	}
	binary.BigEndian.PutUint32(id, uint32(i.Int64()))

	c.dialSuccessCh = make(chan *dialSuccess)

	f := NewFrame()
	f.Write(id)
	f.EncodeTo(OpcodeDial, conn)

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case su := <-c.dialSuccessCh:
		c.streamId = su.streamId
		c.remoteAddr = su.remoteAddr
		c.idBuf = make([]byte, 4)
		binary.BigEndian.PutUint32(c.idBuf, su.streamId)
	}

	return c, nil
}

func (c *ConnThroughRelay) Read(b []byte) (n int, err error) {
	return c.reader.Read(b)
}

func (c *ConnThroughRelay) Write(b []byte) (n int, err error) {
	c.f.Write(c.idBuf)
	c.f.Write(b)
	n, err = c.f.EncodeTo(OpcodePacket, c.conn)
	if err == nil {
		return n - 5, nil
	}

	c.Close()
	return n, err
}

func (c *ConnThroughRelay) Close() error {
	c.reader.Close()
	return c.conn.Close()
}

func (c *ConnThroughRelay) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *ConnThroughRelay) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *ConnThroughRelay) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *ConnThroughRelay) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *ConnThroughRelay) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func (c *ConnThroughRelay) readUpstream() {
	defer c.Close()

	header := make([]byte, 5)
	buf := make([]byte, 4*1024)
	for {
		n, err := io.ReadFull(c.conn, header)
		if err != nil {
			logger.Log.Debug("Failure read header", slog.Any("error", err))
			return
		}
		if n != 5 {
			logger.Log.Debug("Invalid header")
			return
		}

		bodySize := binary.BigEndian.Uint32(header[1:5])
		if cap(buf) < int(bodySize) {
			buf = make([]byte, int(bodySize))
		}

		n, err = io.ReadAtLeast(c.conn, buf, int(bodySize))
		if err != nil {
			logger.Log.Debug("Failure read body", slog.Any("error", err))
			return
		}
		if n != int(bodySize) {
			logger.Log.Debug("Could not read all body", slog.Int("readed", n), slog.Int("body_size", int(bodySize)))
			return
		}
		switch header[0] {
		case OpcodePacket:
			c.writer.Write(buf[4:bodySize])
		case OpcodeDialSuccess:
			streamId := binary.BigEndian.Uint32(buf[4:8])
			addrLen := net.IPv4len
			if buf[8] == AddrTypeV6 {
				addrLen = net.IPv6len
			}
			ipAddr := make([]byte, addrLen)
			copy(ipAddr, buf[9:9+addrLen])
			port := binary.BigEndian.Uint32(buf[9+addrLen : 9+addrLen+4])
			addr := &net.TCPAddr{IP: ipAddr, Port: int(port)}

			c.dialSuccessCh <- &dialSuccess{streamId: streamId, remoteAddr: addr}
		case OpcodeHeartbeat:
			_ = c.conn.SetReadDeadline(time.Now().Add(heartbeatDuration * 2))
			logger.Log.Debug("Got heartbeat of relay")
		default:
			logger.Log.Debug("unknown type", slog.Int("opcode", int(header[0])))
		}
	}
}

type Dialer struct {
	name   string
	server *Server
}

func NewDialer(s *Server, name string) *Dialer {
	return &Dialer{name: name, server: s}
}

func (d *Dialer) DialContext(ctx context.Context, _network, _addr string) (net.Conn, error) {
	return d.server.DialUpstream(ctx, d.name)
}

type dialSuccess struct {
	streamId   uint32
	remoteAddr *net.TCPAddr
}

// pendingDial is the dial which is waiting for OpcodeDialSuccess.
type pendingDial struct {
	// ch is closed without the value if the connection is closed.
	ch chan *dialSuccess
	w  io.WriteCloser
}

type Server struct {
	Config  *configv2.Config
	Locator database.RelayLocator
	Pool    *ConnectionManager
	client  *rpcclient.Client

	mu            sync.RWMutex
	conns         map[string]*tls.Conn
	dials         map[uint32]*pendingDial
	roundTrippers map[string]http.RoundTripper
	// streams is the streams of each connection. The connector assigns the ID of the stream, so it is unique only in the connection.
	// It is nil after Shutdown.
	streams map[net.Conn]map[uint32]io.WriteCloser
}

func NewServer(conf *configv2.Config, rpcConn *grpc.ClientConn, locator database.RelayLocator) *Server {
	c, _ := rpcclient.NewWithInternalToken(rpcConn, conf.AccessProxy.Credential.InternalToken)

	return &Server{
		Config:        conf,
		Locator:       locator,
		Pool:          NewConnectionManager(conf, locator),
		client:        c,
		conns:         make(map[string]*tls.Conn),
		dials:         make(map[uint32]*pendingDial),
		roundTrippers: make(map[string]http.RoundTripper),
		streams:       make(map[net.Conn]map[uint32]io.WriteCloser),
	}
}

func (s *Server) Accept(_ *http.Server, conn *tls.Conn, _ http.Handler) {
	logger.Log.Debug("Accept connector", slog.String("name", conn.ConnectionState().PeerCertificates[0].Subject.CommonName))
	b, ok := s.Config.AccessProxy.GetBackend(conn.ConnectionState().PeerCertificates[0].Subject.CommonName)
	if !ok {
		logger.Log.Info("Unknown host", slog.String("name", conn.ConnectionState().PeerCertificates[0].Subject.CommonName))
		return
	}
	if !b.Agent() {
		logger.Log.Info("Not agent host", slog.String("name", b.Name))
		return
	}
	name := conn.ConnectionState().PeerCertificates[0].Subject.CommonName

	if !s.setUpstreamConn(name, conn) {
		return
	}
	defer s.deleteUpstreamConn(name, conn)

	stat.Value.NewAgent()
	defer stat.Value.RemoveAgent()

	ctx, cancelFunc := context.WithCancel(context.Background())
	defer cancelFunc()
	go s.heartbeat(ctx, conn)

	relay, err := NewRelay(ctx, s.client, name, s, conn)
	if err != nil {
		logger.Log.Warn("Can not start relay", slog.Any("error", err))
		return
	}
	go func() {
		if err := relay.Serve(); err != nil {
			return
		}
	}()
	defer relay.Close()

	err = s.Serve(conn)
	if err != nil && err != io.EOF {
		logger.Log.Info("Something occurred", slog.Any("error", err))
	}
}

// Shutdown closes the connections of all connectors. The connection accepted after Shutdown is closed immediately.
// Shutdown doesn't wait for the connections to be closed.
func (s *Server) Shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()

	for conn, streams := range s.streams {
		go closeConn(conn, streams)
	}
	s.streams = nil
}

func (s *Server) Serve(conn net.Conn) error {
	header := make([]byte, 5)
	buf := make([]byte, 4*1024)
	for {
		n, err := io.ReadFull(conn, header)
		if err != nil {
			return err
		}
		if n != 5 {
			return xerrors.New("connector: invalid header")
		}

		bodySize := binary.BigEndian.Uint32(header[1:5])
		switch header[0] {
		case OpcodeDialSuccess:
			_, err := io.ReadAtLeast(conn, buf[:bodySize], int(bodySize))
			if err != nil {
				continue
			}
			dialId := binary.BigEndian.Uint32(buf[:4])
			streamId := binary.BigEndian.Uint32(buf[4:8])
			addrLen := net.IPv4len
			if buf[8] == AddrTypeV6 {
				addrLen = net.IPv6len
			}
			ipAddr := make([]byte, addrLen)
			copy(ipAddr, buf[9:9+addrLen])
			port := binary.BigEndian.Uint32(buf[9+addrLen : 9+addrLen+4])
			addr := &net.TCPAddr{IP: ipAddr, Port: int(port)}

			s.mu.Lock()
			d, ok := s.dials[dialId]
			delete(s.dials, dialId)
			s.mu.Unlock()
			if !ok {
				continue
			}

			// The stream has to be added before reading the next frame because it may be the packet of the stream.
			if !s.addStream(conn, streamId, d.w) {
				close(d.ch)
				continue
			}
			if c, ok := d.w.(*tls.Conn); ok {
				// The proxy which is connecting via the relay has to receive OpcodeDialSuccess before the packets.
				c.Write(append(header, buf[:bodySize]...))
			}
			d.ch <- &dialSuccess{streamId: streamId, remoteAddr: addr}
		case OpcodePacket:
			if cap(buf) < int(bodySize) {
				buf = make([]byte, bodySize)
			}
			_, err := io.ReadAtLeast(conn, buf[:bodySize], int(bodySize))
			if err != nil {
				continue
			}
			streamId := binary.BigEndian.Uint32(buf[:4])
			s.mu.Lock()
			c, ok := s.streams[conn][streamId]
			s.mu.Unlock()
			if !ok {
				continue
			}
			switch c.(type) {
			case *tls.Conn:
				// if c is *tls.Conn, then It's Relay connection.
				c.Write(append(header, buf[:bodySize]...))
			default:
				c.Write(buf[4:bodySize])
			}
		case OpcodeHeartbeat:
			conn.SetReadDeadline(time.Now().Add(heartbeatDuration * 2))
			logger.Log.Debug("Got heartbeat")
		}
	}
}

func (s *Server) DialUpstream(ctx context.Context, name string) (net.Conn, error) {
	conn, ok := s.getUpstreamConn(name)
	if !ok {
		c, err := s.dialUpstreamViaRelay(ctx, name)
		if err != nil {
			return nil, err
		}
		return c, nil
	}

	i, err := rand.Int(rand.Reader, big.NewInt(math.MaxInt32))
	if err != nil {
		return nil, xerrors.WithStack(err)
	}
	r, w := io.Pipe()
	su, err := s.dialStream(ctx, conn, uint32(i.Int64()), w)
	if err != nil {
		// The stream may be already added. Serve is blocked by writing to it unless the reader is closed.
		r.Close()
		return nil, err
	}
	return NewConn(conn, su.streamId, r, su.remoteAddr), nil
}

func (s *Server) dialUpstreamViaRelay(ctx context.Context, name string) (net.Conn, error) {
	conn, err := s.Pool.GetConn(name)
	if err != nil {
		return nil, err
	}
	return NewConnThroughRelay(ctx, conn)
}

// DialUpstreamForRelay dials the backend for the other proxy. OpcodeDialSuccess and the packets are written to w by Serve.
func (s *Server) DialUpstreamForRelay(ctx context.Context, name string, w io.WriteCloser, dialId uint32) error {
	b, ok := s.Config.AccessProxy.GetBackend(name)
	if !ok {
		return xerrors.NewWithStack("connector: backend not found")
	}
	conn, ok := s.getUpstreamConn(b.Name)
	if !ok {
		return xerrors.NewWithStack("connector: backend not connected")
	}

	su, err := s.dialStream(ctx, conn, dialId, w)
	if err != nil {
		return err
	}
	logger.Log.Debug("dial success", slog.Int("Dial id", int(int32(dialId))), slog.Int("stream id", int(su.streamId)))
	return nil
}

// dialStream requests the connector to dial the backend. The data from the backend is written to w.
// w may be used even if the error is returned, so the caller has to close it.
func (s *Server) dialStream(ctx context.Context, conn net.Conn, dialId uint32, w io.WriteCloser) (*dialSuccess, error) {
	id := make([]byte, 4)
	binary.BigEndian.PutUint32(id, dialId)

	ch := make(chan *dialSuccess, 1)
	s.mu.Lock()
	s.dials[dialId] = &pendingDial{ch: ch, w: w}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.dials, dialId)
	}()

	f := NewFrame()
	f.Write(id)
	f.EncodeTo(OpcodeDial, conn)

	select {
	case <-time.After(5 * time.Second):
		return nil, xerrors.NewWithStack("connector: time out")
	case <-ctx.Done():
		return nil, xerrors.NewWithStack("connector: canceled")
	case su, ok := <-ch:
		if !ok {
			return nil, xerrors.NewWithStack("connector: disconnected")
		}
		return su, nil
	}
}

func (s *Server) RoundTrip(httpBackend *configv2.HTTPBackend, req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	rt, ok := s.roundTrippers[httpBackend.Name]
	s.mu.Unlock()
	if ok {
		return rt.RoundTrip(req)
	}

	d := NewDialer(s, httpBackend.Name)
	rt = &http.Transport{
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxConnsPerHost:       16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	s.mu.Lock()
	s.roundTrippers[httpBackend.Name] = rt
	s.mu.Unlock()

	return rt.RoundTrip(req)
}

func (s *Server) heartbeat(ctx context.Context, conn net.Conn) {
	t := time.NewTicker(heartbeatDuration)
	f := NewFrame()
	conn.SetReadDeadline(time.Now().Add(heartbeatDuration * 2))
	for {
		select {
		case <-t.C:
			conn.SetWriteDeadline(time.Now().Add(heartbeatDuration * 2))
			f.EncodeTo(OpcodeHeartbeat, conn)
			logger.Log.Debug("Write heartbeat")
		case <-ctx.Done():
			return
		}
	}
	t.Stop()
}

func (s *Server) getUpstreamConn(name string) (*tls.Conn, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	conn, ok := s.conns[name]
	return conn, ok
}

// setUpstreamConn returns false if the server is already shut down.
func (s *Server) setUpstreamConn(name string, conn *tls.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.streams == nil {
		return false
	}
	s.conns[name] = conn
	s.streams[conn] = make(map[uint32]io.WriteCloser)
	return true
}

func (s *Server) deleteUpstreamConn(name string, conn *tls.Conn) {
	s.mu.Lock()
	streams := s.streams[conn]
	if s.conns[name] == conn {
		delete(s.conns, name)
	}
	delete(s.streams, conn)
	s.mu.Unlock()

	closeConn(conn, streams)
}

// addStream returns false if the connection is already closed.
func (s *Server) addStream(conn net.Conn, streamId uint32, w io.WriteCloser) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	streams, ok := s.streams[conn]
	if !ok {
		return false
	}
	streams[streamId] = w
	return true
}

// closeConn closes the connection and the streams of it.
// The reader of the stream gets io.ErrUnexpectedEOF because the stream is not finished by the backend.
func closeConn(conn net.Conn, streams map[uint32]io.WriteCloser) {
	conn.Close()
	for _, w := range streams {
		if p, ok := w.(*io.PipeWriter); ok {
			p.CloseWithError(io.ErrUnexpectedEOF)
			continue
		}
		w.Close()
	}
}
