package myssh

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// transportDiagnosticConn records the first terminal transport error before it
// is wrapped by SSH. This preserves the distinction between an XHTTP stream EOF
// and an EOF later observed by the SSH transport.
type transportDiagnosticConn struct {
	net.Conn
	layer        string
	generation   uint64
	fd           int64
	terminalOnce sync.Once
	closeOnce    sync.Once
}

func (c *transportDiagnosticConn) log(event, timestampField, reason string, err error) {
	local, remote := "unknown", "unknown"
	if c.Conn != nil && c.Conn.LocalAddr() != nil {
		local = c.Conn.LocalAddr().String()
	}
	if c.Conn != nil && c.Conn.RemoteAddr() != nil {
		remote = c.Conn.RemoteAddr().String()
	}
	zlog.Warnf("%s [Socket-Lifecycle] event=%s engine_generation=%d socket_id=%d fd=%d transport_layer=%s %s=%s close_reason=%s local_address=%s remote_address=%s error=%v",
		TAG, event, c.generation, c.fd, c.fd, c.layer, timestampField, time.Now().UTC().Format(time.RFC3339Nano), reason, local, remote, err)
}

func (c *transportDiagnosticConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		reason := "read_error"
		if errors.Is(err, io.EOF) {
			reason = "eof"
		}
		c.terminalOnce.Do(func() { c.log("read_terminal", "event_timestamp", reason, err) })
	}
	return n, err
}

func (c *transportDiagnosticConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.terminalOnce.Do(func() { c.log("write_terminal", "event_timestamp", "write_error", err) })
	}
	return n, err
}

func (c *transportDiagnosticConn) Unwrap() net.Conn { return c.Conn }
func (c *transportDiagnosticConn) SocketFD() int64  { return c.fd }

func (c *transportDiagnosticConn) Close() error {
	c.closeOnce.Do(func() { c.log("close", "close_timestamp", "explicit_close", nil) })
	return c.Conn.Close()
}

// packetDiagnosticConn preserves net.PacketConn methods while adding the same
// lifecycle diagnostics used by stream sockets.
type packetDiagnosticConn struct {
	*transportDiagnosticConn
	packet net.PacketConn
}

func (c *packetDiagnosticConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.packet.ReadFrom(p)
	if err != nil {
		reason := "read_error"
		if errors.Is(err, io.EOF) {
			reason = "eof"
		}
		c.terminalOnce.Do(func() { c.log("read_terminal", "event_timestamp", reason, err) })
	}
	return n, addr, err
}

func (c *packetDiagnosticConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.packet.WriteTo(p, addr)
	if err != nil {
		c.terminalOnce.Do(func() { c.log("write_terminal", "event_timestamp", "write_error", err) })
	}
	return n, err
}

func wrapSocketDiagnostics(conn net.Conn, tunnelType string, generation uint64) net.Conn {
	diagnostic, ok := wrapTransportDiagnostics(conn, tunnelType, generation).(*transportDiagnosticConn)
	if !ok {
		return conn
	}
	if packet, ok := conn.(net.PacketConn); ok {
		return &packetDiagnosticConn{transportDiagnosticConn: diagnostic, packet: packet}
	}
	return diagnostic
}

func wrapTransportDiagnostics(conn net.Conn, tunnelType string, generation uint64) net.Conn {
	if conn == nil {
		return nil
	}
	layer := "tunnel_stream:" + tunnelType
	switch tunnelType {
	case "raw":
		layer = "tcp_socket"
	case "xhttp":
		layer = "xhttptunnel_stream"
	case "udp":
		layer = "udp_socket"
	}
	return &transportDiagnosticConn{Conn: conn, layer: layer, generation: generation, fd: socketFD(conn)}
}

func classifySSHDisconnect(err error, engineCtx context.Context, generation uint64) string {
	if engineCtx != nil && engineCtx.Err() != nil {
		if !engineGenerationRunning(generation) {
			return "engine_shutdown"
		}
		return "context_canceled"
	}
	if errors.Is(err, io.EOF) {
		return "ssh_transport_eof"
	}
	if err == nil {
		return "ssh_transport_closed"
	}
	return "ssh_transport_error"
}
