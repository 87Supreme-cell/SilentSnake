package main

import (
	"net"
	"sync"
)

// maxConns caps concurrent connections (ADV-0037: 30,000 idle connections from another user
// pinned 631 MB). Over the cap a new connection is closed at once. Memory stays bounded; a
// local user can still hold the cap briefly (bounded by ReadHeaderTimeout), which delays the
// dashboard rather than exhausting the host.
const maxConns = 128

type limitListener struct {
	net.Listener
	sem chan struct{}
}

func newLimitListener(l net.Listener, n int) net.Listener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n)}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
		default:
			_ = c.Close()
		}
	}
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
