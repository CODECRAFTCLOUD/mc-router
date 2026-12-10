//go:build unix

// Package handover is the wire protocol between an mc-router process and the next
// binary it hands its listeners and copy-phase sessions to (zero-drop roll, spec A3).
//
// Each message is an 8-byte header {bodyLen uint32, nfds uint32} sent with its fds as
// SCM_RIGHTS, then bodyLen bytes of JSON written plainly. The receiver reads exactly 8
// bytes with recvmsg and exactly bodyLen bytes after it, so a read never reaches into
// the next header, whose fds a plain read would drop.
package handover

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"

	"github.com/itzg/mc-router/server"
)

const (
	// ProtocolVersion is the newest version this binary speaks.
	ProtocolVersion = 1
	// MinProtocolVersion is the oldest version this binary still speaks.
	MinProtocolVersion = 1
)

// Message kinds, as Next reports them.
const (
	KindHello     = "hello"
	KindReady     = "ready"
	KindListeners = "listeners"
	KindSessions  = "sessions"
	KindTaken     = "taken"
	KindDone      = "done"
)

// maxSessionsPerMsg keeps a message at 200 fds, under the kernel's SCM_MAX_FD of 253.
const maxSessionsPerMsg = 100

const maxFDsPerMsg = 2 * maxSessionsPerMsg

// Hello is the first message each side sends.
type Hello struct {
	Version       int    `json:"version"`
	MinVersion    int    `json:"minVersion"`
	BinaryVersion string `json:"binaryVersion"`
}

// Agree returns the protocol version two hellos share: the lower Version, if neither
// side's MinVersion is above it. Adjacent releases then hand over in both directions.
func Agree(mine, theirs Hello) (int, error) {
	v := min(mine.Version, theirs.Version)
	if v < max(mine.MinVersion, theirs.MinVersion) {
		return 0, fmt.Errorf("no shared handover protocol: v%d (min %d, binary %s) and v%d (min %d, binary %s)",
			mine.Version, mine.MinVersion, mine.BinaryVersion, theirs.Version, theirs.MinVersion, theirs.BinaryVersion)
	}
	return v, nil
}

// Done ends the handover. The old process sends it after the last batch; the new one
// answers with its own as the ack.
type Done struct {
	// PauseStart is when the old process paused its sessions, for the pause length log.
	PauseStart time.Time `json:"pauseStart"`
}

type sessionMeta struct {
	Facts   server.SessionFacts `json:"facts"`
	PendC2B []byte              `json:"pendC2B,omitempty"`
	PendB2C []byte              `json:"pendB2C,omitempty"`
	EOFC2B  bool                `json:"eofC2B,omitempty"`
	EOFB2C  bool                `json:"eofB2C,omitempty"`
}

type message struct {
	Kind     string        `json:"kind"`
	Hello    *Hello        `json:"hello,omitempty"`
	Names    []string      `json:"names,omitempty"`
	Sessions []sessionMeta `json:"sessions,omitempty"`
	More     bool          `json:"more,omitempty"` // another sessions message of the same batch follows
	Taken    int           `json:"taken,omitempty"`
	Done     *Done         `json:"done,omitempty"`
}

// Conn is one end of the handover socket. Its methods are not safe for concurrent use.
type Conn struct {
	u *net.UnixConn
	// a message read by Next and not yet taken by a Recv method
	next    *message
	nextFds []int
	sent    int // messages sent, for tests
}

// NewConn wraps the unix stream socket f. It closes f.
func NewConn(f *os.File) (*Conn, error) {
	defer f.Close()
	fc, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	u, ok := fc.(*net.UnixConn)
	if !ok {
		_ = fc.Close()
		return nil, fmt.Errorf("handover socket is %T, not a unix socket", fc)
	}
	return &Conn{u: u}, nil
}

func (c *Conn) Close() error { return c.u.Close() }

// SetDeadline bounds every read and write until it is changed; zero clears it.
func (c *Conn) SetDeadline(t time.Time) error { return c.u.SetDeadline(t) }

func (c *Conn) SendHello(h Hello) error { return c.send(message{Kind: KindHello, Hello: &h}, nil) }

func (c *Conn) RecvHello() (Hello, error) {
	m, _, err := c.recv(KindHello)
	if err != nil {
		return Hello{}, err
	}
	if m.Hello == nil {
		return Hello{}, errors.New("handover: hello message without a hello")
	}
	return *m.Hello, nil
}

// SendReady tells the old process the new one has synced and can take over.
func (c *Conn) SendReady() error { return c.send(message{Kind: KindReady}, nil) }

func (c *Conn) RecvReady() error {
	_, _, err := c.recv(KindReady)
	return err
}

// SendListeners sends the listener sockets, named in the same order. The caller keeps
// and closes its files.
func (c *Conn) SendListeners(files []*os.File, names []string) error {
	if len(files) != len(names) || len(files) > maxFDsPerMsg {
		return fmt.Errorf("handover: %d listeners with %d names", len(files), len(names))
	}
	return c.send(message{Kind: KindListeners, Names: names}, files)
}

// RecvListeners returns the listener sockets and their names; the caller owns the files.
func (c *Conn) RecvListeners() ([]*os.File, []string, error) {
	m, fds, err := c.recv(KindListeners)
	if err != nil {
		return nil, nil, err
	}
	if len(fds) != len(m.Names) {
		closeFds(fds)
		return nil, nil, fmt.Errorf("handover: %d listener fds with %d names", len(fds), len(m.Names))
	}
	files := make([]*os.File, len(fds))
	for i, fd := range fds {
		files[i] = os.NewFile(uintptr(fd), m.Names[i])
	}
	return files, m.Names, nil
}

// SendSessions sends batch in messages of at most 100 sessions. The caller keeps the
// sessions and closes them once this returns.
func (c *Conn) SendSessions(batch []server.PausedSession) error {
	for i := 0; i == 0 || i < len(batch); i += maxSessionsPerMsg {
		part := batch[i:min(i+maxSessionsPerMsg, len(batch))]
		m := message{Kind: KindSessions, More: i+maxSessionsPerMsg < len(batch)}
		files := make([]*os.File, 0, 2*len(part))
		for _, p := range part {
			if p.Front == nil || p.Back == nil {
				return errors.New("handover: paused session without its fds")
			}
			m.Sessions = append(m.Sessions, sessionMeta{Facts: p.Facts, PendC2B: p.PendC2B, PendB2C: p.PendB2C, EOFC2B: p.EOFC2B, EOFB2C: p.EOFB2C})
			files = append(files, p.Front, p.Back)
		}
		if err := c.send(m, files); err != nil {
			return err
		}
	}
	return nil
}

// RecvSessions returns one SendSessions batch; the caller owns the sessions' files.
func (c *Conn) RecvSessions() ([]server.PausedSession, error) {
	var out []server.PausedSession
	for {
		m, fds, err := c.recv(KindSessions)
		if err != nil {
			closeSessions(out)
			return nil, err
		}
		if len(fds) != 2*len(m.Sessions) {
			closeFds(fds)
			closeSessions(out)
			return nil, fmt.Errorf("handover: %d session fds for %d sessions", len(fds), len(m.Sessions))
		}
		for i, s := range m.Sessions {
			out = append(out, server.PausedSession{
				Facts: s.Facts,
				Front: os.NewFile(uintptr(fds[2*i]), "front"), Back: os.NewFile(uintptr(fds[2*i+1]), "back"),
				PendC2B: s.PendC2B, PendB2C: s.PendB2C, EOFC2B: s.EOFC2B, EOFB2C: s.EOFB2C,
			})
		}
		if !m.More {
			return out, nil
		}
	}
}

// SendTaken is the new process's receipt for a batch of n sessions. It sends it
// before it adopts them: once the receipt is in the socket the sessions are its own,
// and without one the old process may take them back without a byte relayed twice.
func (c *Conn) SendTaken(n int) error { return c.send(message{Kind: KindTaken, Taken: n}, nil) }

func (c *Conn) RecvTaken() (int, error) {
	m, _, err := c.recv(KindTaken)
	return m.Taken, err
}

func (c *Conn) SendDone(d Done) error { return c.send(message{Kind: KindDone, Done: &d}, nil) }

func (c *Conn) RecvDone() (Done, error) {
	m, _, err := c.recv(KindDone)
	if err != nil {
		return Done{}, err
	}
	if m.Done == nil {
		return Done{}, errors.New("handover: done message without a done")
	}
	return *m.Done, nil
}

// Next returns the kind of the next message without taking it.
func (c *Conn) Next() (string, error) {
	if c.next == nil {
		m, fds, err := c.read()
		if err != nil {
			return "", err
		}
		c.next, c.nextFds = &m, fds
	}
	return c.next.Kind, nil
}

// Discard drops the message Next returned and closes the fds it carried.
func (c *Conn) Discard() {
	closeFds(c.nextFds)
	c.next, c.nextFds = nil, nil
}

func (c *Conn) recv(kind string) (message, []int, error) {
	if _, err := c.Next(); err != nil {
		return message{}, nil, err
	}
	m, fds := *c.next, c.nextFds
	c.next, c.nextFds = nil, nil
	if m.Kind != kind {
		closeFds(fds)
		return message{}, nil, fmt.Errorf("handover: got %q, want %q", m.Kind, kind)
	}
	return m, fds, nil
}

func (c *Conn) send(m message, files []*os.File) error {
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	fds := make([]int, 0, len(files))
	for _, f := range files {
		// not f.Fd(): on a socket file that switches the shared socket to blocking mode
		rc, err := f.SyscallConn()
		if err != nil {
			return err
		}
		if err := rc.Control(func(fd uintptr) { fds = append(fds, int(fd)) }); err != nil {
			return err
		}
	}
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:], uint32(len(body)))
	binary.BigEndian.PutUint32(hdr[4:], uint32(len(fds)))
	var oob []byte
	if len(fds) > 0 {
		oob = syscall.UnixRights(fds...)
	}
	_, _, err = c.u.WriteMsgUnix(hdr[:], oob, nil)
	runtime.KeepAlive(files) // the fds stay open until the kernel has taken them
	if err != nil {
		return err
	}
	if _, err = c.u.Write(body); err != nil {
		return err
	}
	c.sent++
	return nil
}

func (c *Conn) read() (message, []int, error) {
	var m message
	var hdr [8]byte
	oob := make([]byte, syscall.CmsgSpace(maxFDsPerMsg*4))
	n, oobn, flags, _, err := c.u.ReadMsgUnix(hdr[:], oob)
	if err != nil {
		return m, nil, err
	}
	var fds []int
	if oobn > 0 {
		scms, perr := syscall.ParseSocketControlMessage(oob[:oobn])
		if perr != nil {
			return m, nil, perr
		}
		for _, s := range scms {
			got, perr := syscall.ParseUnixRights(&s)
			if perr != nil {
				closeFds(fds)
				return m, nil, perr
			}
			fds = append(fds, got...)
		}
	}
	if n != len(hdr) || flags&syscall.MSG_CTRUNC != 0 {
		closeFds(fds)
		return m, nil, fmt.Errorf("handover: bad header (%d bytes, flags %#x)", n, flags)
	}
	if want := int(binary.BigEndian.Uint32(hdr[4:])); want != len(fds) {
		closeFds(fds)
		return m, nil, fmt.Errorf("handover: header names %d fds, got %d", want, len(fds))
	}
	body := make([]byte, binary.BigEndian.Uint32(hdr[0:]))
	if _, err := io.ReadFull(c.u, body); err != nil {
		closeFds(fds)
		return m, nil, err
	}
	if err := json.Unmarshal(body, &m); err != nil {
		closeFds(fds)
		return m, nil, err
	}
	return m, fds, nil
}

func closeFds(fds []int) {
	for _, fd := range fds {
		_ = syscall.Close(fd)
	}
}

func closeSessions(ps []server.PausedSession) {
	for _, p := range ps {
		p.Close()
	}
}
