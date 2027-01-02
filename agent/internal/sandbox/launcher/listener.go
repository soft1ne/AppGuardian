package launcher

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// maxConnections borne les descripteurs et les goroutines qu'un agent compromis peut immobiliser.
const maxConnections = 16

// listen crée le socket, réservé d'emblée à root, puis le cède à l'agent sans suivre de lien.
func listen(path string, uid int) (net.Listener, error) {
	info, err := os.Lstat(path)
	switch {
	case err == nil && info.Mode()&fs.ModeSocket == 0:
		return nil, fmt.Errorf("%s existe et n'est pas un socket", path)
	case err == nil:
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	old := unix.Umask(0o177)
	listener, err := net.Listen("unix", path)
	unix.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Lchown(path, uid, -1); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return &peers{Listener: listener, uid: uid, places: make(chan struct{}, maxConnections)}, nil
}

// peers n'accepte que l'utilisateur de l'agent, attesté par le noyau, et un nombre borné de connexions.
type peers struct {
	net.Listener
	uid    int
	places chan struct{}
}

func (p *peers) Accept() (net.Conn, error) {
	for {
		c, err := p.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if peerUID(c) == p.uid {
			select {
			case p.places <- struct{}{}:
				return &peer{Conn: c, leave: sync.OnceFunc(func() { <-p.places })}, nil
			default:
			}
		}
		_ = c.Close()
	}
}

type peer struct {
	net.Conn
	leave func()
}

func (p *peer) Close() error {
	defer p.leave()
	return p.Conn.Close()
}

func peerUID(c net.Conn) int {
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return -1
	}
	uid := -1
	_ = raw.Control(func(fd uintptr) {
		if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			uid = int(cred.Uid)
		}
	})
	return uid
}
