// Package ha implements the replication link between a pair of MMEs in hot
// standby: a TCP connection authenticated and encrypted with keys derived
// from a shared secret (HKDF-SHA256 over both sides' nonces, AES-256-GCM
// per frame with direction-separated keys and sequence-number nonces, so
// frames cannot be read, altered, replayed or reflected).
package ha

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	magic      = "LMHA1\x00"
	nonceLen   = 32
	maxFrame   = 16 << 20
	keyInfo    = "hyperion-mme hot standby v1"
	ioDeadline = 10 * time.Second
)

// ErrAuth reports a peer that does not hold the shared secret.
var ErrAuth = errors.New("ha: peer failed authentication (different secret?)")

// Conn is an established, authenticated replication link.
type Conn struct {
	c      net.Conn
	tx, rx cipher.AEAD
	txSeq  uint64
	rxSeq  uint64
	txDir  uint32
	rxDir  uint32
	wmu    sync.Mutex
}

// Handshake authenticates a TCP connection. The initiator is the side that
// dialled. Both sides must hold the same secret.
func Handshake(c net.Conn, secret []byte, initiator bool) (l *Conn, err error) {
	defer func() {
		if err != nil {
			c.Close() // a failed peer learns at once instead of waiting
		}
	}()
	if len(secret) < 16 {
		return nil, errors.New("ha: the shared secret must be at least 16 bytes")
	}
	_ = c.SetDeadline(time.Now().Add(ioDeadline))
	defer c.SetDeadline(time.Time{})
	mine := make([]byte, nonceLen)
	if _, err := rand.Read(mine); err != nil {
		return nil, err
	}
	// The initiator speaks first, so neither side blocks writing to a
	// peer that is also writing.
	send := func() error { _, err := c.Write(append([]byte(magic), mine...)); return err }
	in := make([]byte, len(magic)+nonceLen)
	recv := func() error {
		if _, err := io.ReadFull(c, in); err != nil {
			return err
		}
		if !bytes.Equal(in[:len(magic)], []byte(magic)) {
			return errors.New("ha: not a Hyperion MME replication peer")
		}
		return nil
	}
	steps := []func() error{send, recv}
	if !initiator {
		steps = []func() error{recv, send}
	}
	for _, f := range steps {
		if err := f(); err != nil {
			return nil, err
		}
	}
	theirs := in[len(magic):]
	salt := append(append([]byte{}, mine...), theirs...)
	if !initiator {
		salt = append(append([]byte{}, theirs...), mine...)
	}
	keys, err := hkdf.Key(sha256.New, secret, salt, keyInfo, 64)
	if err != nil {
		return nil, err
	}
	i2r, r2i := keys[:32], keys[32:]
	mk := func(k []byte) (cipher.AEAD, error) {
		b, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	}
	l = &Conn{c: c, txDir: 1, rxDir: 2}
	txKey, rxKey := i2r, r2i
	if !initiator {
		txKey, rxKey, l.txDir, l.rxDir = r2i, i2r, 2, 1
	}
	if l.tx, err = mk(txKey); err != nil {
		return nil, err
	}
	if l.rx, err = mk(rxKey); err != nil {
		return nil, err
	}
	// Key confirmation: each side proves it derived the same keys.
	confirm := func() error { return l.Send(map[string]string{"t": "auth"}) }
	check := func() error {
		var hello map[string]string
		if err := l.Recv(&hello); err != nil || hello["t"] != "auth" {
			return ErrAuth
		}
		return nil
	}
	steps = []func() error{confirm, check}
	if !initiator {
		steps = []func() error{check, confirm}
	}
	for _, f := range steps {
		if err := f(); err != nil {
			return nil, err
		}
	}
	return l, nil
}

func (l *Conn) nonce(dir uint32, seq uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint32(n, dir)
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

// Send encrypts and writes one JSON-encoded frame.
func (l *Conn) Send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	l.wmu.Lock()
	defer l.wmu.Unlock()
	l.txSeq++
	ct := l.tx.Seal(nil, l.nonce(l.txDir, l.txSeq), b, nil)
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(ct)))
	_ = l.c.SetWriteDeadline(time.Now().Add(ioDeadline))
	if _, err := l.c.Write(append(hdr, ct...)); err != nil {
		return err
	}
	return nil
}

// Recv reads, authenticates and decodes one frame. Frames must arrive in
// sequence; anything else ends the link.
func (l *Conn) Recv(v any) error {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(l.c, hdr); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n > maxFrame || n < 16 {
		return fmt.Errorf("ha: bad frame length %d", n)
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(l.c, ct); err != nil {
		return err
	}
	l.rxSeq++
	pt, err := l.rx.Open(nil, l.nonce(l.rxDir, l.rxSeq), ct, nil)
	if err != nil {
		return ErrAuth
	}
	return json.Unmarshal(pt, v)
}

// SetReadDeadline bounds the next Recv.
func (l *Conn) SetReadDeadline(t time.Time) error { return l.c.SetReadDeadline(t) }

// Close ends the link.
func (l *Conn) Close() error { return l.c.Close() }

// RemoteAddr is the peer's address.
func (l *Conn) RemoteAddr() net.Addr { return l.c.RemoteAddr() }
