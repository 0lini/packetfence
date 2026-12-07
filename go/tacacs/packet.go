// Package tacacs implements the TACACS+ wire protocol described in RFC 8907.
//
// It only contains the packet codec (header, body obfuscation and the
// authentication, authorization and accounting bodies). The server logic lives
// in go/cmd/pftacacs.
package tacacs

import (
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// HeaderLen is the size of the fixed TACACS+ header.
	HeaderLen = 12

	// MajorVersion is the only major version defined for TACACS+.
	MajorVersion = 0xc
	// MinorVersionDefault is used by every packet except the PAP, CHAP and
	// MS-CHAP authentications.
	MinorVersionDefault = 0x0
	// MinorVersionOne is used by PAP, CHAP and MS-CHAP authentications.
	MinorVersionOne = 0x1

	// DefaultMaxBodyLen is the largest body the codec accepts by default. The
	// protocol allows 2^32-1 bytes, no legitimate packet comes close to this.
	DefaultMaxBodyLen = 65535
)

// Packet types
const (
	TypeAuthen uint8 = 0x01
	TypeAuthor uint8 = 0x02
	TypeAcct   uint8 = 0x03
)

// Header flags
const (
	FlagUnencrypted   uint8 = 0x01
	FlagSingleConnect uint8 = 0x04
)

var (
	// ErrBadVersion is returned when the major version isn't TACACS+.
	ErrBadVersion = errors.New("tacacs: unsupported major version")
	// ErrBodyTooLarge is returned when the announced body length is over the limit.
	ErrBodyTooLarge = errors.New("tacacs: body length exceeds the maximum allowed")
	// ErrMalformed is returned when a body can't be decoded. It is the usual
	// symptom of a shared secret mismatch.
	ErrMalformed = errors.New("tacacs: malformed packet body")
	// ErrFieldTooLong is returned when a field can't be encoded in its length prefix.
	ErrFieldTooLong = errors.New("tacacs: field too long to be encoded")
)

// Header is the 12 bytes header shared by all TACACS+ packets.
type Header struct {
	Version   uint8
	Type      uint8
	SeqNo     uint8
	Flags     uint8
	SessionID uint32
	Length    uint32
}

// MajorVersion returns the major version of the packet.
func (h Header) MajorVersion() uint8 { return h.Version >> 4 }

// MinorVersion returns the minor version of the packet.
func (h Header) MinorVersion() uint8 { return h.Version & 0x0f }

// Unencrypted tells if the body was sent without obfuscation.
func (h Header) Unencrypted() bool { return h.Flags&FlagUnencrypted != 0 }

// SingleConnect tells if the peer asked for single connection mode.
func (h Header) SingleConnect() bool { return h.Flags&FlagSingleConnect != 0 }

// MakeVersion builds the version byte for a minor version.
func MakeVersion(minor uint8) uint8 { return MajorVersion<<4 | (minor & 0x0f) }

// Marshal encodes the header.
func (h Header) Marshal() []byte {
	b := make([]byte, HeaderLen)
	b[0] = h.Version
	b[1] = h.Type
	b[2] = h.SeqNo
	b[3] = h.Flags
	binary.BigEndian.PutUint32(b[4:8], h.SessionID)
	binary.BigEndian.PutUint32(b[8:12], h.Length)
	return b
}

// ParseHeader decodes a header, b must be at least HeaderLen bytes long.
func ParseHeader(b []byte) (Header, error) {
	if len(b) < HeaderLen {
		return Header{}, io.ErrUnexpectedEOF
	}
	h := Header{
		Version:   b[0],
		Type:      b[1],
		SeqNo:     b[2],
		Flags:     b[3],
		SessionID: binary.BigEndian.Uint32(b[4:8]),
		Length:    binary.BigEndian.Uint32(b[8:12]),
	}
	if h.MajorVersion() != MajorVersion {
		return h, ErrBadVersion
	}
	return h, nil
}

// Packet is a header and its clear text body.
type Packet struct {
	Header Header
	Body   []byte
}

// Obfuscate applies the TACACS+ pseudo pad to body, in place. The operation is
// its own inverse. An empty key leaves the body untouched.
func Obfuscate(h Header, key []byte, body []byte) {
	if len(key) == 0 || len(body) == 0 {
		return
	}
	seed := make([]byte, 0, 4+len(key)+2+md5.Size)
	seed = binary.BigEndian.AppendUint32(seed, h.SessionID)
	seed = append(seed, key...)
	seed = append(seed, h.Version, h.SeqNo)
	prefixLen := len(seed)

	var pad [md5.Size]byte
	for offset := 0; offset < len(body); offset += md5.Size {
		if offset == 0 {
			pad = md5.Sum(seed)
		} else {
			pad = md5.Sum(append(seed[:prefixLen], pad[:]...))
		}
		for i := 0; i < md5.Size && offset+i < len(body); i++ {
			body[offset+i] ^= pad[i]
		}
	}
}

// ReadHeader reads and decodes a header from r.
func ReadHeader(r io.Reader) (Header, error) {
	var b [HeaderLen]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return Header{}, err
	}
	return ParseHeader(b[:])
}

// ReadBody reads the body announced by h and removes the obfuscation unless
// the packet is flagged as unencrypted. maxLen <= 0 means DefaultMaxBodyLen.
func ReadBody(r io.Reader, h Header, key []byte, maxLen int) ([]byte, error) {
	if maxLen <= 0 {
		maxLen = DefaultMaxBodyLen
	}
	if h.Length > uint32(maxLen) {
		return nil, ErrBodyTooLarge
	}
	body := make([]byte, h.Length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	if !h.Unencrypted() {
		Obfuscate(h, key, body)
	}
	return body, nil
}

// ReadPacket reads a full packet from r.
func ReadPacket(r io.Reader, key []byte, maxLen int) (*Packet, error) {
	h, err := ReadHeader(r)
	if err != nil {
		return nil, err
	}
	body, err := ReadBody(r, h, key, maxLen)
	if err != nil {
		return nil, err
	}
	return &Packet{Header: h, Body: body}, nil
}

// Marshal encodes the packet, obfuscating the body unless the header carries
// the unencrypted flag. The header length is always computed from the body.
func (p *Packet) Marshal(key []byte) []byte {
	h := p.Header
	h.Length = uint32(len(p.Body))
	out := make([]byte, HeaderLen+len(p.Body))
	copy(out, h.Marshal())
	copy(out[HeaderLen:], p.Body)
	if !h.Unencrypted() {
		Obfuscate(h, key, out[HeaderLen:])
	}
	return out
}

// WritePacket writes the packet to w in a single write.
func WritePacket(w io.Writer, p *Packet, key []byte) error {
	_, err := w.Write(p.Marshal(key))
	return err
}

// reader is a small helper to decode the length prefixed bodies.
type reader struct {
	b   []byte
	err error
}

func (r *reader) u8() uint8 {
	if r.err != nil {
		return 0
	}
	if len(r.b) < 1 {
		r.err = ErrMalformed
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *reader) u16() uint16 {
	if r.err != nil {
		return 0
	}
	if len(r.b) < 2 {
		r.err = ErrMalformed
		return 0
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v
}

func (r *reader) bytes(n int) []byte {
	if r.err != nil {
		return nil
	}
	if len(r.b) < n {
		r.err = ErrMalformed
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) str(n int) string { return string(r.bytes(n)) }

// done fails when the body has trailing bytes. A body decoded with the wrong
// secret has random lengths, being strict here is the only integrity check
// the protocol offers.
func (r *reader) done() error {
	if r.err != nil {
		return r.err
	}
	if len(r.b) != 0 {
		return ErrMalformed
	}
	return nil
}

func checkLen(max int, fields ...string) error {
	for _, f := range fields {
		if len(f) > max {
			return fmt.Errorf("%w: %d bytes, maximum is %d", ErrFieldTooLong, len(f), max)
		}
	}
	return nil
}
