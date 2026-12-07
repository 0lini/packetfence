package tacacs

import (
	"encoding/binary"
	"strings"
)

// Authorization reply statuses
const (
	AuthorStatusPassAdd  uint8 = 0x01
	AuthorStatusPassRepl uint8 = 0x02
	AuthorStatusFail     uint8 = 0x10
	AuthorStatusError    uint8 = 0x11
	AuthorStatusFollow   uint8 = 0x21
)

// Arg is an attribute-value pair of an authorization or accounting packet.
// Mandatory pairs are separated by "=", optional ones by "*".
type Arg struct {
	Name     string
	Value    string
	Optional bool
}

// ParseArg splits a raw attribute-value pair on its first separator.
func ParseArg(raw string) Arg {
	i := strings.IndexAny(raw, "=*")
	if i < 0 {
		return Arg{Name: raw}
	}
	return Arg{Name: raw[:i], Value: raw[i+1:], Optional: raw[i] == '*'}
}

// String encodes the pair the way it is sent on the wire.
func (a Arg) String() string {
	if a.Optional {
		return a.Name + "*" + a.Value
	}
	return a.Name + "=" + a.Value
}

// AuthorRequest is an authorization REQUEST body.
type AuthorRequest struct {
	AuthenMethod  uint8
	PrivLvl       uint8
	AuthenType    uint8
	AuthenService uint8
	User          string
	Port          string
	RemAddr       string
	Args          []string
}

func parseArgs(r *reader, lens []byte) []string {
	args := make([]string, 0, len(lens))
	for _, l := range lens {
		args = append(args, r.str(int(l)))
	}
	return args
}

func appendArgLens(b []byte, args []string) []byte {
	for _, a := range args {
		b = append(b, uint8(len(a)))
	}
	return b
}

func checkArgs(args []string) error {
	if len(args) > 255 {
		return ErrFieldTooLong
	}
	return checkLen(255, args...)
}

// ParseAuthorRequest decodes an authorization REQUEST body.
func ParseAuthorRequest(body []byte) (*AuthorRequest, error) {
	r := &reader{b: body}
	q := &AuthorRequest{
		AuthenMethod:  r.u8(),
		PrivLvl:       r.u8(),
		AuthenType:    r.u8(),
		AuthenService: r.u8(),
	}
	userLen, portLen, remLen, argCnt := int(r.u8()), int(r.u8()), int(r.u8()), int(r.u8())
	lens := append([]byte(nil), r.bytes(argCnt)...)
	q.User = r.str(userLen)
	q.Port = r.str(portLen)
	q.RemAddr = r.str(remLen)
	q.Args = parseArgs(r, lens)
	if err := r.done(); err != nil {
		return nil, err
	}
	return q, nil
}

// Marshal encodes an authorization REQUEST body.
func (q *AuthorRequest) Marshal() ([]byte, error) {
	if err := checkLen(255, q.User, q.Port, q.RemAddr); err != nil {
		return nil, err
	}
	if err := checkArgs(q.Args); err != nil {
		return nil, err
	}
	b := []byte{q.AuthenMethod, q.PrivLvl, q.AuthenType, q.AuthenService,
		uint8(len(q.User)), uint8(len(q.Port)), uint8(len(q.RemAddr)), uint8(len(q.Args))}
	b = appendArgLens(b, q.Args)
	b = append(b, q.User...)
	b = append(b, q.Port...)
	b = append(b, q.RemAddr...)
	for _, a := range q.Args {
		b = append(b, a...)
	}
	return b, nil
}

// AuthorReply is an authorization REPLY body.
type AuthorReply struct {
	Status    uint8
	ServerMsg string
	Data      []byte
	Args      []string
}

// ParseAuthorReply decodes an authorization REPLY body.
func ParseAuthorReply(body []byte) (*AuthorReply, error) {
	r := &reader{b: body}
	p := &AuthorReply{Status: r.u8()}
	argCnt := int(r.u8())
	msgLen, dataLen := int(r.u16()), int(r.u16())
	lens := append([]byte(nil), r.bytes(argCnt)...)
	p.ServerMsg = r.str(msgLen)
	p.Data = append([]byte(nil), r.bytes(dataLen)...)
	p.Args = parseArgs(r, lens)
	if err := r.done(); err != nil {
		return nil, err
	}
	return p, nil
}

// Marshal encodes an authorization REPLY body.
func (p *AuthorReply) Marshal() ([]byte, error) {
	if err := checkLen(65535, p.ServerMsg, string(p.Data)); err != nil {
		return nil, err
	}
	if err := checkArgs(p.Args); err != nil {
		return nil, err
	}
	b := []byte{p.Status, uint8(len(p.Args))}
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.ServerMsg)))
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.Data)))
	b = appendArgLens(b, p.Args)
	b = append(b, p.ServerMsg...)
	b = append(b, p.Data...)
	for _, a := range p.Args {
		b = append(b, a...)
	}
	return b, nil
}
