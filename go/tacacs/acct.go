package tacacs

import "encoding/binary"

// Accounting request flags
const (
	AcctFlagStart    uint8 = 0x02
	AcctFlagStop     uint8 = 0x04
	AcctFlagWatchdog uint8 = 0x08
)

// Accounting reply statuses
const (
	AcctStatusSuccess uint8 = 0x01
	AcctStatusError   uint8 = 0x02
	AcctStatusFollow  uint8 = 0x21
)

// AcctRequest is an accounting REQUEST body.
type AcctRequest struct {
	Flags         uint8
	AuthenMethod  uint8
	PrivLvl       uint8
	AuthenType    uint8
	AuthenService uint8
	User          string
	Port          string
	RemAddr       string
	Args          []string
}

// RecordType names the kind of record carried by the request. The second
// value is false when the flags combination isn't allowed by RFC 8907.
func (q *AcctRequest) RecordType() (string, bool) {
	switch q.Flags & (AcctFlagStart | AcctFlagStop | AcctFlagWatchdog) {
	case AcctFlagStart:
		return "start", true
	case AcctFlagStop:
		return "stop", true
	case AcctFlagWatchdog, AcctFlagWatchdog | AcctFlagStart:
		return "watchdog", true
	}
	return "", false
}

// ParseAcctRequest decodes an accounting REQUEST body.
func ParseAcctRequest(body []byte) (*AcctRequest, error) {
	r := &reader{b: body}
	q := &AcctRequest{
		Flags:         r.u8(),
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

// Marshal encodes an accounting REQUEST body.
func (q *AcctRequest) Marshal() ([]byte, error) {
	if err := checkLen(255, q.User, q.Port, q.RemAddr); err != nil {
		return nil, err
	}
	if err := checkArgs(q.Args); err != nil {
		return nil, err
	}
	b := []byte{q.Flags, q.AuthenMethod, q.PrivLvl, q.AuthenType, q.AuthenService,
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

// AcctReply is an accounting REPLY body.
type AcctReply struct {
	Status    uint8
	ServerMsg string
	Data      []byte
}

// ParseAcctReply decodes an accounting REPLY body.
func ParseAcctReply(body []byte) (*AcctReply, error) {
	r := &reader{b: body}
	msgLen, dataLen := int(r.u16()), int(r.u16())
	p := &AcctReply{Status: r.u8()}
	p.ServerMsg = r.str(msgLen)
	p.Data = append([]byte(nil), r.bytes(dataLen)...)
	if err := r.done(); err != nil {
		return nil, err
	}
	return p, nil
}

// Marshal encodes an accounting REPLY body.
func (p *AcctReply) Marshal() ([]byte, error) {
	if err := checkLen(65535, p.ServerMsg, string(p.Data)); err != nil {
		return nil, err
	}
	b := make([]byte, 0, 5+len(p.ServerMsg)+len(p.Data))
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.ServerMsg)))
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.Data)))
	b = append(b, p.Status)
	b = append(b, p.ServerMsg...)
	b = append(b, p.Data...)
	return b, nil
}
