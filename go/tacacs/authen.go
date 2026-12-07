package tacacs

import "encoding/binary"

// Authentication actions
const (
	AuthenActionLogin    uint8 = 0x01
	AuthenActionChpass   uint8 = 0x02
	AuthenActionSendAuth uint8 = 0x04
)

// Authentication types
const (
	AuthenTypeNotSet   uint8 = 0x00
	AuthenTypeASCII    uint8 = 0x01
	AuthenTypePAP      uint8 = 0x02
	AuthenTypeCHAP     uint8 = 0x03
	AuthenTypeMSCHAP   uint8 = 0x05
	AuthenTypeMSCHAPV2 uint8 = 0x06
)

// Authentication services
const (
	AuthenServiceNone    uint8 = 0x00
	AuthenServiceLogin   uint8 = 0x01
	AuthenServiceEnable  uint8 = 0x02
	AuthenServicePPP     uint8 = 0x03
	AuthenServicePT      uint8 = 0x05
	AuthenServiceRCMD    uint8 = 0x06
	AuthenServiceX25     uint8 = 0x07
	AuthenServiceNASI    uint8 = 0x08
	AuthenServiceFwProxy uint8 = 0x09
)

// Authentication methods, found in authorization and accounting requests
const (
	AuthenMethodNotSet     uint8 = 0x00
	AuthenMethodNone       uint8 = 0x01
	AuthenMethodKRB5       uint8 = 0x02
	AuthenMethodLine       uint8 = 0x03
	AuthenMethodEnable     uint8 = 0x04
	AuthenMethodLocal      uint8 = 0x05
	AuthenMethodTacacsPlus uint8 = 0x06
	AuthenMethodGuest      uint8 = 0x08
	AuthenMethodRadius     uint8 = 0x10
	AuthenMethodKRB4       uint8 = 0x11
	AuthenMethodRCMD       uint8 = 0x20
)

// Authentication reply statuses
const (
	AuthenStatusPass    uint8 = 0x01
	AuthenStatusFail    uint8 = 0x02
	AuthenStatusGetData uint8 = 0x03
	AuthenStatusGetUser uint8 = 0x04
	AuthenStatusGetPass uint8 = 0x05
	AuthenStatusRestart uint8 = 0x06
	AuthenStatusError   uint8 = 0x07
	AuthenStatusFollow  uint8 = 0x21
)

const (
	// AuthenReplyFlagNoEcho asks the client not to echo what the user types.
	AuthenReplyFlagNoEcho uint8 = 0x01
	// AuthenContinueFlagAbort is set by the client to abort the authentication.
	AuthenContinueFlagAbort uint8 = 0x01
)

// AuthenStart is the first packet of an authentication session.
type AuthenStart struct {
	Action        uint8
	PrivLvl       uint8
	AuthenType    uint8
	AuthenService uint8
	User          string
	Port          string
	RemAddr       string
	Data          []byte
}

// ParseAuthenStart decodes an authentication START body.
func ParseAuthenStart(body []byte) (*AuthenStart, error) {
	r := &reader{b: body}
	s := &AuthenStart{
		Action:        r.u8(),
		PrivLvl:       r.u8(),
		AuthenType:    r.u8(),
		AuthenService: r.u8(),
	}
	userLen, portLen, remLen, dataLen := int(r.u8()), int(r.u8()), int(r.u8()), int(r.u8())
	s.User = r.str(userLen)
	s.Port = r.str(portLen)
	s.RemAddr = r.str(remLen)
	s.Data = append([]byte(nil), r.bytes(dataLen)...)
	if err := r.done(); err != nil {
		return nil, err
	}
	return s, nil
}

// Marshal encodes an authentication START body.
func (s *AuthenStart) Marshal() ([]byte, error) {
	if err := checkLen(255, s.User, s.Port, s.RemAddr, string(s.Data)); err != nil {
		return nil, err
	}
	b := make([]byte, 0, 8+len(s.User)+len(s.Port)+len(s.RemAddr)+len(s.Data))
	b = append(b, s.Action, s.PrivLvl, s.AuthenType, s.AuthenService,
		uint8(len(s.User)), uint8(len(s.Port)), uint8(len(s.RemAddr)), uint8(len(s.Data)))
	b = append(b, s.User...)
	b = append(b, s.Port...)
	b = append(b, s.RemAddr...)
	b = append(b, s.Data...)
	return b, nil
}

// AuthenReply is sent by the server during an authentication session.
type AuthenReply struct {
	Status    uint8
	Flags     uint8
	ServerMsg string
	Data      []byte
}

// ParseAuthenReply decodes an authentication REPLY body.
func ParseAuthenReply(body []byte) (*AuthenReply, error) {
	r := &reader{b: body}
	p := &AuthenReply{Status: r.u8(), Flags: r.u8()}
	msgLen, dataLen := int(r.u16()), int(r.u16())
	p.ServerMsg = r.str(msgLen)
	p.Data = append([]byte(nil), r.bytes(dataLen)...)
	if err := r.done(); err != nil {
		return nil, err
	}
	return p, nil
}

// Marshal encodes an authentication REPLY body.
func (p *AuthenReply) Marshal() ([]byte, error) {
	if err := checkLen(65535, p.ServerMsg, string(p.Data)); err != nil {
		return nil, err
	}
	b := make([]byte, 0, 6+len(p.ServerMsg)+len(p.Data))
	b = append(b, p.Status, p.Flags)
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.ServerMsg)))
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.Data)))
	b = append(b, p.ServerMsg...)
	b = append(b, p.Data...)
	return b, nil
}

// AuthenContinue is the client's answer to a GETUSER, GETPASS or GETDATA reply.
type AuthenContinue struct {
	Flags   uint8
	UserMsg string
	Data    []byte
}

// Abort tells if the client aborted the authentication.
func (c *AuthenContinue) Abort() bool { return c.Flags&AuthenContinueFlagAbort != 0 }

// ParseAuthenContinue decodes an authentication CONTINUE body.
func ParseAuthenContinue(body []byte) (*AuthenContinue, error) {
	r := &reader{b: body}
	msgLen, dataLen := int(r.u16()), int(r.u16())
	c := &AuthenContinue{Flags: r.u8()}
	c.UserMsg = r.str(msgLen)
	c.Data = append([]byte(nil), r.bytes(dataLen)...)
	if err := r.done(); err != nil {
		return nil, err
	}
	return c, nil
}

// Marshal encodes an authentication CONTINUE body.
func (c *AuthenContinue) Marshal() ([]byte, error) {
	if err := checkLen(65535, c.UserMsg, string(c.Data)); err != nil {
		return nil, err
	}
	b := make([]byte, 0, 5+len(c.UserMsg)+len(c.Data))
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.UserMsg)))
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.Data)))
	b = append(b, c.Flags)
	b = append(b, c.UserMsg...)
	b = append(b, c.Data...)
	return b, nil
}
