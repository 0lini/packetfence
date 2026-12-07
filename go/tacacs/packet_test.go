package tacacs

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"reflect"
	"testing"
)

// referencePad is a straight transcription of the RFC 8907 section 4.5
// definition, kept apart from Obfuscate to check one against the other.
func referencePad(h Header, key []byte, n int) []byte {
	base := binary.BigEndian.AppendUint32(nil, h.SessionID)
	base = append(base, key...)
	base = append(base, h.Version, h.SeqNo)
	var pad, prev []byte
	for len(pad) < n {
		sum := md5.Sum(append(append([]byte(nil), base...), prev...))
		prev = sum[:]
		pad = append(pad, prev...)
	}
	return pad[:n]
}

func TestObfuscate(t *testing.T) {
	h := Header{Version: MakeVersion(MinorVersionOne), Type: TypeAuthen, SeqNo: 3, SessionID: 0xdeadbeef}
	key := []byte("s3cret")
	for _, n := range []int{0, 1, 15, 16, 17, 32, 100} {
		clear := bytes.Repeat([]byte{0xa5}, n)
		body := append([]byte(nil), clear...)
		Obfuscate(h, key, body)
		pad := referencePad(h, key, n)
		for i := range body {
			if body[i] != clear[i]^pad[i] {
				t.Fatalf("len %d: byte %d doesn't match the reference pad", n, i)
			}
		}
		Obfuscate(h, key, body)
		if !bytes.Equal(body, clear) {
			t.Fatalf("len %d: obfuscation isn't reversible", n)
		}
	}
}

func TestPacketRoundTrip(t *testing.T) {
	key := []byte("testing123")
	p := &Packet{
		Header: Header{Version: MakeVersion(0), Type: TypeAuthor, SeqNo: 1, Flags: FlagSingleConnect, SessionID: 42},
		Body:   []byte("some body that is longer than one md5 block"),
	}
	wire := p.Marshal(key)
	if bytes.Contains(wire, p.Body) {
		t.Fatal("body was sent in clear")
	}
	got, err := ReadPacket(bytes.NewReader(wire), key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Body, p.Body) || got.Header.SessionID != 42 || !got.Header.SingleConnect() || got.Header.Length != uint32(len(p.Body)) {
		t.Fatalf("unexpected packet %+v", got)
	}

	p.Header.Flags = FlagUnencrypted
	wire = p.Marshal(key)
	if !bytes.Equal(wire[HeaderLen:], p.Body) {
		t.Fatal("unencrypted body was obfuscated")
	}
}

func TestReadPacketErrors(t *testing.T) {
	h := Header{Version: 0x10, Type: TypeAuthen, SeqNo: 1}
	if _, err := ReadPacket(bytes.NewReader(h.Marshal()), nil, 0); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("expected ErrBadVersion, got %v", err)
	}
	h = Header{Version: MakeVersion(0), Type: TypeAuthen, SeqNo: 1, Length: 1 << 20}
	if _, err := ReadPacket(bytes.NewReader(h.Marshal()), nil, 0); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge, got %v", err)
	}
	h.Length = 10
	if _, err := ReadPacket(bytes.NewReader(append(h.Marshal(), 1, 2, 3)), nil, 0); err == nil {
		t.Fatal("expected an error on a truncated body")
	}
}

func TestAuthenBodies(t *testing.T) {
	start := &AuthenStart{Action: AuthenActionLogin, PrivLvl: 1, AuthenType: AuthenTypePAP, AuthenService: AuthenServiceLogin,
		User: "bob", Port: "tty0", RemAddr: "192.0.2.1", Data: []byte("hunter2")}
	b, err := start.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	gotStart, err := ParseAuthenStart(b)
	if err != nil || !reflect.DeepEqual(start, gotStart) {
		t.Fatalf("start mismatch: %+v %v", gotStart, err)
	}
	if _, err := ParseAuthenStart(append(b, 0)); !errors.Is(err, ErrMalformed) {
		t.Fatal("trailing bytes must be rejected")
	}
	if _, err := ParseAuthenStart(b[:len(b)-1]); !errors.Is(err, ErrMalformed) {
		t.Fatal("truncated body must be rejected")
	}

	reply := &AuthenReply{Status: AuthenStatusGetPass, Flags: AuthenReplyFlagNoEcho, ServerMsg: "Password: ", Data: []byte{}}
	b, _ = reply.Marshal()
	gotReply, err := ParseAuthenReply(b)
	if err != nil || gotReply.Status != reply.Status || gotReply.Flags != reply.Flags || gotReply.ServerMsg != reply.ServerMsg {
		t.Fatalf("reply mismatch: %+v %v", gotReply, err)
	}

	cont := &AuthenContinue{UserMsg: "hunter2", Flags: AuthenContinueFlagAbort, Data: []byte("x")}
	b, _ = cont.Marshal()
	gotCont, err := ParseAuthenContinue(b)
	if err != nil || !reflect.DeepEqual(cont, gotCont) || !gotCont.Abort() {
		t.Fatalf("continue mismatch: %+v %v", gotCont, err)
	}

	// Known wire layout of an ASCII login START for user "a" on port "p"
	want := []byte{0x01, 0x0f, 0x01, 0x01, 1, 1, 0, 0, 'a', 'p'}
	b, _ = (&AuthenStart{Action: 1, PrivLvl: 15, AuthenType: 1, AuthenService: 1, User: "a", Port: "p"}).Marshal()
	if !bytes.Equal(b, want) {
		t.Fatalf("unexpected START encoding % x", b)
	}
}

func TestAuthorBodies(t *testing.T) {
	req := &AuthorRequest{AuthenMethod: AuthenMethodTacacsPlus, PrivLvl: 15, AuthenType: AuthenTypeASCII, AuthenService: AuthenServiceLogin,
		User: "bob", Port: "vty0", RemAddr: "10.0.0.1", Args: []string{"service=shell", "cmd=show", "cmd-arg=version", "cmd-arg=<cr>"}}
	b, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseAuthorRequest(b)
	if err != nil || !reflect.DeepEqual(req, got) {
		t.Fatalf("request mismatch: %+v %v", got, err)
	}

	reply := &AuthorReply{Status: AuthorStatusPassAdd, ServerMsg: "ok", Data: []byte{}, Args: []string{"priv-lvl=15", "idletime*10"}}
	b, _ = reply.Marshal()
	gotReply, err := ParseAuthorReply(b)
	if err != nil || gotReply.Status != reply.Status || gotReply.ServerMsg != "ok" || !reflect.DeepEqual(gotReply.Args, reply.Args) {
		t.Fatalf("reply mismatch: %+v %v", gotReply, err)
	}

	if _, err := (&AuthorReply{Args: []string{string(make([]byte, 256))}}).Marshal(); !errors.Is(err, ErrFieldTooLong) {
		t.Fatal("an argument over 255 bytes must be refused")
	}
}

func TestAcctBodies(t *testing.T) {
	req := &AcctRequest{Flags: AcctFlagStop, AuthenMethod: AuthenMethodTacacsPlus, PrivLvl: 15, AuthenType: AuthenTypeASCII,
		AuthenService: AuthenServiceLogin, User: "bob", Port: "vty0", RemAddr: "10.0.0.1",
		Args: []string{"task_id=12", "service=shell", "cmd=configure terminal <cr>"}}
	b, _ := req.Marshal()
	got, err := ParseAcctRequest(b)
	if err != nil || !reflect.DeepEqual(req, got) {
		t.Fatalf("request mismatch: %+v %v", got, err)
	}
	for flags, want := range map[uint8]string{AcctFlagStart: "start", AcctFlagStop: "stop", AcctFlagWatchdog: "watchdog", AcctFlagWatchdog | AcctFlagStart: "watchdog"} {
		if name, ok := (&AcctRequest{Flags: flags}).RecordType(); !ok || name != want {
			t.Fatalf("flags %#x: got %q %v", flags, name, ok)
		}
	}
	for _, flags := range []uint8{0, AcctFlagStart | AcctFlagStop, AcctFlagStop | AcctFlagWatchdog} {
		if _, ok := (&AcctRequest{Flags: flags}).RecordType(); ok {
			t.Fatalf("flags %#x must be invalid", flags)
		}
	}

	reply := &AcctReply{Status: AcctStatusSuccess, ServerMsg: "", Data: []byte{}}
	b, _ = reply.Marshal()
	if !bytes.Equal(b, []byte{0, 0, 0, 0, 1}) {
		t.Fatalf("unexpected reply encoding % x", b)
	}
	if gotReply, err := ParseAcctReply(b); err != nil || gotReply.Status != AcctStatusSuccess {
		t.Fatalf("reply mismatch: %+v %v", gotReply, err)
	}
}

func TestArg(t *testing.T) {
	cases := map[string]Arg{
		"service=shell":       {Name: "service", Value: "shell"},
		"idletime*10":         {Name: "idletime", Value: "10", Optional: true},
		"cmd=":                {Name: "cmd"},
		"shell:roles*\"a=b\"": {Name: "shell:roles", Value: "\"a=b\"", Optional: true},
		"cmd-arg=a*b":         {Name: "cmd-arg", Value: "a*b"},
		"noseparator":         {Name: "noseparator"},
	}
	for raw, want := range cases {
		got := ParseArg(raw)
		if got != want {
			t.Errorf("%q: got %+v, want %+v", raw, got, want)
		}
		if raw != "noseparator" && got.String() != raw {
			t.Errorf("%q: re-encoded as %q", raw, got.String())
		}
	}
}
