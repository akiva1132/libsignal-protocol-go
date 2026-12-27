package tests

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"go.mau.fi/libsignal/groups"
	"go.mau.fi/libsignal/groups/ratchet"
	"go.mau.fi/libsignal/groups/state/record"
	"go.mau.fi/libsignal/protocol"
	"go.mau.fi/libsignal/serialize"
	"go.mau.fi/libsignal/signalerror"
)

const keptKeys = 256

// storedSenderKeys keeps records as bytes, as a real store does.
type storedSenderKeys struct {
	serializer *serialize.Serializer
	data       map[string][]byte
}

func (s *storedSenderKeys) StoreSenderKey(_ context.Context, name *protocol.SenderKeyName, rec *record.SenderKey) error {
	s.data[name.GroupID()] = rec.Serialize()
	return nil
}

func (s *storedSenderKeys) LoadSenderKey(_ context.Context, name *protocol.SenderKeyName) (*record.SenderKey, error) {
	if b, ok := s.data[name.GroupID()]; ok {
		return record.NewSenderKeyFromBytes(b, s.serializer.SenderKeyRecord, s.serializer.SenderKeyState)
	}
	return record.NewSenderKey(s.serializer.SenderKeyRecord, s.serializer.SenderKeyState), nil
}

func (s *storedSenderKeys) states(t *testing.T, name *protocol.SenderKeyName) []*record.SenderKeyStateStructure {
	t.Helper()
	r, err := s.serializer.SenderKeyRecord.Deserialize(s.data[name.GroupID()])
	if err != nil {
		t.Fatal(err)
	}
	return r.SenderKeyStates
}

// groupPair is a sender and a receiver of one group, the receiver with a
// store that goes through bytes.
type groupPair struct {
	name     *protocol.SenderKeyName
	send     *groups.GroupCipher
	receive  *groups.GroupCipher
	received *storedSenderKeys
	sent     int
}

func newGroupPair(t *testing.T) *groupPair {
	t.Helper()
	ctx := context.Background()
	s := serialize.NewJSONSerializer()
	p := &groupPair{
		name:     protocol.NewSenderKeyName("group", protocol.NewSignalAddress("alice", 1)),
		received: &storedSenderKeys{serializer: s, data: map[string][]byte{}},
	}
	sent := &storedSenderKeys{serializer: s, data: map[string][]byte{}}
	alice := groups.NewGroupSessionBuilder(sent, s)
	bob := groups.NewGroupSessionBuilder(p.received, s)
	skdm, err := alice.Create(ctx, p.name)
	if err != nil {
		t.Fatal(err)
	}
	if err = bob.Process(ctx, p.name, skdm); err != nil {
		t.Fatal(err)
	}
	p.send = groups.NewGroupCipher(alice, p.name, sent)
	p.receive = groups.NewGroupCipher(bob, p.name, p.received)
	return p
}

// wire is a message as it is sent: each delivery parses it again, since
// checking a signature changes the bytes it is given.
type wire struct {
	iteration uint32
	bytes     []byte
}

// next encrypts the next message; its text is its number.
func (p *groupPair) next(t *testing.T) wire {
	t.Helper()
	m, err := p.send.Encrypt(context.Background(), []byte(fmt.Sprint(p.sent)))
	if err != nil {
		t.Fatal(err)
	}
	p.sent++
	skm := m.(*protocol.SenderKeyMessage)
	return wire{skm.Iteration(), skm.SignedSerialize()}
}

func (p *groupPair) deliver(m wire) ([]byte, error) {
	skm, err := protocol.NewSenderKeyMessageFromBytes(m.bytes, p.received.serializer.SenderKeyMessage)
	if err != nil {
		return nil, err
	}
	return p.receive.Decrypt(context.Background(), skm)
}

func (p *groupPair) decrypt(t *testing.T, m wire) {
	t.Helper()
	got, err := p.deliver(m)
	if err != nil {
		t.Fatalf("message %d: %v", m.iteration, err)
	}
	if string(got) != fmt.Sprint(m.iteration) {
		t.Fatalf("message %d decrypted to %q", m.iteration, got)
	}
}

// A receiver that skips most messages keeps a bounded record: what it skipped
// does not make the next messages dearer without end.
func TestSkippedMessagesDoNotPileUp(t *testing.T) {
	p := newGroupPair(t)
	size := 0
	for i := range 4500 {
		m := p.next(t)
		if i%10 == 9 {
			p.decrypt(t, m)
		}
		if i == 999 {
			size = len(p.received.data["group"])
		}
	}
	if n := len(p.received.states(t, p.name)[0].Keys); n != keptKeys {
		t.Fatalf("%d keys kept, want %d", n, keptKeys)
	}
	// Numbers grow a digit; nothing else may.
	if now := len(p.received.data["group"]); now > size+size/20 {
		t.Fatalf("the record grew from %d to %d bytes", size, now)
	}
}

// What the server redelivers after a disconnect, the latest messages of the
// group, still decrypts after newer ones did, once each.
func TestRedeliveredMessagesStillDecrypt(t *testing.T) {
	p := newGroupPair(t)
	var late []wire
	for range 1000 {
		late = append(late, p.next(t))
	}
	p.decrypt(t, p.next(t))
	latest := late[len(late)-keptKeys:]
	for _, m := range latest {
		p.decrypt(t, m)
	}
	for _, m := range []wire{latest[0], late[len(late)-keptKeys-1]} {
		if _, err := p.deliver(m); !errors.Is(err, signalerror.ErrOldCounter) {
			t.Fatalf("message %d: got %v, want ErrOldCounter", m.iteration, err)
		}
	}
	p.decrypt(t, p.next(t))
}

// A gap of up to 2000 messages is still crossed.
func TestLongGapIsCrossed(t *testing.T) {
	p := newGroupPair(t)
	for range 2000 {
		p.next(t)
	}
	p.decrypt(t, p.next(t))
}

// A record stored with 2000 keys keeps the latest, and works.
func TestRecordWithManyKeysIsTrimmed(t *testing.T) {
	p := newGroupPair(t)
	var late []wire
	for range 1990 {
		late = append(late, p.next(t))
	}
	last := p.next(t)

	// The record as the previous version leaves it after this message.
	s := p.received.serializer
	rec, err := s.SenderKeyRecord.Deserialize(p.received.data["group"])
	if err != nil {
		t.Fatal(err)
	}
	st := rec.SenderKeyStates[0]
	chain := ratchet.NewSenderChainKeyFromStruct(st.SenderChainKey)
	for range late {
		key, err := chain.SenderMessageKey()
		if err != nil {
			t.Fatal(err)
		}
		st.Keys = append(st.Keys, ratchet.NewStructFromSenderMessageKey(key))
		chain = chain.Next()
	}
	st.SenderChainKey = ratchet.NewStructFromSenderChainKey(chain)
	p.received.data["group"] = s.SenderKeyRecord.Serialize(rec)
	before := len(p.received.data["group"])

	p.decrypt(t, last)
	if n := len(p.received.states(t, p.name)[0].Keys); n != keptKeys {
		t.Fatalf("%d keys kept, want %d", n, keptKeys)
	}
	if now := len(p.received.data["group"]); now > before/5 {
		t.Fatalf("the record is %d bytes, was %d", now, before)
	}
	p.decrypt(t, late[len(late)-1])
	p.decrypt(t, late[len(late)-keptKeys/2])
}
