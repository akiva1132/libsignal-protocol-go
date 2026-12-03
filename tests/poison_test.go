package tests

import (
	"context"
	"errors"
	"testing"

	"go.mau.fi/libsignal/keys/prekey"
	"go.mau.fi/libsignal/protocol"
	"go.mau.fi/libsignal/serialize"
	"go.mau.fi/libsignal/session"
	"go.mau.fi/libsignal/signalerror"
	"go.mau.fi/libsignal/state/record"
)

// bytesSessionStore keeps sessions as bytes, like whatsmeow's sqlstore: a record
// is only what StoreSession wrote, never a live pointer.
type bytesSessionStore struct {
	m   map[string][]byte
	ser *serialize.Serializer
}

func (s *bytesSessionStore) LoadSession(_ context.Context, a *protocol.SignalAddress) (*record.Session, error) {
	b, ok := s.m[a.String()]
	if !ok {
		return record.NewSession(s.ser.Session, s.ser.State), nil
	}
	return record.NewSessionFromBytes(b, s.ser.Session, s.ser.State)
}
func (s *bytesSessionStore) GetSubDeviceSessions(context.Context, string) ([]uint32, error) {
	return nil, nil
}
func (s *bytesSessionStore) StoreSession(_ context.Context, a *protocol.SignalAddress, r *record.Session) error {
	s.m[a.String()] = r.Serialize()
	return nil
}
func (s *bytesSessionStore) ContainsSession(_ context.Context, a *protocol.SignalAddress) (bool, error) {
	_, ok := s.m[a.String()]
	return ok, nil
}
func (s *bytesSessionStore) DeleteSession(_ context.Context, a *protocol.SignalAddress) error {
	delete(s.m, a.String())
	return nil
}
func (s *bytesSessionStore) DeleteAllSessions(context.Context) error { return nil }

func bundleOf(u *user, i int) *prekey.Bundle {
	return prekey.NewBundle(u.registrationID, u.deviceID, u.preKeys[i].ID(), u.signedPreKey.ID(),
		u.preKeys[i].KeyPair().PublicKey(), u.signedPreKey.KeyPair().PublicKey(), u.signedPreKey.Signature(), u.identityKeyPair.PublicKey())
}

func cipherFor(u *user, remote *protocol.SignalAddress, st *bytesSessionStore, ser *serialize.Serializer) (*session.Builder, *session.Cipher) {
	b := session.NewBuilder(st, u.preKeyStore, u.signedPreKeyStore, u.identityStore, remote, ser)
	return b, session.NewCipher(b, remote)
}

func decryptAny(ctx context.Context, c *session.Cipher, m protocol.CiphertextMessage, ser *serialize.Serializer) ([]byte, error) {
	if m.Type() == protocol.PREKEY_TYPE {
		pk, err := protocol.NewPreKeySignalMessageFromBytes(m.Serialize(), ser.PreKeySignalMessage, ser.SignalMessage)
		if err != nil {
			return nil, err
		}
		return c.DecryptMessage(ctx, pk)
	}
	sm, err := protocol.NewSignalMessageFromBytes(m.Serialize(), ser.SignalMessage)
	if err != nil {
		return nil, err
	}
	return c.Decrypt(ctx, sm)
}

// The remote device D talks to our worker W. W rebuilds its session to D (as the
// retry repair does) while D is still sending on the old one. D's next message
// fails on W's new state and succeeds on the old one, and the failed attempt's
// ratchet step on the new state is stored with the record. When D later adopts
// W's new session, W can never decrypt D again.
func TestFailedAttemptPoisonsArchivedState(t *testing.T) {
	ctx := context.Background()
	ser := newSerializer()
	d := newUser("D", 6, ser)
	w := newUser("W", 1, ser)
	dStore := &bytesSessionStore{m: map[string][]byte{}, ser: ser}
	wStore := &bytesSessionStore{m: map[string][]byte{}, ser: ser}
	dB, dC := cipherFor(d, w.address, dStore, ser)
	wB, wC := cipherFor(w, d.address, wStore, ser)

	// 1. D opens a session to W, W decrypts it: W's state S1.
	if err := dB.ProcessBundle(ctx, bundleOf(w, 0)); err != nil {
		t.Fatal(err)
	}
	m1, _ := dC.Encrypt(ctx, []byte("m1"))
	if _, err := decryptAny(ctx, wC, m1, ser); err != nil {
		t.Fatal("m1", err)
	}

	// 2. W rebuilds its session to D from D's keys: state S2 is current, S1 archived.
	//    W sends b1 (a pkmsg from S2), still in flight.
	if err := wB.ProcessBundle(ctx, bundleOf(d, 1)); err != nil {
		t.Fatal(err)
	}
	b1, _ := wC.Encrypt(ctx, []byte("b1"))

	// 3. D, not having seen b1, sends m2 on S1. W tries S2 (fails), then S1 (ok).
	m2, _ := dC.Encrypt(ctx, []byte("m2"))
	if _, err := decryptAny(ctx, wC, m2, ser); err != nil {
		t.Fatal("m2", err)
	}

	// 4. D receives b1 and adopts S2. Every message from D is now on S2.
	if _, err := decryptAny(ctx, dC, b1, ser); err != nil {
		t.Fatal("b1", err)
	}
	for i := 0; i < 3; i++ {
		m, _ := dC.Encrypt(ctx, []byte("m3"))
		_, err := decryptAny(ctx, wC, m, ser)
		if err != nil {
			t.Errorf("message %d from D on the session D adopted: %v (no valid sessions: %v)", i+3, err, errors.Is(err, signalerror.ErrNoValidSessions))
		}
	}
}

// A message that no state can decrypt must leave the stored record exactly as
// it was: the attempts are made on copies.
func TestFailedAttemptLeavesRecordUntouched(t *testing.T) {
	ctx := context.Background()
	ser := newSerializer()
	d := newUser("D", 6, ser)
	w := newUser("W", 1, ser)
	stranger := newUser("X", 7, ser)
	dStore := &bytesSessionStore{m: map[string][]byte{}, ser: ser}
	wStore := &bytesSessionStore{m: map[string][]byte{}, ser: ser}
	xStore := &bytesSessionStore{m: map[string][]byte{}, ser: ser}
	dB, dC := cipherFor(d, w.address, dStore, ser)
	_, wC := cipherFor(w, d.address, wStore, ser)
	xB, xC := cipherFor(stranger, w.address, xStore, ser)

	if err := dB.ProcessBundle(ctx, bundleOf(w, 0)); err != nil {
		t.Fatal(err)
	}
	m1, _ := dC.Encrypt(ctx, []byte("m1"))
	if _, err := decryptAny(ctx, wC, m1, ser); err != nil {
		t.Fatal(err)
	}
	before := append([]byte(nil), wStore.m[d.address.String()]...)

	// A normal message from a session W never had, as if sent on a lost one.
	if err := xB.ProcessBundle(ctx, bundleOf(w, 2)); err != nil {
		t.Fatal(err)
	}
	x1, _ := xC.Encrypt(ctx, []byte("x1"))
	pk, _ := protocol.NewPreKeySignalMessageFromBytes(x1.Serialize(), ser.PreKeySignalMessage, ser.SignalMessage)
	if _, err := wC.Decrypt(ctx, pk.WhisperMessage()); !errors.Is(err, signalerror.ErrNoValidSessions) {
		t.Fatalf("expected no valid sessions, got %v", err)
	}
	if string(before) != string(wStore.m[d.address.String()]) {
		t.Fatal("a failed decryption changed the stored session")
	}
}

// Promoting an archived state moves it out of the archive instead of leaving a
// stale copy of it behind.
func TestPromotedStateIsNotDuplicated(t *testing.T) {
	ctx := context.Background()
	ser := newSerializer()
	d := newUser("D", 6, ser)
	w := newUser("W", 1, ser)
	dStore := &bytesSessionStore{m: map[string][]byte{}, ser: ser}
	wStore := &bytesSessionStore{m: map[string][]byte{}, ser: ser}
	dB, dC := cipherFor(d, w.address, dStore, ser)
	wB, wC := cipherFor(w, d.address, wStore, ser)

	if err := dB.ProcessBundle(ctx, bundleOf(w, 0)); err != nil {
		t.Fatal(err)
	}
	m1, _ := dC.Encrypt(ctx, []byte("m1"))
	if _, err := decryptAny(ctx, wC, m1, ser); err != nil {
		t.Fatal(err)
	}
	if err := wB.ProcessBundle(ctx, bundleOf(d, 1)); err != nil {
		t.Fatal(err)
	}
	m2, _ := dC.Encrypt(ctx, []byte("m2"))
	if _, err := decryptAny(ctx, wC, m2, ser); err != nil {
		t.Fatal(err)
	}
	rec, _ := wStore.LoadSession(ctx, d.address)
	seen := map[string]bool{string(rec.SessionState().SenderBaseKey()): true}
	for _, s := range rec.PreviousSessionStates() {
		k := string(s.SenderBaseKey())
		if seen[k] {
			t.Fatal("the promoted state is still in the archive")
		}
		seen[k] = true
	}
}
