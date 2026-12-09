package translog

import (
	"errors"
	"strings"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
)

// hybridUserRec returns a validly signed hybrid user.rec (field 5) of u
// with generations 1 to gens.
func hybridUserRec(t testing.TB, u *tuser, gens uint32) []byte {
	t.Helper()
	root, err := u.root.HybridRootKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := root.Public()
	su := &store.User{ID: u.id, RootPub: pub.Ed25519, RootMLDSAPub: pub.MLDSA}
	for g := uint32(1); g <= gens; g++ {
		id, err := u.root.HybridIdentityKey(g)
		if err != nil {
			t.Fatal(err)
		}
		uw, err := u.root.UnwrapKey(g)
		if err != nil {
			t.Fatal(err)
		}
		uh, err := u.root.UnwrapKeyHybrid(g)
		if err != nil {
			t.Fatal(err)
		}
		c, err := keys.NewHybridGenerationCert(root, g, id.Public(), uw.PublicKey(), uh.PublicKey(), t0)
		if err != nil {
			t.Fatal(err)
		}
		su.Generations = append(su.Generations, c)
	}
	if err := su.SignHybrid(root); err != nil {
		t.Fatal(err)
	}
	b, err := su.Encode()
	if err != nil {
		t.Fatal(err)
	}
	// The record itself is valid: store accepts it.
	if _, err := store.DecodeUser(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// TestHybridUserNotAdmitted (task 59, PLAN 17 Vorgabe 4; task 60): since
// P3 store.DecodeUser reads a hybrid user.rec. Under a pin that is not
// hybrid (this environment) every user.rec with field 5 is an invalid
// entry by 3.5 rule 9 (task 60: ErrForm, an ErrOrder, class "order";
// task 59 refused it with ErrEntry until the log bound field 5): Append
// refuses it, an entry written past Append occupies no key, Lookup and
// CheckUser never return it. A user.rec without field 5 stays admitted.
func TestHybridUserNotAdmitted(t *testing.T) {
	e := newEnv(t, 1, 1)
	h := newUser(t)
	hyb := hybridUserRec(t, h, 1)
	hyb2 := hybridUserRec(t, h, 2)
	for name, err := range map[string]error{
		"Append":         func() error { _, err := e.op.Append(KindUser, hyb); return err }(),
		"AppendUser":     e.op.AppendUser(h.id, hyb),
		"Append, 2 gens": func() error { _, err := e.op.Append(KindUser, hyb2); return err }(),
	} {
		if !errors.Is(err, ErrForm) || !strings.Contains(err.Error(), "hybrid user under Ed25519 pin") {
			t.Fatalf("%s of a hybrid user.rec: %v", name, err)
		}
		if errClass(err) != "order" {
			t.Fatalf("%s: class %q", name, errClass(err))
		}
	}
	// A user without field 5 stays admitted, also with the same ID
	// after the refused hybrid entry (the key stays free).
	u := newUser(t)
	u.id = h.id
	e.mustAppend(KindUser, u.rec(t, 1))
	if err := e.op.CheckUser(u.id, u.rec(t, 1)); err != nil {
		t.Fatal(err)
	}
	other := newUser(t)
	e.mustAppend(KindUser, other.rec(t, 1))
	e.mustAppend(KindUser, other.rec(t, 2))

	// Written past Append: the replay records it as invalid.
	h2 := newUser(t)
	hraw := hybridUserRec(t, h2, 1)
	f := &files{root: e.st.Root}
	en, err := NewEntry(KindUser, hraw)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := en.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&fileLog{f: f}).write(e.tree(), en.Key, enc); err != nil {
		t.Fatal(err)
	}
	e.op = e.openOp()
	got := e.op.(*operatorLog).Invalid()
	if len(got) != 1 || got[0].Class != "order" {
		t.Fatalf("invalid entries %v", got)
	}
	if err := e.op.CheckUser(h2.id, hraw); err == nil {
		t.Fatal("CheckUser accepts a hybrid user.rec")
	}
	e.head()
	c, _ := e.client()
	if _, err := c.Refresh(e.now); err != nil {
		t.Fatal(err)
	}
	if inv := c.Invalid(); len(inv) != 1 || inv[0].Class != "order" {
		t.Fatalf("client invalid entries %v", inv)
	}
	if es, err := c.Lookup(KindUser, h2.id[:]); err != nil || len(es) != 0 {
		t.Fatalf("Lookup returns the hybrid user: %v %v", es, err)
	}
	if err := c.CheckUser(h2.id, hraw); err == nil {
		t.Fatal("client CheckUser accepts a hybrid user.rec")
	}
	if es, err := c.Lookup(KindUser, other.id[:]); err != nil || len(es) != 2 {
		t.Fatalf("Lookup of the Ed25519 user: %v %v", es, err)
	}
	if err := c.CheckUser(other.id, other.rec(t, 2)); err != nil {
		t.Fatal(err)
	}
}
