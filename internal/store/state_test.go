package store

import (
	"path/filepath"
	"testing"
)

func TestCollectorStatePersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	a, b := st.StateFor("telegram"), st.StateFor("darkweb")
	if _, ok := a.Get("cursor:x"); ok {
		t.Fatal("unexpected value")
	}
	if err := a.Set("cursor:x", "10"); err != nil {
		t.Fatal(err)
	}
	if err := a.Set("cursor:x", "42"); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Get("cursor:x"); ok {
		t.Fatal("state must be scoped per collector")
	}
	st.Close()

	st2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if v, _ := st2.StateFor("telegram").Get("cursor:x"); v != "42" {
		t.Fatalf("after reopen got %q", v)
	}
	if err := st2.StateFor("telegram").Delete("cursor:x"); err != nil {
		t.Fatal(err)
	}
	if _, ok := st2.StateFor("telegram").Get("cursor:x"); ok {
		t.Fatal("delete failed")
	}
}
