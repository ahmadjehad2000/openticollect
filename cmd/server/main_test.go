package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArgValue(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-dir", `C:\otc`}, `C:\otc`},
		{[]string{"--dir", "/srv/otc"}, "/srv/otc"},
		{[]string{"-dir=/srv/otc"}, "/srv/otc"},
		{[]string{"-dir"}, ""},
		{nil, ""},
	} {
		if got := argValue(c.args, "-dir"); got != c.want {
			t.Errorf("argValue(%q) = %q, want %q", c.args, got, c.want)
		}
	}
}

func TestRotatingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "openticollect.log")
	r := newRotatingFile(path, 100, 2)
	line := strings.Repeat("x", 39) + "\n" // 40 bytes
	for i := 0; i < 10; i++ {
		if _, err := r.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	r.f.Close()
	for _, name := range []string{path, path + ".1", path + ".2"} {
		st, err := os.Stat(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if st.Size() > 100 {
			t.Errorf("%s is %d bytes, over the 100-byte limit", name, st.Size())
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Error("kept more than 2 old files")
	}
}
