package esf

import "testing"

func TestCommFromPath(t *testing.T) {
	cases := map[string]string{
		"/usr/bin/ls":                          "ls",
		"/Applications/A.app/Contents/MacOS/A": "A",
		"ls":                                   "ls",
		"":                                     "",
		"/trailing/":                           "",
	}
	for in, want := range cases {
		if got := commFromPath(in); got != want {
			t.Errorf("commFromPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCreatePath(t *testing.T) {
	cases := []struct {
		dir, name, want string
	}{
		{"/tmp", "a.txt", "/tmp/a.txt"},
		{"/tmp/", "a.txt", "/tmp/a.txt"},
		{"", "a.txt", "a.txt"},
		{"/tmp", "", "/tmp"},
	}
	for _, tc := range cases {
		if got := createPath(tc.dir, tc.name); got != tc.want {
			t.Errorf("createPath(%q, %q) = %q, want %q", tc.dir, tc.name, got, tc.want)
		}
	}
}
