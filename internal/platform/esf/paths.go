package esf

import "strings"

// commFromPath returns the final path element, the comm name of an executable.
func commFromPath(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		return path[i+1:]
	}
	return path
}

// createPath joins the directory of a file that does not exist yet with its
// requested name. A trailing slash on dir is not doubled.
func createPath(dir, name string) string {
	if name == "" {
		return dir
	}
	if dir == "" {
		return name
	}
	if strings.HasSuffix(dir, "/") {
		return dir + name
	}
	return dir + "/" + name
}
