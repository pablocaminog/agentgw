//go:build !unix

package cli

import "os"

func preserveGroup(path string, original os.FileInfo) error {
	return os.Chmod(path, original.Mode().Perm())
}
