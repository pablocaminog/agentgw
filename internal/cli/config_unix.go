//go:build unix

package cli

import (
	"errors"
	"os"
	"syscall"
)

// A root-owned 0640 systemd configuration must remain readable by the service
// group after an atomic replacement. Never copy group write or world access.
func preserveGroup(path string, original os.FileInfo) error {
	stat := original.Sys().(*syscall.Stat_t)
	if os.Geteuid() != int(stat.Uid) || os.Chown(path, -1, int(stat.Gid)) != nil || os.Chmod(path, 0640) != nil {
		return errors.New("cannot preserve configuration access; run as the file owner with the original group")
	}
	return nil
}
