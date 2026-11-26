//go:build !linux

package guest

// InstallLoopbackGuard is a no-op on non-Linux local development hosts.
func InstallLoopbackGuard(_ string, _ ...int) error {
	return nil
}
