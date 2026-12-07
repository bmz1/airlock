//go:build linux

package guest

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
)

// InstallLoopbackGuard installs kernel-level egress firewall rules blocking the unprivileged
// sandbox UID from connecting to airlockd's local data/hook TCP ports (e.g. 8080, 9000)
// on loopback or any local guest interface IP, without blocking external hosts on those ports.
// No-op when not running as uid=0.
func InstallLoopbackGuard(sandboxUser string, ports ...int) error {
	if os.Geteuid() != 0 || os.Getenv("AIRLOCK_DISABLE_NETGUARD") == "true" {
		return nil
	}
	uid, _, drop, err := lookupSandboxUIDGID(sandboxUser)
	if err != nil {
		return err
	}
	if !drop {
		return nil
	}

	validPorts := make([]int, 0, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 && !slices.Contains(validPorts, p) {
			validPorts = append(validPorts, p)
		}
	}
	if len(validPorts) == 0 {
		return nil
	}

	var errs []error
	if nftPath, err := exec.LookPath("nft"); err == nil {
		if err := installNFTGuard(nftPath, uid, validPorts); err == nil {
			return nil
		} else {
			errs = append(errs, err)
		}
	} else {
		errs = append(errs, fmt.Errorf("nft lookup: %w", err))
	}
	if iptPath, err := exec.LookPath("iptables"); err == nil {
		if err := installIPTablesGuard(iptPath, uid, validPorts); err == nil {
			return nil
		} else {
			errs = append(errs, err)
		}
	} else {
		errs = append(errs, fmt.Errorf("iptables lookup: %w", err))
	}
	return fmt.Errorf("failed to install uid=%d local port guard for ports %v: %w", uid, validPorts, errors.Join(errs...))
}

func installNFTGuard(nftPath string, uid uint32, ports []int) error {
	portStrs := make([]string, len(ports))
	for i, p := range ports {
		portStrs[i] = strconv.Itoa(p)
	}
	// `fib daddr type local` matches 127.0.0.1, ::1, and all guest-assigned interface IPs
	// while still permitting outbound connections to external servers on ports 8080/9000.
	script := fmt.Sprintf(`add table inet airlock_guard
add chain inet airlock_guard output { type filter hook output priority 0; policy accept; }
flush chain inet airlock_guard output
add rule inet airlock_guard output fib daddr type local meta skuid %d tcp dport { %s } drop
`, uid, strings.Join(portStrs, ", "))

	cmd := exec.Command(nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft guard: %w: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

func installIPTablesGuard(iptPath string, uid uint32, ports []int) error {
	uidStr := strconv.FormatUint(uint64(uid), 10)
	for _, p := range ports {
		portStr := strconv.Itoa(p)
		cmd := exec.Command(iptPath, "-I", "OUTPUT", "1", "-m", "addrtype", "--dst-type", "LOCAL", "-m", "owner", "--uid-owner", uidStr, "-p", "tcp", "--dport", portStr, "-j", "DROP")
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("iptables guard port %d: %w: %s", p, err, strings.TrimSpace(out.String()))
		}
	}
	// Fail closed if ip6tables cannot also guard [::1] and local IPv6 addresses.
	ip6tPath, err := exec.LookPath("ip6tables")
	if err != nil {
		return fmt.Errorf("ip6tables not found for IPv6 loopback guard: %w", err)
	}
	for _, p := range ports {
		portStr := strconv.Itoa(p)
		cmd := exec.Command(ip6tPath, "-I", "OUTPUT", "1", "-m", "addrtype", "--dst-type", "LOCAL", "-m", "owner", "--uid-owner", uidStr, "-p", "tcp", "--dport", portStr, "-j", "DROP")
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("ip6tables guard port %d: %w: %s", p, err, strings.TrimSpace(out.String()))
		}
	}
	return nil
}
