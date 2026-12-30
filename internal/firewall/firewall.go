package firewall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"paqet/internal/irconfig"
)

const (
	// BackendNFT indicates the primary nftables backend.
	BackendNFT = "nft"
	// BackendIPTables indicates the iptables/ip6tables fallback backend.
	BackendIPTables = "iptables"

	maxIPTablesChainLen = 28
	maxJumpDeleteLoops  = 16
)

var (
	instanceSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	defaultManager = NewManager(ExecRunner{})
)

// CommandRunner abstracts firewall binary discovery and command execution so
// all apply/remove/verify logic can be unit-tested deterministically on any OS.
type CommandRunner interface {
	LookPath(name string) (string, error)
	Run(ctx context.Context, stdin string, name string, args ...string) (stdout string, stderr string, err error)
}

// ExecRunner executes real system firewall binaries using os/exec.
type ExecRunner struct{}

// LookPath finds a binary in PATH, falling back to /usr/sbin and /sbin for
// non-login shells and hardened systemd environments.
func (ExecRunner) LookPath(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/sbin", "/sbin"} {
		candidate := dir + "/" + name
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%s not found in PATH or /usr/sbin:/sbin", name)
}

// Run executes name with args and optional stdin, returning captured stdout and stderr.
func (r ExecRunner) Run(ctx context.Context, stdin string, name string, args ...string) (string, string, error) {
	binPath := name
	if !strings.Contains(name, "/") {
		if resolved, err := r.LookPath(name); err == nil {
			binPath = resolved
		}
	}
	cmd := exec.CommandContext(ctx, binPath, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

// Manager applies, removes, and verifies per-instance firewall rules using a CommandRunner
// and optional eBPF TCX egress attacher.
type Manager struct {
	runner    CommandRunner
	attachTCX TCXAttachFunc
}

// NewManager creates a Manager backed by runner (defaults to ExecRunner if nil)
// and the default pure-Go eBPF TCX egress attacher.
func NewManager(runner CommandRunner) *Manager {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Manager{
		runner:    runner,
		attachTCX: defaultAttachTCX,
	}
}

// TableName returns the isolated nftables inet table name for an instance:
// "paqet_ir_" + sanitizedSlug (lowercase, "-" replaced with "_").
func TableName(instance string) string {
	return "paqet_ir_" + sanitizeSlug(instance)
}

// ChainName returns the base iptables/ip6tables chain prefix for an instance:
// "PAQET_IR_" + strings.ToUpper(sanitizedSlug).
func ChainName(instance string) string {
	return "PAQET_IR_" + strings.ToUpper(sanitizeSlug(instance))
}

func sanitizeSlug(instance string) string {
	s := strings.ToLower(strings.TrimSpace(instance))
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_':
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

type iptChainNames struct {
	rawPre string
	rawOut string
	rst    string
}

func resolveIPTChains(instance string) iptChainNames {
	base := ChainName(instance)
	// Suffix "_RAW_PRE" is 8 chars; Linux xtables caps chain names at 28 chars.
	if len(base)+8 <= maxIPTablesChainLen {
		return iptChainNames{
			rawPre: base + "_RAW_PRE",
			rawOut: base + "_RAW_OUT",
			rst:    base + "_RST",
		}
	}
	// Deterministic 28-char bounded names preserving the PAQET_IR_ prefix for long slugs.
	sum := sha256.Sum256([]byte(base))
	tag := strings.ToUpper(hex.EncodeToString(sum[:2])) // 4 hex chars
	// "PAQET_IR_" (9) + trunc (10) + "_" (1) + tag (4) + "_PRE" (4) = 28
	slug := strings.ToUpper(sanitizeSlug(instance))
	if len(slug) > 10 {
		slug = slug[:10]
	}
	prefix := "PAQET_IR_" + slug + "_" + tag
	return iptChainNames{
		rawPre: prefix + "_PRE",
		rawOut: prefix + "_OUT",
		rst:    prefix + "_RST",
	}
}

type ruleSpec struct {
	instance  string
	role      string
	port      uint16
	tableName string
	chains    iptChainNames
	v4Peers   []string
	v6Peers   []string
}

func buildRuleSpec(cfg *irconfig.Config) (ruleSpec, error) {
	if cfg == nil {
		return ruleSpec{}, errors.New("firewall: config is nil")
	}
	inst := strings.TrimSpace(cfg.Instance)
	if !instanceSlugRe.MatchString(inst) {
		return ruleSpec{}, fmt.Errorf("firewall: invalid instance %q (must match ^[a-z0-9][a-z0-9_-]{0,31}$)", cfg.Instance)
	}
	if cfg.Role != irconfig.RoleKharej && cfg.Role != irconfig.RoleIran {
		return ruleSpec{}, fmt.Errorf("firewall: role must be %q or %q (got %q)", irconfig.RoleKharej, irconfig.RoleIran, cfg.Role)
	}
	if cfg.Network.TunnelPort == 0 {
		return ruleSpec{}, errors.New("firewall: network.tunnel_port must be in [1, 65535]")
	}

	mode := strings.TrimSpace(cfg.Network.Mode)
	var useV4, useV6 bool
	switch mode {
	case irconfig.ModeIPv4:
		useV4 = true
	case irconfig.ModeIPv6:
		useV6 = true
	case irconfig.ModeDual:
		useV4 = true
		useV6 = true
	case "":
		useV4 = strings.TrimSpace(cfg.Network.PeerIPv4) != ""
		useV6 = strings.TrimSpace(cfg.Network.PeerIPv6) != "" || strings.TrimSpace(cfg.Network.IPv6RotationCIDR) != ""
	default:
		return ruleSpec{}, fmt.Errorf("firewall: invalid network.mode %q", cfg.Network.Mode)
	}

	spec := ruleSpec{
		instance:  inst,
		role:      cfg.Role,
		port:      cfg.Network.TunnelPort,
		tableName: TableName(inst),
		chains:    resolveIPTChains(inst),
	}

	if useV4 {
		rawV4 := strings.TrimSpace(cfg.Network.PeerIPv4)
		if rawV4 == "" {
			return ruleSpec{}, fmt.Errorf("firewall: network.peer_ipv4 is required for mode %q", mode)
		}
		addr, err := netip.ParseAddr(rawV4)
		if err != nil || !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() {
			return ruleSpec{}, fmt.Errorf("firewall: invalid network.peer_ipv4 %q", cfg.Network.PeerIPv4)
		}
		spec.v4Peers = []string{addr.String()}
	}

	if useV6 {
		var peerAddr netip.Addr
		hasPeer6 := strings.TrimSpace(cfg.Network.PeerIPv6) != ""
		if hasPeer6 {
			addr, err := netip.ParseAddr(strings.TrimSpace(cfg.Network.PeerIPv6))
			if err != nil || !addr.Is6() || addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() {
				return ruleSpec{}, fmt.Errorf("firewall: invalid network.peer_ipv6 %q", cfg.Network.PeerIPv6)
			}
			peerAddr = addr
		}

		var cidr netip.Prefix
		hasCIDR := strings.TrimSpace(cfg.Network.IPv6RotationCIDR) != ""
		if hasCIDR {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(cfg.Network.IPv6RotationCIDR))
			if err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() || pfx.Bits() < 64 || pfx.Bits() > 128 ||
				pfx.Addr().IsLoopback() || pfx.Addr().IsMulticast() || pfx.Addr().IsLinkLocalUnicast() || pfx.Addr().IsUnspecified() {
				return ruleSpec{}, fmt.Errorf("firewall: invalid network.ipv6_rotation_cidr %q", cfg.Network.IPv6RotationCIDR)
			}
			cidr = pfx.Masked()
		}

		if !hasPeer6 && !hasCIDR {
			return ruleSpec{}, fmt.Errorf("firewall: network.peer_ipv6 or network.ipv6_rotation_cidr is required for mode %q", mode)
		}

		// Avoid redundant single-IP rules when peer_ipv6 is already covered by ipv6_rotation_cidr.
		if hasPeer6 && (!hasCIDR || !cidr.Contains(peerAddr)) {
			spec.v6Peers = append(spec.v6Peers, peerAddr.String())
		}
		if hasCIDR {
			spec.v6Peers = append(spec.v6Peers, cidr.String())
		}
	}

	if len(spec.v4Peers) == 0 && len(spec.v6Peers) == 0 {
		return ruleSpec{}, errors.New("firewall: at least one peer IPv4, peer IPv6, or IPv6 rotation CIDR is required")
	}

	return spec, nil
}

// RenderRules renders an atomic, idempotent, table-scoped nftables ruleset
// suitable for piping to `nft -f -`. It never emits `flush ruleset` and never
// pins interface names (split-NIC safe).
func RenderRules(cfg *irconfig.Config) (string, error) {
	spec, err := buildRuleSpec(cfg)
	if err != nil {
		return "", err
	}

	inPortDir := "dport"
	outPortDir := "sport"
	if spec.role == irconfig.RoleIran {
		inPortDir = "sport"
		outPortDir = "dport"
	}

	portStr := strconv.FormatUint(uint64(spec.port), 10)
	var b strings.Builder

	// Atomic, idempotent table creation + table-scoped flush (NEVER flush ruleset).
	fmt.Fprintf(&b, "table inet %s {}\n", spec.tableName)
	fmt.Fprintf(&b, "flush table inet %s\n\n", spec.tableName)
	fmt.Fprintf(&b, "table inet %s {\n", spec.tableName)

	// 1. Prerouting NOTRACK
	b.WriteString("\tchain prerouting {\n")
	b.WriteString("\t\ttype filter hook prerouting priority raw - 10; policy accept;\n")
	for _, peer := range spec.v4Peers {
		fmt.Fprintf(&b, "\t\tip saddr %s tcp %s %s notrack\n", peer, inPortDir, portStr)
	}
	for _, peer := range spec.v6Peers {
		fmt.Fprintf(&b, "\t\tip6 saddr %s tcp %s %s notrack\n", peer, inPortDir, portStr)
	}
	b.WriteString("\t}\n\n")

	// 2. Output NOTRACK
	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype filter hook output priority raw - 10; policy accept;\n")
	for _, peer := range spec.v4Peers {
		fmt.Fprintf(&b, "\t\tip daddr %s tcp %s %s notrack\n", peer, outPortDir, portStr)
	}
	for _, peer := range spec.v6Peers {
		fmt.Fprintf(&b, "\t\tip6 daddr %s tcp %s %s notrack\n", peer, outPortDir, portStr)
	}
	b.WriteString("\t}\n\n")

	// 3. Output RST DROP (kernel-generated RST / RST+ACK suppression)
	b.WriteString("\tchain rst_drop {\n")
	b.WriteString("\t\ttype filter hook output priority filter - 10; policy accept;\n")
	for _, peer := range spec.v4Peers {
		fmt.Fprintf(&b, "\t\tip daddr %s tcp %s %s tcp flags & (rst) == rst drop\n", peer, outPortDir, portStr)
	}
	for _, peer := range spec.v6Peers {
		fmt.Fprintf(&b, "\t\tip6 daddr %s tcp %s %s tcp flags & (rst) == rst drop\n", peer, outPortDir, portStr)
	}
	b.WriteString("\t}\n")
	b.WriteString("}\n")

	return b.String(), nil
}

// RenderIPTables renders idempotent iptables (IPv4) and ip6tables (IPv6) command
// sequences scoped strictly to dedicated per-instance chains. It never emits
// global flush commands or interface-pinned rules.
func RenderIPTables(cfg *irconfig.Config) (v4Cmds [][]string, v6Cmds [][]string, err error) {
	spec, err := buildRuleSpec(cfg)
	if err != nil {
		return nil, nil, err
	}

	if len(spec.v4Peers) > 0 {
		v4Cmds = renderIPTCommandsForFamily("iptables", spec, spec.v4Peers)
	}
	if len(spec.v6Peers) > 0 {
		v6Cmds = renderIPTCommandsForFamily("ip6tables", spec, spec.v6Peers)
	}
	return v4Cmds, v6Cmds, nil
}

func renderIPTCommandsForFamily(bin string, spec ruleSpec, peers []string) [][]string {
	inPortFlag := "--dport"
	outPortFlag := "--sport"
	if spec.role == irconfig.RoleIran {
		inPortFlag = "--sport"
		outPortFlag = "--dport"
	}
	portStr := strconv.FormatUint(uint64(spec.port), 10)

	var cmds [][]string

	// raw PREROUTING -> custom pre chain (NOTRACK)
	cmds = append(cmds,
		[]string{bin, "-w", "-t", "raw", "-N", spec.chains.rawPre},
		[]string{bin, "-w", "-t", "raw", "-F", spec.chains.rawPre},
	)
	for _, peer := range peers {
		cmds = append(cmds, []string{
			bin, "-w", "-t", "raw", "-A", spec.chains.rawPre,
			"-s", peer, "-p", "tcp", inPortFlag, portStr, "-j", "CT", "--notrack",
		})
	}
	cmds = append(cmds, []string{bin, "-w", "-t", "raw", "-I", "PREROUTING", "1", "-j", spec.chains.rawPre})

	// raw OUTPUT -> custom out chain (NOTRACK)
	cmds = append(cmds,
		[]string{bin, "-w", "-t", "raw", "-N", spec.chains.rawOut},
		[]string{bin, "-w", "-t", "raw", "-F", spec.chains.rawOut},
	)
	for _, peer := range peers {
		cmds = append(cmds, []string{
			bin, "-w", "-t", "raw", "-A", spec.chains.rawOut,
			"-d", peer, "-p", "tcp", outPortFlag, portStr, "-j", "CT", "--notrack",
		})
	}
	cmds = append(cmds, []string{bin, "-w", "-t", "raw", "-I", "OUTPUT", "1", "-j", spec.chains.rawOut})

	// filter OUTPUT -> custom rst chain (RST DROP)
	cmds = append(cmds,
		[]string{bin, "-w", "-t", "filter", "-N", spec.chains.rst},
		[]string{bin, "-w", "-t", "filter", "-F", spec.chains.rst},
	)
	for _, peer := range peers {
		cmds = append(cmds, []string{
			bin, "-w", "-t", "filter", "-A", spec.chains.rst,
			"-d", peer, "-p", "tcp", outPortFlag, portStr, "--tcp-flags", "RST", "RST", "-j", "DROP",
		})
	}
	cmds = append(cmds, []string{bin, "-w", "-t", "filter", "-I", "OUTPUT", "1", "-j", spec.chains.rst})

	return cmds
}

// DetectBackend selects BackendNFT if nft is available, otherwise BackendIPTables
// if iptables/ip6tables is available.
func DetectBackend() (string, error) {
	return defaultManager.DetectBackend(true, true)
}

// DetectBackend selects the active firewall backend for the required address families.
func (m *Manager) DetectBackend(needV4, needV6 bool) (string, error) {
	if _, err := m.runner.LookPath("nft"); err == nil {
		return BackendNFT, nil
	}
	v4OK := !needV4
	if needV4 {
		if _, err := m.runner.LookPath("iptables"); err == nil {
			v4OK = true
		}
	}
	v6OK := !needV6
	if needV6 {
		if _, err := m.runner.LookPath("ip6tables"); err == nil {
			v6OK = true
		}
	}
	if v4OK && v6OK {
		return BackendIPTables, nil
	}
	return "", errors.New("firewall: neither nft nor required iptables/ip6tables binaries found")
}

// Apply atomically applies per-instance firewall rules, preferring nftables and
// falling back to iptables/ip6tables when nft is unavailable.
func Apply(ctx context.Context, cfg *irconfig.Config) error {
	return defaultManager.Apply(ctx, cfg)
}

// Apply applies per-instance firewall rules using the manager's runner.
func (m *Manager) Apply(ctx context.Context, cfg *irconfig.Config) error {
	spec, err := buildRuleSpec(cfg)
	if err != nil {
		return err
	}

	backend, err := m.DetectBackend(len(spec.v4Peers) > 0, len(spec.v6Peers) > 0)
	if err != nil {
		return err
	}

	switch backend {
	case BackendNFT:
		ruleset, err := RenderRules(cfg)
		if err != nil {
			return err
		}
		if _, stderr, err := m.runner.Run(ctx, ruleset, "nft", "-f", "-"); err != nil {
			return fmt.Errorf("firewall: nft apply failed: %w (%s)", err, strings.TrimSpace(stderr))
		}
		return nil

	case BackendIPTables:
		v4Cmds, v6Cmds, err := RenderIPTables(cfg)
		if err != nil {
			return err
		}
		if err := m.applyIPTSequence(ctx, v4Cmds); err != nil {
			return err
		}
		if err := m.applyIPTSequence(ctx, v6Cmds); err != nil {
			return err
		}
		return nil

	default:
		return fmt.Errorf("firewall: unsupported backend %q", backend)
	}
}

func (m *Manager) applyIPTSequence(ctx context.Context, cmds [][]string) error {
	for _, cmd := range cmds {
		if len(cmd) < 2 {
			continue
		}
		bin := cmd[0]
		args := cmd[1:]

		// Idempotent jump insertion: check with -C before running -I.
		if table, builtin, target, ok := parseJumpInsert(args); ok {
			_, checkErrOut, checkErr := m.runner.Run(ctx, "", bin, "-w", "-t", table, "-C", builtin, "-j", target)
			if checkErr == nil {
				continue // Jump already present; avoid duplicates.
			}
			if !isNotFoundErr(checkErrOut) && !isNotFoundErr(checkErr.Error()) {
				return fmt.Errorf("firewall: %s check jump %s/%s -> %s failed: %w (%s)",
					bin, table, builtin, target, checkErr, strings.TrimSpace(checkErrOut))
			}
		}

		_, stderr, err := m.runner.Run(ctx, "", bin, args...)
		if err != nil {
			// Idempotent chain creation: ignore "Chain already exists" on -N.
			if isChainCreate(args) && (isAlreadyExistsErr(stderr) || isAlreadyExistsErr(err.Error())) {
				continue
			}
			return fmt.Errorf("firewall: %s %s failed: %w (%s)",
				bin, strings.Join(args, " "), err, strings.TrimSpace(stderr))
		}
	}
	return nil
}

// Remove deletes ONLY the per-instance nftables table (or iptables/ip6tables
// chains and jumps). It is completely idempotent if already absent and never
// flushes global rulesets.
func Remove(ctx context.Context, cfg *irconfig.Config) error {
	return defaultManager.Remove(ctx, cfg)
}

// Remove removes per-instance firewall rules using the manager's runner.
func (m *Manager) Remove(ctx context.Context, cfg *irconfig.Config) error {
	spec, err := buildRuleSpec(cfg)
	if err != nil {
		return err
	}

	backend, err := m.DetectBackend(len(spec.v4Peers) > 0, len(spec.v6Peers) > 0)
	if err != nil {
		return err
	}

	switch backend {
	case BackendNFT:
		_, stderr, err := m.runner.Run(ctx, "", "nft", "list", "table", "inet", spec.tableName)
		if err != nil {
			if isNotFoundErr(stderr) || isNotFoundErr(err.Error()) {
				return nil
			}
			return fmt.Errorf("firewall: nft check table %s failed: %w (%s)", spec.tableName, err, strings.TrimSpace(stderr))
		}
		_, stderr, err = m.runner.Run(ctx, "", "nft", "delete", "table", "inet", spec.tableName)
		if err != nil {
			if isNotFoundErr(stderr) || isNotFoundErr(err.Error()) {
				return nil
			}
			return fmt.Errorf("firewall: nft delete table %s failed: %w (%s)", spec.tableName, err, strings.TrimSpace(stderr))
		}
		return nil

	case BackendIPTables:
		if len(spec.v4Peers) > 0 {
			if err := m.removeIPTFamily(ctx, "iptables", spec.chains); err != nil {
				return err
			}
		}
		if len(spec.v6Peers) > 0 {
			if err := m.removeIPTFamily(ctx, "ip6tables", spec.chains); err != nil {
				return err
			}
		}
		return nil

	default:
		return fmt.Errorf("firewall: unsupported backend %q", backend)
	}
}

type iptHookTarget struct {
	table   string
	builtin string
	chain   string
}

func (c iptChainNames) hooks() []iptHookTarget {
	return []iptHookTarget{
		{table: "raw", builtin: "PREROUTING", chain: c.rawPre},
		{table: "raw", builtin: "OUTPUT", chain: c.rawOut},
		{table: "filter", builtin: "OUTPUT", chain: c.rst},
	}
}

func (m *Manager) removeIPTFamily(ctx context.Context, bin string, chains iptChainNames) error {
	for _, h := range chains.hooks() {
		// Remove all jump references from the built-in chain before deleting our custom chain.
		for i := 0; i < maxJumpDeleteLoops; i++ {
			_, stderr, err := m.runner.Run(ctx, "", bin, "-w", "-t", h.table, "-C", h.builtin, "-j", h.chain)
			if err != nil {
				if isNotFoundErr(stderr) || isNotFoundErr(err.Error()) {
					break
				}
				return fmt.Errorf("firewall: %s check jump %s/%s -> %s failed: %w (%s)",
					bin, h.table, h.builtin, h.chain, err, strings.TrimSpace(stderr))
			}
			_, stderr, err = m.runner.Run(ctx, "", bin, "-w", "-t", h.table, "-D", h.builtin, "-j", h.chain)
			if err != nil {
				if isNotFoundErr(stderr) || isNotFoundErr(err.Error()) {
					break
				}
				return fmt.Errorf("firewall: %s delete jump %s/%s -> %s failed: %w (%s)",
					bin, h.table, h.builtin, h.chain, err, strings.TrimSpace(stderr))
			}
		}

		// Flush ONLY the dedicated custom chain (never global -F) and delete it if present.
		_, stderr, err := m.runner.Run(ctx, "", bin, "-w", "-t", h.table, "-F", h.chain)
		if err != nil {
			if isNotFoundErr(stderr) || isNotFoundErr(err.Error()) {
				continue
			}
			return fmt.Errorf("firewall: %s flush chain %s/%s failed: %w (%s)",
				bin, h.table, h.chain, err, strings.TrimSpace(stderr))
		}
		_, stderr, err = m.runner.Run(ctx, "", bin, "-w", "-t", h.table, "-X", h.chain)
		if err != nil {
			if isNotFoundErr(stderr) || isNotFoundErr(err.Error()) {
				continue
			}
			return fmt.Errorf("firewall: %s delete chain %s/%s failed: %w (%s)",
				bin, h.table, h.chain, err, strings.TrimSpace(stderr))
		}
	}
	return nil
}

// VerifyApplied checks whether the per-instance firewall table/chains and rules
// are currently loaded in the live host firewall.
func VerifyApplied(ctx context.Context, cfg *irconfig.Config) (applied bool, detail string, err error) {
	return defaultManager.VerifyApplied(ctx, cfg)
}

// VerifyApplied checks live firewall presence using the manager's runner.
func (m *Manager) VerifyApplied(ctx context.Context, cfg *irconfig.Config) (bool, string, error) {
	spec, err := buildRuleSpec(cfg)
	if err != nil {
		return false, "", err
	}

	backend, err := m.DetectBackend(len(spec.v4Peers) > 0, len(spec.v6Peers) > 0)
	if err != nil {
		return false, "", err
	}

	switch backend {
	case BackendNFT:
		stdout, stderr, err := m.runner.Run(ctx, "", "nft", "list", "table", "inet", spec.tableName)
		if err != nil {
			if isNotFoundErr(stderr) || isNotFoundErr(err.Error()) {
				return false, fmt.Sprintf("nftables table inet %s is not present", spec.tableName), nil
			}
			return false, "", fmt.Errorf("firewall: nft list table %s failed: %w (%s)", spec.tableName, err, strings.TrimSpace(stderr))
		}

		missing := verifyNFTOutput(stdout, spec)
		if len(missing) > 0 {
			return false, fmt.Sprintf("nftables table inet %s is incomplete (missing: %s)", spec.tableName, strings.Join(missing, ", ")), nil
		}
		return true, fmt.Sprintf("nftables table inet %s active (port %d)", spec.tableName, spec.port), nil

	case BackendIPTables:
		var checked []string
		if len(spec.v4Peers) > 0 {
			ok, reason, err := m.verifyIPTFamily(ctx, "iptables", spec, spec.v4Peers)
			if err != nil {
				return false, "", err
			}
			if !ok {
				return false, reason, nil
			}
			checked = append(checked, "iptables")
		}
		if len(spec.v6Peers) > 0 {
			ok, reason, err := m.verifyIPTFamily(ctx, "ip6tables", spec, spec.v6Peers)
			if err != nil {
				return false, "", err
			}
			if !ok {
				return false, reason, nil
			}
			checked = append(checked, "ip6tables")
		}
		return true, fmt.Sprintf("%s chains %s active (port %d)", strings.Join(checked, "+"), ChainName(spec.instance), spec.port), nil

	default:
		return false, "", fmt.Errorf("firewall: unsupported backend %q", backend)
	}
}

func verifyNFTOutput(stdout string, spec ruleSpec) []string {
	var missing []string
	portStr := strconv.FormatUint(uint64(spec.port), 10)
	for _, token := range []string{"chain prerouting", "chain output", "chain rst_drop", "notrack", "rst", "drop", portStr} {
		if !strings.Contains(stdout, token) {
			missing = append(missing, token)
		}
	}
	for _, peer := range spec.v4Peers {
		if !strings.Contains(stdout, peer) {
			missing = append(missing, peer)
		}
	}
	for _, peer := range spec.v6Peers {
		if !strings.Contains(stdout, peer) {
			missing = append(missing, peer)
		}
	}
	return missing
}

func (m *Manager) verifyIPTFamily(ctx context.Context, bin string, spec ruleSpec, peers []string) (bool, string, error) {
	portStr := strconv.FormatUint(uint64(spec.port), 10)
	for _, h := range spec.chains.hooks() {
		_, stderr, err := m.runner.Run(ctx, "", bin, "-w", "-t", h.table, "-C", h.builtin, "-j", h.chain)
		if err != nil {
			if isNotFoundErr(stderr) || isNotFoundErr(err.Error()) {
				return false, fmt.Sprintf("%s %s/%s jump to %s is not present", bin, h.table, h.builtin, h.chain), nil
			}
			return false, "", fmt.Errorf("firewall: %s check jump %s/%s -> %s failed: %w (%s)",
				bin, h.table, h.builtin, h.chain, err, strings.TrimSpace(stderr))
		}
		stdout, stderr, err := m.runner.Run(ctx, "", bin, "-w", "-t", h.table, "-S", h.chain)
		if err != nil {
			if isNotFoundErr(stderr) || isNotFoundErr(err.Error()) {
				return false, fmt.Sprintf("%s %s chain %s is not present", bin, h.table, h.chain), nil
			}
			return false, "", fmt.Errorf("firewall: %s list chain %s/%s failed: %w (%s)",
				bin, h.table, h.chain, err, strings.TrimSpace(stderr))
		}
		if !strings.Contains(stdout, "-A "+h.chain) || !strings.Contains(stdout, portStr) {
			return false, fmt.Sprintf("%s %s chain %s is missing expected rules for port %s", bin, h.table, h.chain, portStr), nil
		}
		for _, peer := range peers {
			if !strings.Contains(stdout, peer) {
				return false, fmt.Sprintf("%s %s chain %s is missing rule for peer %s", bin, h.table, h.chain, peer), nil
			}
		}
	}
	return true, "", nil
}

func parseJumpInsert(args []string) (table, builtin, target string, ok bool) {
	// Matches: -w -t <table> -I <builtin> 1 -j <target>
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-t":
			if i+1 < len(args) {
				table = args[i+1]
				i++
			}
		case "-I":
			if i+1 < len(args) {
				builtin = args[i+1]
				i++
			}
		case "-j":
			if i+1 < len(args) {
				target = args[i+1]
				i++
			}
		}
	}
	if table != "" && builtin != "" && target != "" {
		return table, builtin, target, true
	}
	return "", "", "", false
}

func isChainCreate(args []string) bool {
	for _, a := range args {
		if a == "-N" {
			return true
		}
	}
	return false
}

func isAlreadyExistsErr(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "chain already exists") || strings.Contains(lower, "file exists")
}

func isNotFoundErr(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "no chain/target/match by that name") ||
		strings.Contains(lower, "bad rule") ||
		strings.Contains(lower, "no such chain") ||
		strings.Contains(lower, "matching rule exist")
}
