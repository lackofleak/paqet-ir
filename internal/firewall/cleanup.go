package firewall

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var (
	paqetNFTTableRe = regexp.MustCompile(`^paqet_ir_[a-z0-9_]+$`)
	paqetIPTChainRe = regexp.MustCompile(`^PAQET_IR_[A-Z0-9_-]+$`)
)

func isPaqetNFTTable(name string) bool {
	return paqetNFTTableRe.MatchString(name)
}

func isPaqetIPTChain(name string) bool {
	return paqetIPTChainRe.MatchString(name)
}

func isTableUnavailableErr(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "can't initialize iptables table") ||
		strings.Contains(lower, "can't initialize ip6tables table") ||
		strings.Contains(lower, "table does not exist")
}

// ListPaqetRules inspects live nftables, iptables, and ip6tables state and
// returns every paqet-ir firewall artifact (inet paqet_ir_* tables and
// PAQET_IR_* chains/jumps) without mutating any rules.
func ListPaqetRules(ctx context.Context) ([]string, error) {
	return defaultManager.ListPaqetRules(ctx)
}

// ListPaqetRules inspects nftables, iptables, and ip6tables via the manager's
// CommandRunner and returns all discovered paqet-ir artifacts. It succeeds
// cleanly (nil, nil) when no firewall binaries or matching artifacts exist.
func (m *Manager) ListPaqetRules(ctx context.Context) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	var (
		artifacts []string
		errs      []error
	)

	if _, err := m.runner.LookPath("nft"); err == nil {
		tables, err := m.listPaqetNFTTables(ctx)
		if err != nil {
			errs = append(errs, err)
		} else {
			for _, tbl := range tables {
				artifacts = append(artifacts, fmt.Sprintf("nft: table inet %s", tbl))
			}
		}
	}

	for _, fam := range []struct {
		bin     string
		saveBin string
	}{
		{bin: "iptables", saveBin: "iptables-save"},
		{bin: "ip6tables", saveBin: "ip6tables-save"},
	} {
		if _, err := m.runner.LookPath(fam.bin); err != nil {
			continue
		}
		findings, err := m.listPaqetIPTFamily(ctx, fam.bin, fam.saveBin)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		artifacts = append(artifacts, formatIPTFindings(fam.bin, findings)...)
	}

	return artifacts, errors.Join(errs...)
}

// RemoveAllPaqetRules performs an orphan-safe, surgical cleanup of all paqet-ir
// firewall artifacts using the default Manager. It NEVER runs global flushes
// (`nft flush ruleset`, `iptables -F`, etc.) and NEVER touches non-paqet tables
// or chains.
func RemoveAllPaqetRules(ctx context.Context) ([]string, error) {
	return defaultManager.RemoveAllPaqetRules(ctx)
}

// RemoveAllPaqetRules lists nftables tables (`nft list tables`) and deletes
// ONLY `inet paqet_ir_*` tables by exact name, then inspects iptables and
// ip6tables (`iptables-save` / `-S`) and removes ONLY jump rules targeting
// `PAQET_IR_*` chains followed by flushing and deleting ONLY those `PAQET_IR_*`
// chains. Succeeds cleanly as a no-op if neither backend has matching artifacts.
func (m *Manager) RemoveAllPaqetRules(ctx context.Context) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	var (
		removed []string
		errs    []error
	)

	// 1. nftables: list tables and delete ONLY `inet paqet_ir_*` tables.
	if _, err := m.runner.LookPath("nft"); err == nil {
		tables, err := m.listPaqetNFTTables(ctx)
		if err != nil {
			errs = append(errs, err)
		} else {
			for _, tbl := range tables {
				if !isPaqetNFTTable(tbl) {
					continue
				}
				_, stderr, delErr := m.runner.Run(ctx, "", "nft", "delete", "table", "inet", tbl)
				if delErr != nil {
					if isNotFoundErr(stderr) || isNotFoundErr(delErr.Error()) {
						continue
					}
					errs = append(errs, fmt.Errorf("firewall: nft delete table inet %s failed: %w (%s)", tbl, delErr, strings.TrimSpace(stderr)))
					continue
				}
				removed = append(removed, fmt.Sprintf("nft: table inet %s", tbl))
			}
		}
	}

	// 2. iptables & ip6tables: remove ONLY jumps to PAQET_IR_* chains, then flush & delete ONLY PAQET_IR_* chains.
	for _, fam := range []struct {
		bin     string
		saveBin string
	}{
		{bin: "iptables", saveBin: "iptables-save"},
		{bin: "ip6tables", saveBin: "ip6tables-save"},
	} {
		if _, err := m.runner.LookPath(fam.bin); err != nil {
			continue
		}
		famRemoved, err := m.removeAllPaqetIPTFamily(ctx, fam.bin, fam.saveBin)
		removed = append(removed, famRemoved...)
		if err != nil {
			errs = append(errs, err)
		}
	}

	return removed, errors.Join(errs...)
}

func (m *Manager) listPaqetNFTTables(ctx context.Context) ([]string, error) {
	stdout, stderr, err := m.runner.Run(ctx, "", "nft", "list", "tables")
	if err != nil {
		if isNotFoundErr(stderr) || isNotFoundErr(err.Error()) {
			return nil, nil
		}
		return nil, fmt.Errorf("firewall: nft list tables failed: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return parsePaqetNFTTables(stdout), nil
}

func parsePaqetNFTTables(stdout string) []string {
	seen := make(map[string]struct{})
	var tables []string
	for _, line := range strings.Split(stdout, "\n") {
		fields := strings.Fields(line)
		// Match ONLY exact `table inet paqet_ir_*` entries.
		if len(fields) == 3 && fields[0] == "table" && fields[1] == "inet" && isPaqetNFTTable(fields[2]) {
			if _, ok := seen[fields[2]]; !ok {
				seen[fields[2]] = struct{}{}
				tables = append(tables, fields[2])
			}
		}
	}
	sort.Strings(tables)
	return tables
}

type iptJumpRule struct {
	table      string
	source     string
	target     string
	deleteArgs []string // arguments following `-w -t <table> -D`
}

type iptTableFindings struct {
	table  string
	chains []string
	jumps  []iptJumpRule
}

func (m *Manager) listPaqetIPTFamily(ctx context.Context, bin, saveBin string) ([]iptTableFindings, error) {
	if _, err := m.runner.LookPath(saveBin); err == nil {
		stdout, stderr, runErr := m.runner.Run(ctx, "", saveBin)
		if runErr != nil {
			if isNotFoundErr(stderr) || isNotFoundErr(runErr.Error()) || isTableUnavailableErr(stderr) {
				return nil, nil
			}
			return nil, fmt.Errorf("firewall: %s failed: %w (%s)", saveBin, runErr, strings.TrimSpace(stderr))
		}
		return parseIPTablesSaveOutput(stdout), nil
	}

	// Fallback to per-table `-S` inspection when iptables-save/ip6tables-save is unavailable.
	var findings []iptTableFindings
	for _, table := range []string{"raw", "filter"} {
		stdout, stderr, runErr := m.runner.Run(ctx, "", bin, "-w", "-t", table, "-S")
		if runErr != nil {
			if isNotFoundErr(stderr) || isNotFoundErr(runErr.Error()) || isTableUnavailableErr(stderr) || isTableUnavailableErr(runErr.Error()) {
				continue
			}
			return nil, fmt.Errorf("firewall: %s -w -t %s -S failed: %w (%s)", bin, table, runErr, strings.TrimSpace(stderr))
		}
		tf := parseIPTablesSOutput(table, stdout)
		if len(tf.chains) > 0 || len(tf.jumps) > 0 {
			findings = append(findings, tf)
		}
	}
	return findings, nil
}

func (m *Manager) removeAllPaqetIPTFamily(ctx context.Context, bin, saveBin string) ([]string, error) {
	findings, err := m.listPaqetIPTFamily(ctx, bin, saveBin)
	if err != nil {
		return nil, err
	}

	var (
		removed []string
		errs    []error
	)

	for _, f := range findings {
		chainSet := make(map[string]struct{}, len(f.chains))
		for _, c := range f.chains {
			chainSet[c] = struct{}{}
		}

		// Step 1: Delete ONLY jump rules from non-paqet chains targeting PAQET_IR_* chains.
		for _, j := range f.jumps {
			if !isPaqetIPTChain(j.target) || len(j.deleteArgs) == 0 {
				continue
			}
			args := make([]string, 0, 4+len(j.deleteArgs))
			args = append(args, "-w", "-t", f.table, "-D")
			args = append(args, j.deleteArgs...)
			_, stderr, runErr := m.runner.Run(ctx, "", bin, args...)
			if runErr != nil {
				if isNotFoundErr(stderr) || isNotFoundErr(runErr.Error()) {
					continue
				}
				errs = append(errs, fmt.Errorf("firewall: %s delete jump %s/%s -> %s failed: %w (%s)",
					bin, f.table, j.source, j.target, runErr, strings.TrimSpace(stderr)))
				continue
			}
			if _, hasChain := chainSet[j.target]; !hasChain {
				removed = append(removed, fmt.Sprintf("%s: %s/%s -> %s", bin, f.table, j.source, j.target))
			}
		}

		// Step 2: Flush ONLY discovered PAQET_IR_* chains (never global -F).
		for _, chain := range f.chains {
			if !isPaqetIPTChain(chain) {
				continue
			}
			_, stderr, runErr := m.runner.Run(ctx, "", bin, "-w", "-t", f.table, "-F", chain)
			if runErr != nil {
				if isNotFoundErr(stderr) || isNotFoundErr(runErr.Error()) {
					continue
				}
				errs = append(errs, fmt.Errorf("firewall: %s flush chain %s/%s failed: %w (%s)",
					bin, f.table, chain, runErr, strings.TrimSpace(stderr)))
			}
		}

		// Step 3: Delete ONLY discovered PAQET_IR_* chains (never global -X).
		for _, chain := range f.chains {
			if !isPaqetIPTChain(chain) {
				continue
			}
			_, stderr, runErr := m.runner.Run(ctx, "", bin, "-w", "-t", f.table, "-X", chain)
			if runErr != nil {
				if isNotFoundErr(stderr) || isNotFoundErr(runErr.Error()) {
					continue
				}
				errs = append(errs, fmt.Errorf("firewall: %s delete chain %s/%s failed: %w (%s)",
					bin, f.table, chain, runErr, strings.TrimSpace(stderr)))
				continue
			}
			removed = append(removed, fmt.Sprintf("%s: %s/%s", bin, f.table, chain))
		}
	}

	return removed, errors.Join(errs...)
}

func formatIPTFindings(bin string, findings []iptTableFindings) []string {
	var out []string
	for _, f := range findings {
		chainSet := make(map[string]struct{}, len(f.chains))
		for _, c := range f.chains {
			chainSet[c] = struct{}{}
			out = append(out, fmt.Sprintf("%s: %s/%s", bin, f.table, c))
		}
		seenJump := make(map[string]struct{})
		for _, j := range f.jumps {
			if _, ok := chainSet[j.target]; ok {
				continue
			}
			label := fmt.Sprintf("%s: %s/%s -> %s", bin, f.table, j.source, j.target)
			if _, ok := seenJump[label]; !ok {
				seenJump[label] = struct{}{}
				out = append(out, label)
			}
		}
	}
	return out
}

func parseIPTablesSaveOutput(stdout string) []iptTableFindings {
	type accum struct {
		chains map[string]struct{}
		jumps  []iptJumpRule
	}
	byTable := make(map[string]*accum)
	getTable := func(tbl string) *accum {
		a, ok := byTable[tbl]
		if !ok {
			a = &accum{chains: make(map[string]struct{})}
			byTable[tbl] = a
		}
		return a
	}

	currentTable := ""
	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			currentTable = strings.TrimSpace(line[1:])
			continue
		}
		if line == "COMMIT" {
			currentTable = ""
			continue
		}
		if currentTable == "" {
			continue
		}

		if strings.HasPrefix(line, ":") {
			fields := strings.Fields(line[1:])
			if len(fields) >= 1 && isPaqetIPTChain(fields[0]) {
				getTable(currentTable).chains[fields[0]] = struct{}{}
			}
			continue
		}
		if strings.HasPrefix(line, "-A ") {
			if jr, ok := parseIPTJumpLine(currentTable, line); ok {
				getTable(currentTable).jumps = append(getTable(currentTable).jumps, jr)
			}
		}
	}

	tableNames := make([]string, 0, len(byTable))
	for tbl := range byTable {
		tableNames = append(tableNames, tbl)
	}
	sort.Strings(tableNames)

	var findings []iptTableFindings
	for _, tbl := range tableNames {
		a := byTable[tbl]
		chains := make([]string, 0, len(a.chains))
		for c := range a.chains {
			chains = append(chains, c)
		}
		sort.Strings(chains)
		if len(chains) > 0 || len(a.jumps) > 0 {
			findings = append(findings, iptTableFindings{
				table:  tbl,
				chains: chains,
				jumps:  a.jumps,
			})
		}
	}
	return findings
}

func parseIPTablesSOutput(table, stdout string) iptTableFindings {
	chainSet := make(map[string]struct{})
	var jumps []iptJumpRule

	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "-N ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && isPaqetIPTChain(fields[1]) {
				chainSet[fields[1]] = struct{}{}
			}
			continue
		}
		if strings.HasPrefix(line, "-A ") {
			if jr, ok := parseIPTJumpLine(table, line); ok {
				jumps = append(jumps, jr)
			}
		}
	}

	chains := make([]string, 0, len(chainSet))
	for c := range chainSet {
		chains = append(chains, c)
	}
	sort.Strings(chains)

	return iptTableFindings{
		table:  table,
		chains: chains,
		jumps:  jumps,
	}
}

func parseIPTJumpLine(table, line string) (iptJumpRule, bool) {
	fields := splitRuleFields(line)
	if len(fields) < 4 || fields[0] != "-A" {
		return iptJumpRule{}, false
	}
	source := fields[1]
	// Rules inside a PAQET_IR_* chain are cleared when that chain is flushed and deleted.
	if isPaqetIPTChain(source) {
		return iptJumpRule{}, false
	}

	var target string
	for i := 2; i < len(fields)-1; i++ {
		if fields[i] == "-j" || fields[i] == "-g" {
			target = fields[i+1]
			break
		}
	}
	if !isPaqetIPTChain(target) {
		return iptJumpRule{}, false
	}

	return iptJumpRule{
		table:      table,
		source:     source,
		target:     target,
		deleteArgs: slices.Clone(fields[1:]),
	}, true
}

func splitRuleFields(line string) []string {
	var fields []string
	var cur strings.Builder
	inQuote := byte(0)
	escaped := false
	hasToken := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			hasToken = true
			continue
		}
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' {
				escaped = true
				continue
			}
			if c == inQuote {
				inQuote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			if hasToken {
				fields = append(fields, cur.String())
				cur.Reset()
				hasToken = false
			}
		case '"', '\'':
			inQuote = c
			hasToken = true
		case '\\':
			escaped = true
			hasToken = true
		default:
			cur.WriteByte(c)
			hasToken = true
		}
	}
	if hasToken {
		fields = append(fields, cur.String())
	}
	return fields
}
