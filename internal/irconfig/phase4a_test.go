package irconfig

import (
	"strings"
	"testing"
)

func TestDesyncConfig_DefaultsAndValidation(t *testing.T) {
	baseYAML := `
role: iran
instance: desync-test
network:
  mode: ipv4
  peer_ipv4: 203.0.113.10
  tunnel_port: 443
stealth:
  mode: auto
  sni: example.com
  psk: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
`

	t.Run("defaults_omitted", func(t *testing.T) {
		cfg, err := Parse([]byte(baseYAML))
		if err != nil {
			t.Fatalf("Parse(default): %v", err)
		}
		if got := cfg.Stealth.Desync.EffectiveStrategy(); got != DesyncStrategyNone {
			t.Fatalf("EffectiveStrategy = %q, want %q", got, DesyncStrategyNone)
		}
		if got := cfg.Stealth.Desync.EffectivePoisonTTL(); got != DefaultDesyncPoisonTTL {
			t.Fatalf("EffectivePoisonTTL = %d, want %d", got, DefaultDesyncPoisonTTL)
		}
		if got := cfg.Stealth.Desync.EffectivePoisonMode(); got != DesyncPoisonModeTTL {
			t.Fatalf("EffectivePoisonMode = %q, want %q", got, DesyncPoisonModeTTL)
		}
	})

	t.Run("valid_full_desync_block", func(t *testing.T) {
		yml := baseYAML + `  desync:
    strategy: auto
    poison_ttl: 4
    poison_mode: badsum
    split_offset: 32
    flag_schedule:
      - PA
      - A
      - FPA
      - PA+ECE
`
		cfg, err := Parse([]byte(yml))
		if err != nil {
			t.Fatalf("Parse(valid desync): %v", err)
		}
		if cfg.Stealth.Desync.EffectiveStrategy() != DesyncStrategyAuto {
			t.Fatalf("strategy = %q", cfg.Stealth.Desync.EffectiveStrategy())
		}
		if cfg.Stealth.Desync.EffectivePoisonTTL() != 4 {
			t.Fatalf("poison_ttl = %d", cfg.Stealth.Desync.EffectivePoisonTTL())
		}
		if cfg.Stealth.Desync.EffectivePoisonMode() != DesyncPoisonModeBadSum {
			t.Fatalf("poison_mode = %q", cfg.Stealth.Desync.EffectivePoisonMode())
		}
		if cfg.Stealth.Desync.SplitOffset != 32 || len(cfg.Stealth.Desync.FlagSchedule) != 4 {
			t.Fatalf("unexpected desync fields: %+v", cfg.Stealth.Desync)
		}
	})

	t.Run("invalid_values_rejected", func(t *testing.T) {
		badCases := []struct {
			name    string
			snippet string
			wantErr string
		}{
			{"bad_strategy", "  desync:\n    strategy: magic\n", "stealth.desync.strategy"},
			{"bad_ttl_high", "  desync:\n    poison_ttl: 25\n", "stealth.desync.poison_ttl"},
			{"bad_ttl_neg", "  desync:\n    poison_ttl: -1\n", "stealth.desync.poison_ttl"},
			{"bad_poison_mode", "  desync:\n    poison_mode: syn\n", "stealth.desync.poison_mode"},
			{"bad_split_offset", "  desync:\n    split_offset: -5\n", "stealth.desync.split_offset"},
			{"bad_flag_syn", "  desync:\n    flag_schedule: [SA]\n", "SYN and RST are forbidden"},
			{"bad_flag_no_ack", "  desync:\n    flag_schedule: [P]\n", "must include ACK"},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := Parse([]byte(baseYAML + tc.snippet))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Parse(%s): got err=%v, want substring %q", tc.name, err, tc.wantErr)
				}
			})
		}
	})
}
