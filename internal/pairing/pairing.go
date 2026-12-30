package pairing

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"

	"paqet/internal/irconfig"
)

const (
	// TokenPrefix is the URI scheme prefix for paqet-ir pairing tokens.
	TokenPrefix = "paqet-ir://"

	// CurrentVersion is the only supported pairing token schema version.
	CurrentVersion = 1
)

var (
	instanceSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	dnsLabelRe     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

// Token encodes the Kharej connection parameters required to pair an Iran relay node.
type Token struct {
	V               int    `json:"v"`
	Instance        string `json:"instance"`
	Mode            string `json:"mode"`
	PreferIPv6      bool   `json:"prefer_ipv6"`
	PeerIPv4        string `json:"peer_ipv4,omitempty"`
	PeerIPv6        string `json:"peer_ipv6,omitempty"`
	TunnelPort      uint16 `json:"tunnel_port"`
	StealthMode     string `json:"stealth_mode,omitempty"`
	Cipher          string `json:"cipher,omitempty"`
	SNI             string `json:"sni"`
	PSK             string `json:"psk"`
	Profile         string `json:"profile"`
	Engine          string `json:"engine,omitempty"`
	MultipathMode   string `json:"multipath_mode,omitempty"`
	MTUIPv4         int    `json:"mtu_ipv4"`
	MTUIPv6         int    `json:"mtu_ipv6"`
	UTLSFingerprint string `json:"utls_fingerprint"`
	ZeroChatter     bool   `json:"zero_chatter"`
}

// envelope wraps the raw Token JSON payload together with its SHA-256 checksum
// so Encode/Decode can verify byte-level integrity before accepting any fields.
type envelope struct {
	Payload json.RawMessage `json:"p"`
	SHA256  string          `json:"s"`
}

// EffectiveStealthMode returns the token's stealth mode, safely defaulting
// to tls13_real when absent in older v1.0.x pairing tokens.
func (t Token) EffectiveStealthMode() string {
	sm := strings.TrimSpace(t.StealthMode)
	if sm == "" {
		return irconfig.StealthModeTLS13Real
	}
	return sm
}

// EffectiveCipher returns the token's AEAD cipher preference, safely defaulting
// to "auto" when absent in older v1.2.x pairing tokens.
func (t Token) EffectiveCipher() string {
	c := strings.ToLower(strings.TrimSpace(t.Cipher))
	if c == "" {
		return irconfig.CipherAuto
	}
	return c
}

// EffectiveEngine returns the token's transport engine ("v2" or "legacy_kcp"),
// safely defaulting to "v2" when absent in older v1.2/v1.3 pairing tokens.
func (t Token) EffectiveEngine() string {
	e := strings.ToLower(strings.TrimSpace(t.Engine))
	if e == "" {
		return irconfig.EngineV2
	}
	return e
}

// EffectiveMultipathMode returns the token's multipath mode ("off", "auto", "stripe",
// or "redundant"), safely defaulting to "off" when absent in older v1.2/v1.3 tokens.
func (t Token) EffectiveMultipathMode() string {
	m := strings.ToLower(strings.TrimSpace(t.MultipathMode))
	if m == "" {
		return irconfig.MultipathModeOff
	}
	return m
}

// Validate checks version, field formats, mode-to-IP consistency, PSK length,
// SNI validity, stealth mode, KCP profile, MTUs, and uTLS fingerprint.
func (t Token) Validate() error {
	var errs []error

	if t.V != CurrentVersion {
		errs = append(errs, fmt.Errorf("unsupported token version %d (expected %d)", t.V, CurrentVersion))
	}

	if !instanceSlugRe.MatchString(t.Instance) {
		errs = append(errs, fmt.Errorf("instance %q must match ^[a-z0-9][a-z0-9_-]{0,31}$", t.Instance))
	}

	if t.Mode != irconfig.ModeDual && t.Mode != irconfig.ModeIPv6 && t.Mode != irconfig.ModeIPv4 {
		errs = append(errs, fmt.Errorf("mode must be %q, %q, or %q (got %q)", irconfig.ModeDual, irconfig.ModeIPv6, irconfig.ModeIPv4, t.Mode))
	}

	hasV4 := strings.TrimSpace(t.PeerIPv4) != ""
	hasV6 := strings.TrimSpace(t.PeerIPv6) != ""
	if hasV4 {
		if err := validateIPv4(t.PeerIPv4, "peer_ipv4"); err != nil {
			errs = append(errs, err)
		}
	}
	if hasV6 {
		if err := validateIPv6(t.PeerIPv6, "peer_ipv6"); err != nil {
			errs = append(errs, err)
		}
	}

	switch t.Mode {
	case irconfig.ModeIPv4:
		if !hasV4 {
			errs = append(errs, errors.New("peer_ipv4 is required when mode is \"ipv4\""))
		}
	case irconfig.ModeIPv6:
		if !hasV6 {
			errs = append(errs, errors.New("peer_ipv6 is required when mode is \"ipv6\""))
		}
	case irconfig.ModeDual:
		if !hasV4 || !hasV6 {
			errs = append(errs, errors.New("both peer_ipv4 and peer_ipv6 are required when mode is \"dual\""))
		}
	}

	if t.TunnelPort == 0 {
		errs = append(errs, errors.New("tunnel_port must be in [1, 65535]"))
	}

	if sm := strings.TrimSpace(t.StealthMode); sm != "" {
		switch sm {
		case irconfig.StealthModeTLS13Real, irconfig.StealthModeStatelessPSK, irconfig.StealthModeAuto:
		default:
			errs = append(errs, fmt.Errorf("stealth_mode must be %q, %q, or %q (got %q)",
				irconfig.StealthModeTLS13Real, irconfig.StealthModeStatelessPSK, irconfig.StealthModeAuto, sm))
		}
	}

	if c := strings.ToLower(strings.TrimSpace(t.Cipher)); c != "" {
		switch c {
		case irconfig.CipherAuto, irconfig.CipherAES128GCM, irconfig.CipherChaCha20Poly1305:
		default:
			errs = append(errs, fmt.Errorf("cipher must be %q, %q, or %q (got %q)",
				irconfig.CipherAuto, irconfig.CipherAES128GCM, irconfig.CipherChaCha20Poly1305, t.Cipher))
		}
	}

	if t.EffectiveStealthMode() != irconfig.StealthModeStatelessPSK || strings.TrimSpace(t.SNI) != "" {
		if err := validateSNI(t.SNI); err != nil {
			errs = append(errs, err)
		}
	}

	if _, err := irconfig.DecodePSK(t.PSK); err != nil {
		errs = append(errs, fmt.Errorf("psk: %w", err))
	}

	switch t.Profile {
	case irconfig.ProfileEco, irconfig.ProfileBalanced, irconfig.ProfileGaming,
		irconfig.ProfileThroughput, irconfig.ProfileRescue, irconfig.ProfileCustom:
	default:
		errs = append(errs, fmt.Errorf("profile must be one of eco, balanced, gaming, throughput, rescue, custom (got %q)", t.Profile))
	}

	if e := strings.ToLower(strings.TrimSpace(t.Engine)); e != "" {
		switch e {
		case irconfig.EngineV2, irconfig.EngineLegacyKCP:
		default:
			errs = append(errs, fmt.Errorf("engine must be %q or %q (got %q)", irconfig.EngineV2, irconfig.EngineLegacyKCP, t.Engine))
		}
	}

	if mp := strings.ToLower(strings.TrimSpace(t.MultipathMode)); mp != "" {
		switch mp {
		case irconfig.MultipathModeOff, irconfig.MultipathModeAuto, irconfig.MultipathModeStripe, irconfig.MultipathModeRedundant:
		default:
			errs = append(errs, fmt.Errorf("multipath_mode must be %q, %q, %q, or %q (got %q)",
				irconfig.MultipathModeOff, irconfig.MultipathModeAuto, irconfig.MultipathModeStripe, irconfig.MultipathModeRedundant, t.MultipathMode))
		}
	}

	if t.MTUIPv4 < 576 || t.MTUIPv4 > 1460 {
		errs = append(errs, fmt.Errorf("mtu_ipv4 must be in [576, 1460] (got %d)", t.MTUIPv4))
	}
	if t.MTUIPv6 < 1120 || t.MTUIPv6 > 1420 {
		errs = append(errs, fmt.Errorf("mtu_ipv6 must be in [1120, 1420] (got %d)", t.MTUIPv6))
	}

	switch t.UTLSFingerprint {
	case "chrome", "firefox", "safari", "randomized":
	default:
		errs = append(errs, fmt.Errorf("utls_fingerprint must be chrome, firefox, safari, or randomized (got %q)", t.UTLSFingerprint))
	}

	if len(errs) > 0 {
		return fmt.Errorf("pairing: invalid token: %w", errors.Join(errs...))
	}
	return nil
}

// Encode validates tok and serializes it into a compact, checksummed
// paqet-ir://<base64url> pairing token.
func Encode(tok Token) (string, error) {
	if tok.V == 0 {
		tok.V = CurrentVersion
	}
	tok = normalizeToken(tok)
	if err := tok.Validate(); err != nil {
		return "", err
	}

	payload, err := json.Marshal(tok)
	if err != nil {
		return "", fmt.Errorf("pairing: marshal payload: %w", err)
	}

	sum := sha256.Sum256(payload)
	env := envelope{
		Payload: payload,
		SHA256:  hex.EncodeToString(sum[:]),
	}

	envBytes, err := json.Marshal(env)
	if err != nil {
		return "", fmt.Errorf("pairing: marshal envelope: %w", err)
	}

	encoded := base64.RawURLEncoding.EncodeToString(envBytes)
	return TokenPrefix + encoded, nil
}

// Decode parses, verifies SHA-256 integrity, and validates a paqet-ir:// pairing token.
// Leading/trailing whitespace and internal line breaks/spaces from terminal copy-paste are trimmed.
func Decode(raw string) (Token, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Token{}, errors.New("pairing: empty token")
	}
	if !strings.HasPrefix(trimmed, TokenPrefix) {
		return Token{}, fmt.Errorf("pairing: token must start with %q", TokenPrefix)
	}

	body := strings.TrimPrefix(trimmed, TokenPrefix)
	body = stripASCIIWhitespace(body)
	if body == "" {
		return Token{}, errors.New("pairing: missing token payload")
	}

	envBytes, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil {
		return Token{}, fmt.Errorf("pairing: invalid base64url encoding: %w", err)
	}

	var env envelope
	if err := decodeStrictJSON(envBytes, &env); err != nil {
		return Token{}, fmt.Errorf("pairing: malformed token envelope: %w", err)
	}
	if len(env.Payload) == 0 {
		return Token{}, errors.New("pairing: missing payload in token envelope")
	}

	wantDigest, err := hex.DecodeString(strings.TrimSpace(env.SHA256))
	if err != nil || len(wantDigest) != sha256.Size {
		return Token{}, errors.New("pairing: invalid sha256 checksum format")
	}
	actualDigest := sha256.Sum256(env.Payload)
	if subtle.ConstantTimeCompare(actualDigest[:], wantDigest) != 1 {
		return Token{}, errors.New("pairing: sha256 integrity check failed (token corrupted or modified)")
	}

	var tok Token
	if err := decodeStrictJSON(env.Payload, &tok); err != nil {
		return Token{}, fmt.Errorf("pairing: malformed token payload: %w", err)
	}
	if err := tok.Validate(); err != nil {
		return Token{}, err
	}
	return tok, nil
}

// FromKharejConfig builds a validated pairing Token from a Kharej configuration
// and the Kharej host's public/routable local IPv4 and/or IPv6 addresses.
func FromKharejConfig(cfg *irconfig.Config, localV4, localV6 string) (Token, error) {
	if cfg == nil {
		return Token{}, errors.New("pairing: kharej config is nil")
	}
	cp := *cfg
	cp.ApplyDefaults()

	if cp.Role != irconfig.RoleKharej {
		return Token{}, fmt.Errorf("pairing: expected role %q, got %q", irconfig.RoleKharej, cp.Role)
	}

	v4 := strings.TrimSpace(localV4)
	if v4 == "" && cp.Network.LocalIPv4 != "" && cp.Network.LocalIPv4 != irconfig.AutoValue {
		v4 = strings.TrimSpace(cp.Network.LocalIPv4)
	}

	v6 := strings.TrimSpace(localV6)
	if v6 == "" && cp.Network.LocalIPv6 != "" && cp.Network.LocalIPv6 != irconfig.AutoValue {
		v6 = strings.TrimSpace(cp.Network.LocalIPv6)
	}

	// Only embed peer IPs relevant to the configured network mode.
	switch cp.Network.Mode {
	case irconfig.ModeIPv4:
		v6 = ""
	case irconfig.ModeIPv6:
		v4 = ""
	}

	mpMode := ""
	if cp.Network.Multipath.Enabled || strings.TrimSpace(cp.Network.Multipath.Mode) != "" {
		mpMode = cp.Network.Multipath.EffectiveMode()
	}

	tok := Token{
		V:               CurrentVersion,
		Instance:        strings.TrimSpace(cp.Instance),
		Mode:            cp.Network.Mode,
		PreferIPv6:      cp.Network.PreferIPv6Enabled(),
		PeerIPv4:        v4,
		PeerIPv6:        v6,
		TunnelPort:      cp.Network.TunnelPort,
		StealthMode:     cp.Stealth.Mode,
		Cipher:          cp.Stealth.EffectiveCipher(),
		SNI:             strings.TrimSpace(cp.Stealth.SNI),
		PSK:             strings.TrimSpace(cp.Stealth.PSK),
		Profile:         cp.Transport.Profile,
		Engine:          cp.Transport.EffectiveEngine(),
		MultipathMode:   mpMode,
		MTUIPv4:         cp.Network.MTUIPv4,
		MTUIPv6:         cp.Network.MTUIPv6,
		UTLSFingerprint: cp.Stealth.UTLSFingerprint,
		ZeroChatter:     cp.Stealth.Idle.ZeroChatterEnabled(),
	}
	if err := tok.Validate(); err != nil {
		return Token{}, err
	}
	return tok, nil
}

func normalizeToken(t Token) Token {
	t.Instance = strings.TrimSpace(t.Instance)
	t.Mode = strings.TrimSpace(t.Mode)
	t.PeerIPv4 = strings.TrimSpace(t.PeerIPv4)
	t.PeerIPv6 = strings.TrimSpace(t.PeerIPv6)
	t.StealthMode = strings.TrimSpace(t.StealthMode)
	t.Cipher = strings.ToLower(strings.TrimSpace(t.Cipher))
	t.SNI = strings.TrimSpace(t.SNI)
	t.PSK = strings.TrimSpace(t.PSK)
	t.Profile = strings.TrimSpace(t.Profile)
	t.Engine = strings.ToLower(strings.TrimSpace(t.Engine))
	t.MultipathMode = strings.ToLower(strings.TrimSpace(t.MultipathMode))
	t.UTLSFingerprint = strings.TrimSpace(t.UTLSFingerprint)
	return t
}

func stripASCIIWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func validateIPv4(s, field string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !addr.Is4() {
		return fmt.Errorf("%s %q must be a valid IPv4 address", field, s)
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("%s %q must not be unspecified or multicast", field, s)
	}
	return nil
}

func validateIPv6(s, field string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return fmt.Errorf("%s %q must be a valid IPv6 address", field, s)
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("%s %q must not be unspecified or multicast", field, s)
	}
	return nil
}

func validateSNI(sni string) error {
	s := strings.TrimSpace(sni)
	if s == "" {
		return errors.New("sni is required")
	}
	if len(s) > 253 {
		return fmt.Errorf("sni %q exceeds 253 characters", s)
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return fmt.Errorf("sni %q must be a domain name, not an IP address", s)
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return fmt.Errorf("sni %q must be a valid fully-qualified domain name", s)
	}
	for _, lbl := range labels {
		if !dnsLabelRe.MatchString(lbl) {
			return fmt.Errorf("sni %q contains invalid DNS label %q", s, lbl)
		}
	}
	return nil
}
