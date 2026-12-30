//go:build linux

package wizard

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
	"paqet/internal/pairing"
)

const (
	// Dark-tech flat palette matching internal/manage/tui.go.
	colorAccent  = "#F25C19" // Orange accent
	colorText    = "#F5F5F5" // Primary light text
	colorMuted   = "#8E8E8E" // Muted secondary text
	colorHealthy = "#22C55E" // Healthy / active green
	colorWarn    = "#F59E0B" // Warning amber
	colorError   = "#EF4444" // Error red
	colorBorder  = "#333333" // Subtle flat divider/border
	colorRowBg   = "#241914" // Subtle orange-tinted dark row selection
	colorCardBg  = "#161616" // Subtle dark flat card background
)

type stepID int

const (
	stepRole stepID = iota
	stepIranToken
	stepInstance
	stepNetMode
	stepPreferIPv6
	stepKharejLocalV4
	stepKharejLocalV6
	stepKharejTunnelPort
	stepIranTunnelPort
	stepStealthMode
	stepKharejCertChoice
	stepSNI
	stepKharejCertFile
	stepKharejKeyFile
	stepKharejFallbackAddr
	stepIranPSK
	stepIranUTLS
	stepIranZeroChatter
	stepIranIPv6Rotation
	stepKharejAllowedTargets
	stepProfile
	stepPeerIPv4
	stepPeerIPv6
	stepFwdName
	stepFwdProto
	stepFwdListen
	stepFwdTarget
	stepFwdMore
	stepStatusEnabled
	stepStatusListen
	stepAdvancedPrompt
	stepAdvDesyncStrategy
	stepAdvDesyncPoisonMode
	stepAdvDesyncPoisonTTL
	stepAdvMultipathMode
	stepAdvMultipathBondDual
	stepAdvMultipathIPv6Stripes
	stepAdvPoolSessions
	stepAdvRotateMin
	stepAdvRotateMax
	stepAdvFirewallBackend
	stepAdvEngine
	stepAdvCipher
	stepReview
)

type wizardTheme struct {
	noColor bool

	brand       lipgloss.Style
	headerBar   lipgloss.Style
	topoBar     lipgloss.Style
	sectionTag  lipgloss.Style
	title       lipgloss.Style
	text        lipgloss.Style
	muted       lipgloss.Style
	accent      lipgloss.Style
	healthy     lipgloss.Style
	warn        lipgloss.Style
	err         lipgloss.Style
	rowNormal   lipgloss.Style
	rowSelect   lipgloss.Style
	card        lipgloss.Style
	helpCard    lipgloss.Style
	warnCard    lipgloss.Style
	inputBox    lipgloss.Style
	inputBoxErr lipgloss.Style
	footerBar   lipgloss.Style
	keyHint     lipgloss.Style
	keyLabel    lipgloss.Style
	divider     lipgloss.Style
	progFilled  lipgloss.Style
	progEmpty   lipgloss.Style
}

func newWizardTheme(r *lipgloss.Renderer, noColor bool) wizardTheme {
	s := func() lipgloss.Style {
		if r != nil {
			return r.NewStyle()
		}
		return lipgloss.NewStyle()
	}

	if noColor {
		return wizardTheme{
			noColor:     true,
			brand:       s().Bold(true),
			headerBar:   s().Padding(0, 1),
			topoBar:     s().Padding(0, 1),
			sectionTag:  s().Bold(true),
			title:       s().Bold(true),
			text:        s(),
			muted:       s(),
			accent:      s().Bold(true),
			healthy:     s().Bold(true),
			warn:        s().Bold(true),
			err:         s().Bold(true),
			rowNormal:   s(),
			rowSelect:   s().Bold(true).Reverse(true),
			card:        s().Border(lipgloss.NormalBorder()).Padding(1, 2),
			helpCard:    s().Border(lipgloss.NormalBorder()).Padding(0, 1),
			warnCard:    s().Border(lipgloss.NormalBorder()).Padding(0, 1),
			inputBox:    s().Border(lipgloss.NormalBorder()).Padding(0, 1),
			inputBoxErr: s().Border(lipgloss.NormalBorder()).Padding(0, 1),
			footerBar:   s().Padding(0, 1),
			keyHint:     s().Bold(true),
			keyLabel:    s(),
			divider:     s(),
			progFilled:  s().Bold(true),
			progEmpty:   s(),
		}
	}

	return wizardTheme{
		noColor:     false,
		brand:       s().Bold(true).Foreground(lipgloss.Color(colorText)).Background(lipgloss.Color(colorAccent)).Padding(0, 1),
		headerBar:   s().Foreground(lipgloss.Color(colorText)).Background(lipgloss.Color(colorCardBg)).Padding(0, 1),
		topoBar:     s().Foreground(lipgloss.Color(colorMuted)).Background(lipgloss.Color(colorCardBg)).Padding(0, 1),
		sectionTag:  s().Bold(true).Foreground(lipgloss.Color(colorAccent)),
		title:       s().Bold(true).Foreground(lipgloss.Color(colorText)),
		text:        s().Foreground(lipgloss.Color(colorText)),
		muted:       s().Foreground(lipgloss.Color(colorMuted)),
		accent:      s().Bold(true).Foreground(lipgloss.Color(colorAccent)),
		healthy:     s().Bold(true).Foreground(lipgloss.Color(colorHealthy)),
		warn:        s().Bold(true).Foreground(lipgloss.Color(colorWarn)),
		err:         s().Bold(true).Foreground(lipgloss.Color(colorError)),
		rowNormal:   s().Foreground(lipgloss.Color(colorText)),
		rowSelect:   s().Bold(true).Foreground(lipgloss.Color(colorText)).Background(lipgloss.Color(colorRowBg)),
		card:        s().Border(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color(colorBorder)).Padding(1, 2),
		helpCard:    s().Border(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color(colorBorder)).Padding(0, 1),
		warnCard:    s().Border(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color(colorWarn)).Padding(0, 1),
		inputBox:    s().Border(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color(colorAccent)).Padding(0, 1),
		inputBoxErr: s().Border(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color(colorError)).Padding(0, 1),
		footerBar:   s().Background(lipgloss.Color(colorCardBg)).Padding(0, 1),
		keyHint:     s().Bold(true).Foreground(lipgloss.Color(colorAccent)),
		keyLabel:    s().Foreground(lipgloss.Color(colorMuted)),
		divider:     s().Foreground(lipgloss.Color(colorBorder)),
		progFilled:  s().Foreground(lipgloss.Color(colorAccent)),
		progEmpty:   s().Foreground(lipgloss.Color(colorBorder)),
	}
}

type wizardTUIModel struct {
	configDir string
	prober    SystemProber
	theme     wizardTheme

	snap        netdisc.LinkSnapshot
	hasSnap     bool
	snapErr     error
	occupied    []OccupiedPort
	occupiedErr error
	certs       []DiscoveredCert
	certsErr    error

	width  int
	height int

	step    stepID
	history []stepID
	state   wizardState

	// UI state for current step.
	cursor int
	input  string
	errMsg string
	note   string

	// Kharej TLS manual toggle when Caddy certs were discovered.
	manualCert bool

	// Iran forward currently being edited before appending to state.forwards.
	draftFwd irconfig.ForwardConfig

	// Completion state.
	confirmed bool
	aborted   bool
}

func (s *session) runTUI() (*Result, error) {
	s.probeHost()
	certs, certsErr := s.loadCaddyCerts()

	noColor := os.Getenv("NO_COLOR") != ""
	renderer := lipgloss.NewRenderer(s.out)
	if noColor {
		renderer.SetColorProfile(termenv.Ascii)
	}

	model := newWizardTUIModel(s.configDir, s.prober, s.snap, s.hasSnap, s.snapErr, s.occupied, s.occupiedErr, certs, certsErr, renderer, noColor)
	prog := tea.NewProgram(
		model,
		tea.WithContext(s.ctx),
		tea.WithInput(s.in),
		tea.WithOutput(s.out),
		tea.WithAltScreen(),
	)

	finalAny, err := prog.Run()
	if err != nil {
		if errors.Is(err, tea.ErrProgramKilled) {
			return nil, ErrAborted
		}
		return nil, err
	}
	finalModel, ok := finalAny.(wizardTUIModel)
	if !ok || finalModel.aborted || !finalModel.confirmed {
		return nil, ErrAborted
	}

	return s.finalizeSetup(&finalModel.state)
}

func newWizardTUIModel(
	configDir string,
	prober SystemProber,
	snap netdisc.LinkSnapshot,
	hasSnap bool,
	snapErr error,
	occupied []OccupiedPort,
	occupiedErr error,
	certs []DiscoveredCert,
	certsErr error,
	renderer *lipgloss.Renderer,
	noColor bool,
) wizardTUIModel {
	m := wizardTUIModel{
		configDir:   configDir,
		prober:      prober,
		theme:       newWizardTheme(renderer, noColor),
		snap:        snap,
		hasSnap:     hasSnap,
		snapErr:     snapErr,
		occupied:    occupied,
		occupiedErr: occupiedErr,
		certs:       certs,
		certsErr:    certsErr,
		width:       104,
		height:      32,
		step:        stepRole,
		state:       newWizardState(),
	}
	m.prepareStep(stepRole)
	return m
}

func (m wizardTUIModel) Init() tea.Cmd {
	return nil
}

func (m wizardTUIModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m wizardTUIModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if key == "ctrl+c" {
		m.aborted = true
		return m, tea.Quit
	}

	if m.isChoiceStep(m.step) {
		return m.handleChoiceKey(key)
	}
	return m.handleInputKey(msg)
}

func (m wizardTUIModel) isChoiceStep(step stepID) bool {
	switch step {
	case stepRole, stepNetMode, stepPreferIPv6, stepStealthMode, stepKharejCertChoice,
		stepIranUTLS, stepIranZeroChatter, stepProfile, stepFwdProto, stepFwdMore,
		stepStatusEnabled, stepAdvancedPrompt, stepAdvDesyncStrategy, stepAdvDesyncPoisonMode,
		stepAdvMultipathMode, stepAdvMultipathBondDual, stepAdvFirewallBackend,
		stepAdvEngine, stepAdvCipher, stepReview:
		return true
	default:
		return false
	}
}

func (m wizardTUIModel) isBoolChoiceStep(step stepID) bool {
	switch step {
	case stepPreferIPv6, stepIranZeroChatter, stepFwdMore, stepStatusEnabled,
		stepAdvancedPrompt, stepAdvMultipathBondDual:
		return true
	default:
		return false
	}
}

func (m wizardTUIModel) handleChoiceKey(key string) (tea.Model, tea.Cmd) {
	opts := m.currentChoices()

	switch key {
	case "esc":
		m.goBack()
		return m, nil
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
		m.errMsg = ""
		return m, nil
	case "down", "j":
		if m.cursor < len(opts)-1 {
			m.cursor++
		}
		m.errMsg = ""
		return m, nil
	case "enter":
		if m.cursor >= 0 && m.cursor < len(opts) {
			return m.applyChoice(opts[m.cursor].Value)
		}
		return m, nil
	}

	// Quick y/n hotkeys on boolean steps.
	if m.isBoolChoiceStep(m.step) {
		if key == "y" || key == "Y" {
			return m.applyChoice("yes")
		}
		if key == "n" || key == "N" {
			return m.applyChoice("no")
		}
	}

	// Direct 1..9 number hotkey selection.
	if len(key) == 1 && key[0] >= '1' && key[0] <= '9' {
		idx := int(key[0] - '1')
		if idx < len(opts) {
			m.cursor = idx
			return m.applyChoice(opts[idx].Value)
		}
	}

	return m, nil
}

func (m wizardTUIModel) handleInputKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.goBack()
		return m, nil
	case tea.KeyEnter:
		return m.submitInput()
	case tea.KeyBackspace:
		if len(m.input) > 0 {
			runes := []rune(m.input)
			m.input = string(runes[:len(runes)-1])
			m.errMsg = ""
		}
		return m, nil
	case tea.KeyCtrlU:
		m.input = ""
		m.errMsg = ""
		return m, nil
	case tea.KeyCtrlW:
		m.input = trimLastWord(m.input)
		m.errMsg = ""
		return m, nil
	case tea.KeySpace:
		m.input += " "
		m.errMsg = ""
		return m, nil
	case tea.KeyRunes:
		// Strip embedded newlines when pasting multi-line tokens.
		cleaned := strings.ReplaceAll(string(msg.Runes), "\r", "")
		cleaned = strings.ReplaceAll(cleaned, "\n", "")
		m.input += cleaned
		m.errMsg = ""
		return m, nil
	}
	return m, nil
}

func trimLastWord(s string) string {
	trimmed := strings.TrimRight(s, " \t")
	if idx := strings.LastIndexAny(trimmed, " \t/,:"); idx >= 0 {
		return trimmed[:idx+1]
	}
	return ""
}

func (m *wizardTUIModel) goBack() {
	m.errMsg = ""
	m.note = ""
	if len(m.history) == 0 {
		return
	}
	prev := m.history[len(m.history)-1]
	m.history = m.history[:len(m.history)-1]

	// When stepping back from "Add another forward?" into forward target,
	// pop the just-appended forward back into draftFwd so the user edits it.
	if m.step == stepFwdMore && prev == stepFwdTarget && len(m.state.forwards) > 0 {
		m.draftFwd = m.state.forwards[len(m.state.forwards)-1]
		m.state.forwards = m.state.forwards[:len(m.state.forwards)-1]
	}
	m.step = prev
	m.prepareStep(prev)
}

func (m *wizardTUIModel) advanceTo(next stepID) {
	m.history = append(m.history, m.step)
	m.step = next
	m.errMsg = ""
	m.prepareStep(next)
}

func (m *wizardTUIModel) advanceNextPlanned() {
	steps := m.plannedSteps()
	for i, s := range steps {
		if s == m.step && i+1 < len(steps) {
			m.advanceTo(steps[i+1])
			return
		}
	}
	m.advanceTo(stepReview)
}

func (m wizardTUIModel) plannedSteps() []stepID {
	role := m.state.role
	if role == "" {
		// On the very first screen, preview step count for whichever role is highlighted.
		if m.step == stepRole && m.cursor == 1 {
			role = irconfig.RoleIran
		} else {
			role = irconfig.RoleKharej
		}
	}

	steps := []stepID{stepRole}
	if role == irconfig.RoleKharej {
		mode := m.state.mode
		if mode == "" {
			mode = detectedModeDefault(m.snap, m.hasSnap)
			if mode == "" {
				mode = irconfig.ModeDual
			}
		}
		steps = append(steps, stepInstance, stepNetMode)
		if mode == irconfig.ModeDual {
			steps = append(steps, stepPreferIPv6)
		}
		if (mode == irconfig.ModeDual || mode == irconfig.ModeIPv4) &&
			(!m.hasSnap || m.snap.IPv4 == nil || !m.snap.IPv4.LocalIP.IsValid()) {
			steps = append(steps, stepKharejLocalV4)
		}
		if (mode == irconfig.ModeDual || mode == irconfig.ModeIPv6) &&
			(!m.hasSnap || m.snap.IPv6 == nil || !m.snap.IPv6.LocalIP.IsValid()) {
			steps = append(steps, stepKharejLocalV6)
		}
		steps = append(steps, stepKharejTunnelPort, stepStealthMode)
		if m.state.stealthMode != irconfig.StealthModeStatelessPSK {
			if len(m.certs) > 0 {
				steps = append(steps, stepKharejCertChoice)
			}
			if len(m.certs) == 0 || m.manualCert {
				steps = append(steps, stepSNI, stepKharejCertFile, stepKharejKeyFile)
			}
			steps = append(steps, stepKharejFallbackAddr)
		}
		steps = append(steps, stepKharejAllowedTargets, stepProfile)
		if mode == irconfig.ModeDual || mode == irconfig.ModeIPv4 {
			steps = append(steps, stepPeerIPv4)
		}
		if mode == irconfig.ModeDual || mode == irconfig.ModeIPv6 {
			steps = append(steps, stepPeerIPv6)
		}
		steps = append(steps, stepStatusEnabled)
		if m.state.statusEnabled {
			steps = append(steps, stepStatusListen)
		}
		steps = append(steps, stepAdvancedPrompt)
		if m.state.configureAdvanced {
			steps = append(steps,
				stepAdvEngine,
				stepAdvMultipathMode,
				stepAdvCipher,
				stepAdvFirewallBackend,
			)
		}
		steps = append(steps, stepReview)
		return steps
	}

	// Iran planned steps.
	steps = append(steps, stepIranToken)
	mode := m.state.mode
	if mode == "" {
		mode = detectedModeDefault(m.snap, m.hasSnap)
		if mode == "" {
			mode = irconfig.ModeDual
		}
	}
	if !m.state.importedToken {
		steps = append(steps, stepInstance, stepNetMode)
		if mode == irconfig.ModeDual {
			steps = append(steps, stepPreferIPv6)
		}
		if mode == irconfig.ModeDual || mode == irconfig.ModeIPv4 {
			steps = append(steps, stepPeerIPv4)
		}
		if mode == irconfig.ModeDual || mode == irconfig.ModeIPv6 {
			steps = append(steps, stepPeerIPv6)
		}
		steps = append(steps, stepIranTunnelPort, stepStealthMode)
		if m.state.stealthMode != irconfig.StealthModeStatelessPSK {
			steps = append(steps, stepSNI)
		}
		steps = append(steps, stepIranPSK)
		if m.state.stealthMode != irconfig.StealthModeStatelessPSK {
			steps = append(steps, stepIranUTLS)
		}
		steps = append(steps, stepIranZeroChatter)
	}
	if (mode == irconfig.ModeDual || mode == irconfig.ModeIPv6) &&
		m.hasSnap && m.snap.IPv6 != nil && m.snap.IPv6.SupportsIPv6Rotation() {
		steps = append(steps, stepIranIPv6Rotation)
	}
	steps = append(steps, stepProfile, stepFwdName, stepFwdProto, stepFwdListen, stepFwdTarget, stepFwdMore)
	steps = append(steps, stepStatusEnabled)
	if m.state.statusEnabled {
		steps = append(steps, stepStatusListen)
	}
	steps = append(steps, stepAdvancedPrompt)
	if m.state.configureAdvanced {
		steps = append(steps, stepAdvDesyncStrategy)
		if m.state.desyncStrategy == irconfig.DesyncStrategyTTLPoison {
			steps = append(steps, stepAdvDesyncPoisonMode, stepAdvDesyncPoisonTTL)
		}
		steps = append(steps, stepAdvMultipathMode)
		if m.state.multipathMode != "" && m.state.multipathMode != irconfig.MultipathModeOff {
			if mode == irconfig.ModeDual {
				steps = append(steps, stepAdvMultipathBondDual)
			}
			if m.state.ipv6RotationCIDR != "" {
				steps = append(steps, stepAdvMultipathIPv6Stripes)
			}
		}
		steps = append(steps,
			stepAdvPoolSessions,
			stepAdvRotateMin,
			stepAdvRotateMax,
			stepAdvFirewallBackend,
			stepAdvEngine,
			stepAdvCipher,
		)
	}
	steps = append(steps, stepReview)
	return steps
}

func (m wizardTUIModel) stepProgress() (current, total int) {
	steps := m.plannedSteps()
	total = len(steps)
	current = 1
	for i, s := range steps {
		if s == m.step {
			current = i + 1
			break
		}
	}
	return current, total
}

func (m *wizardTUIModel) prepareStep(step stepID) {
	m.cursor = 0
	m.input = ""
	m.errMsg = ""

	selectByValue := func(val string) {
		opts := m.currentChoices()
		for i, opt := range opts {
			if opt.Value == val {
				m.cursor = i
				return
			}
		}
	}

	switch step {
	case stepRole:
		if m.state.role != "" {
			selectByValue(m.state.role)
		}
	case stepIranToken:
		m.input = ""
	case stepInstance:
		m.input = m.state.instance
	case stepNetMode:
		def := m.state.mode
		if def == "" {
			def = detectedModeDefault(m.snap, m.hasSnap)
		}
		if def != "" {
			selectByValue(def)
		}
	case stepPreferIPv6:
		if m.state.preferIPv6 {
			selectByValue("yes")
		} else {
			selectByValue("no")
		}
	case stepKharejLocalV4:
		m.input = m.state.localV4
	case stepKharejLocalV6:
		m.input = m.state.localV6
	case stepKharejTunnelPort, stepIranTunnelPort:
		if m.state.tunnelPort > 0 {
			m.input = strconv.Itoa(int(m.state.tunnelPort))
		}
	case stepStealthMode:
		selectByValue(m.state.stealthMode)
	case stepKharejCertChoice:
		if m.manualCert {
			selectByValue("manual")
		} else if m.state.sni != "" {
			for i, c := range m.certs {
				if c.Domain == m.state.sni && c.CertPath == m.state.certFile {
					m.cursor = i
					break
				}
			}
		}
	case stepSNI:
		m.input = m.state.sni
	case stepKharejCertFile:
		m.input = m.state.certFile
	case stepKharejKeyFile:
		m.input = m.state.keyFile
	case stepKharejFallbackAddr:
		m.input = m.state.fallbackAddr
	case stepIranPSK:
		m.input = m.state.psk
	case stepIranUTLS:
		selectByValue(m.state.utlsFingerprint)
	case stepIranZeroChatter:
		if m.state.zeroChatter {
			selectByValue("yes")
		} else {
			selectByValue("no")
		}
	case stepIranIPv6Rotation:
		if m.state.ipv6RotationCIDR != "" {
			m.input = m.state.ipv6RotationCIDR
		} else if m.hasSnap && m.snap.IPv6 != nil && m.snap.IPv6.SupportsIPv6Rotation() {
			if pfx, ok := m.snap.IPv6.LocalPrefix(); ok {
				m.input = pfx.String()
			}
		}
	case stepKharejAllowedTargets:
		m.input = strings.Join(m.state.allowedTargets, ",")
	case stepProfile:
		selectByValue(m.state.profile)
	case stepPeerIPv4:
		m.input = m.state.peerV4
	case stepPeerIPv6:
		m.input = m.state.peerV6
	case stepFwdName:
		m.input = m.draftFwd.Name
	case stepFwdProto:
		proto := m.draftFwd.Protocol
		if proto == "" {
			proto = irconfig.ProtoTCP
		}
		selectByValue(proto)
	case stepFwdListen:
		m.input = m.draftFwd.Listen
	case stepFwdTarget:
		m.input = m.draftFwd.Target
	case stepFwdMore:
		selectByValue("no")
	case stepStatusEnabled:
		if m.state.statusEnabled {
			selectByValue("yes")
		} else {
			selectByValue("no")
		}
	case stepStatusListen:
		m.input = m.state.statusListen
	case stepAdvancedPrompt:
		if m.state.configureAdvanced {
			selectByValue("yes")
		} else {
			selectByValue("no")
		}
	case stepAdvDesyncStrategy:
		selectByValue(m.state.desyncStrategy)
	case stepAdvDesyncPoisonMode:
		selectByValue(m.state.desyncPoisonMode)
	case stepAdvDesyncPoisonTTL:
		ttl := m.state.desyncPoisonTTL
		if ttl <= 0 {
			ttl = irconfig.DefaultDesyncPoisonTTL
		}
		m.input = strconv.Itoa(ttl)
	case stepAdvMultipathMode:
		selectByValue(m.state.multipathMode)
	case stepAdvMultipathBondDual:
		if m.state.multipathBondDualStack {
			selectByValue("yes")
		} else {
			selectByValue("no")
		}
	case stepAdvMultipathIPv6Stripes:
		stripes := m.state.multipathIPv6Stripes
		if stripes <= 0 {
			stripes = 2
		}
		m.input = strconv.Itoa(stripes)
	case stepAdvPoolSessions:
		sess := m.state.poolSessions
		if sess <= 0 {
			sess = irconfig.DefaultPoolSessions
		}
		m.input = strconv.Itoa(sess)
	case stepAdvRotateMin:
		d := m.state.rotateMin
		if d <= 0 {
			d = irconfig.DefaultRotateMinDur
		}
		m.input = d.String()
	case stepAdvRotateMax:
		d := m.state.rotateMax
		if d < m.state.rotateMin {
			d = m.state.rotateMin
		}
		if d <= 0 {
			d = irconfig.DefaultRotateMaxDur
		}
		m.input = d.String()
	case stepAdvFirewallBackend:
		selectByValue(m.state.firewallBackend)
	case stepAdvEngine:
		selectByValue(m.state.engine)
	case stepAdvCipher:
		selectByValue(m.state.cipher)
	case stepReview:
		// If file already exists, default cursor safely to "Go back".
		if _, exists := configFileExists(m.configDir, m.state.instance); exists {
			m.cursor = 1
		} else {
			m.cursor = 0
		}
	}
}

func (m wizardTUIModel) currentChoices() []choiceOption {
	switch m.step {
	case stepRole:
		return roleOptions
	case stepNetMode:
		return netModeOptions
	case stepPreferIPv6:
		return []choiceOption{
			{Value: "yes", Label: "Yes (Prefer IPv6)", Desc: "Use IPv6 as primary tunnel path and keep IPv4 as hot failover (Recommended)"},
			{Value: "no", Label: "No (Prefer IPv4)", Desc: "Use IPv4 as primary tunnel path and keep IPv6 as failover"},
		}
	case stepStealthMode:
		return stealthModeOptions
	case stepKharejCertChoice:
		opts := make([]choiceOption, 0, len(m.certs)+1)
		for i, c := range m.certs {
			opts = append(opts, choiceOption{
				Value: strconv.Itoa(i),
				Label: c.Domain,
				Desc:  c.CertPath,
			})
		}
		opts = append(opts, choiceOption{
			Value: "manual",
			Label: "Manual entry",
			Desc:  "Enter SNI domain, certificate PEM, and private key paths manually",
		})
		return opts
	case stepIranUTLS:
		return utlsOptions
	case stepIranZeroChatter:
		return []choiceOption{
			{Value: "yes", Label: "Yes (Zero-Idle-Chatter)", Desc: "Close idle tunnel sockets cleanly with zero periodic beacons (Recommended)"},
			{Value: "no", Label: "No (Keepalive)", Desc: "Keep tunnel sessions open continuously using randomized keepalives"},
		}
	case stepProfile:
		return profileOptions
	case stepFwdProto:
		return protoOptions
	case stepFwdMore:
		return []choiceOption{
			{Value: "no", Label: "No, continue", Desc: fmt.Sprintf("Proceed with %d configured forward(s)", len(m.state.forwards))},
			{Value: "yes", Label: "Yes, add another forward", Desc: "Add another local loopback TCP or UDP forward mapping"},
		}
	case stepStatusEnabled:
		return []choiceOption{
			{Value: "no", Label: "No", Desc: "Keep local JSON status HTTP server disabled"},
			{Value: "yes", Label: "Yes", Desc: "Enable loopback-only /status and /healthz telemetry for `paqet-ir manage`"},
		}
	case stepAdvancedPrompt:
		return []choiceOption{
			{Value: "no", Label: "No — use optimal v2 Guided defaults", Desc: "engine=v2, firewall=auto, cipher=auto (fast recommended path)"},
			{Value: "yes", Label: "Yes — configure advanced v2 options", Desc: "Customize Multi-Path, Anti-DPI Desync, Pool, Engine, Cipher, Firewall"},
		}
	case stepAdvDesyncStrategy:
		return desyncStrategyOptions
	case stepAdvDesyncPoisonMode:
		return desyncPoisonModeOptions
	case stepAdvMultipathMode:
		return multipathModeOptions
	case stepAdvMultipathBondDual:
		return []choiceOption{
			{Value: "yes", Label: "Yes (Bond IPv6 + IPv4)", Desc: "Use IPv6 and IPv4 paths simultaneously for active-active multi-path"},
			{Value: "no", Label: "No (Single family)", Desc: "Do not bond IPv6 and IPv4 simultaneously"},
		}
	case stepAdvFirewallBackend:
		return firewallBackendOptions
	case stepAdvEngine:
		return engineOptions
	case stepAdvCipher:
		return cipherOptions
	case stepReview:
		cfgPath, exists := configFileExists(m.configDir, m.state.instance)
		if exists {
			return []choiceOption{
				{Value: "save", Label: "Overwrite & Save configuration", Desc: "Replace existing " + cfgPath + " (mode 0600)"},
				{Value: "back", Label: "Go back (do not overwrite)", Desc: "Return to previous step without modifying existing file"},
			}
		}
		return []choiceOption{
			{Value: "save", Label: "Save configuration", Desc: "Validate and write " + cfgPath + " (mode 0600)"},
			{Value: "back", Label: "Go back to revise", Desc: "Return to previous step to adjust settings"},
		}
	default:
		return nil
	}
}

func (m wizardTUIModel) applyChoice(val string) (tea.Model, tea.Cmd) {
	m.errMsg = ""
	m.note = ""

	switch m.step {
	case stepRole:
		if m.state.role != val {
			// Reset role-specific state if user switched role via Esc.
			m.state = newWizardState()
			m.state.role = val
			m.manualCert = false
			m.draftFwd = irconfig.ForwardConfig{}
		}
		m.advanceNextPlanned()

	case stepNetMode:
		m.state.mode = val
		if val == irconfig.ModeIPv4 {
			m.state.preferIPv6 = false
		} else if val == irconfig.ModeIPv6 {
			m.state.preferIPv6 = true
		}
		if m.state.role == irconfig.RoleKharej {
			if (val == irconfig.ModeDual || val == irconfig.ModeIPv4) && m.hasSnap && m.snap.IPv4 != nil && m.snap.IPv4.LocalIP.IsValid() {
				m.state.localV4 = m.snap.IPv4.LocalIP.String()
			}
			if (val == irconfig.ModeDual || val == irconfig.ModeIPv6) && m.hasSnap && m.snap.IPv6 != nil && m.snap.IPv6.LocalIP.IsValid() {
				m.state.localV6 = m.snap.IPv6.LocalIP.String()
			}
		}
		m.advanceNextPlanned()

	case stepPreferIPv6:
		m.state.preferIPv6 = (val == "yes")
		m.advanceNextPlanned()

	case stepStealthMode:
		m.state.stealthMode = val
		m.advanceNextPlanned()

	case stepKharejCertChoice:
		if val == "manual" {
			m.manualCert = true
			m.advanceNextPlanned()
			return m, nil
		}
		idx, err := strconv.Atoi(val)
		if err != nil || idx < 0 || idx >= len(m.certs) {
			m.errMsg = "Invalid certificate selection"
			return m, nil
		}
		chosen := m.certs[idx]
		if m.prober != nil {
			if err := m.prober.FileReadable(chosen.CertPath); err != nil {
				m.errMsg = fmt.Sprintf("Certificate %q is not readable: %v", chosen.CertPath, err)
				return m, nil
			}
			if err := m.prober.FileReadable(chosen.KeyPath); err != nil {
				m.errMsg = fmt.Sprintf("Private key %q is not readable: %v", chosen.KeyPath, err)
				return m, nil
			}
		}
		m.manualCert = false
		m.state.sni = chosen.Domain
		m.state.certFile = chosen.CertPath
		m.state.keyFile = chosen.KeyPath
		m.advanceNextPlanned()

	case stepIranUTLS:
		m.state.utlsFingerprint = val
		m.advanceNextPlanned()

	case stepIranZeroChatter:
		m.state.zeroChatter = (val == "yes")
		m.advanceNextPlanned()

	case stepProfile:
		m.state.profile = val
		m.advanceNextPlanned()

	case stepFwdProto:
		m.draftFwd.Protocol = val
		m.advanceNextPlanned()

	case stepFwdMore:
		if val == "yes" {
			m.draftFwd = irconfig.ForwardConfig{}
			m.advanceTo(stepFwdName)
		} else {
			m.advanceNextPlanned()
		}

	case stepStatusEnabled:
		m.state.statusEnabled = (val == "yes")
		if !m.state.statusEnabled {
			m.state.statusListen = ""
		}
		m.advanceNextPlanned()

	case stepAdvancedPrompt:
		m.state.configureAdvanced = (val == "yes")
		m.advanceNextPlanned()

	case stepAdvDesyncStrategy:
		m.state.desyncStrategy = val
		m.advanceNextPlanned()

	case stepAdvDesyncPoisonMode:
		m.state.desyncPoisonMode = val
		m.advanceNextPlanned()

	case stepAdvMultipathMode:
		m.state.multipathMode = val
		if val != irconfig.MultipathModeOff && m.state.mode == irconfig.ModeDual {
			m.state.multipathBondDualStack = true
		}
		m.advanceNextPlanned()

	case stepAdvMultipathBondDual:
		m.state.multipathBondDualStack = (val == "yes")
		m.advanceNextPlanned()

	case stepAdvFirewallBackend:
		m.state.firewallBackend = val
		m.advanceNextPlanned()

	case stepAdvEngine:
		m.state.engine = val
		m.advanceNextPlanned()

	case stepAdvCipher:
		m.state.cipher = val
		m.advanceNextPlanned()

	case stepReview:
		if val == "back" {
			m.goBack()
			return m, nil
		}
		// Final validation check before exiting TUI to save.
		if _, err := m.state.buildConfig(); err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.confirmed = true
		return m, tea.Quit
	}

	return m, nil
}

func (m wizardTUIModel) submitInput() (tea.Model, tea.Cmd) {
	raw := strings.TrimSpace(m.input)
	m.errMsg = ""
	m.note = ""

	switch m.step {
	case stepIranToken:
		if raw == "" {
			if m.state.importedToken {
				m.state = newWizardState()
				m.state.role = irconfig.RoleIran
			}
			m.state.importedToken = false
			m.state.mtuClampNotes = nil
			m.advanceNextPlanned()
			return m, nil
		}
		tok, err := pairing.Decode(raw)
		if err != nil {
			m.errMsg = fmt.Sprintf("Invalid pairing token: %v", err)
			return m, nil
		}
		m.state.applyImportedToken(tok, m.snap, m.hasSnap)
		m.note = fmt.Sprintf("Imported pairing token: instance=%s mode=%s stealth=%s engine=%s port=%d",
			tok.Instance, tok.Mode, m.state.stealthMode, m.state.engine, tok.TunnelPort)
		m.advanceNextPlanned()

	case stepInstance:
		if err := validateInstanceSlug(raw); err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.instance = raw
		m.advanceNextPlanned()

	case stepKharejLocalV4:
		ip, err := validateIPv4Addr(raw)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.localV4 = ip
		m.advanceNextPlanned()

	case stepKharejLocalV6:
		ip, err := validateIPv6Addr(raw)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.localV6 = ip
		m.advanceNextPlanned()

	case stepKharejTunnelPort:
		port, warn, err := validateKharejTunnelPort(raw, m.occupied)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.tunnelPort = port
		if warn != "" {
			m.note = "Warning: " + warn
		}
		m.advanceNextPlanned()

	case stepIranTunnelPort:
		port, err := parsePort(raw)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.tunnelPort = port
		m.advanceNextPlanned()

	case stepSNI:
		if err := validateSNI(raw); err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.sni = raw
		m.advanceNextPlanned()

	case stepKharejCertFile:
		if raw == "" {
			m.errMsg = "Certificate path is required"
			return m, nil
		}
		if m.prober != nil {
			if err := m.prober.FileReadable(raw); err != nil {
				m.errMsg = fmt.Sprintf("Cannot read %q: %v", raw, err)
				return m, nil
			}
		}
		m.state.certFile = raw
		m.advanceNextPlanned()

	case stepKharejKeyFile:
		if raw == "" {
			m.errMsg = "Private key path is required"
			return m, nil
		}
		if m.prober != nil {
			if err := m.prober.FileReadable(raw); err != nil {
				m.errMsg = fmt.Sprintf("Cannot read %q: %v", raw, err)
				return m, nil
			}
		}
		m.state.keyFile = raw
		m.advanceNextPlanned()

	case stepKharejFallbackAddr:
		normalized, err := validateOptionalHostPort(raw)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.fallbackAddr = normalized
		m.advanceNextPlanned()

	case stepIranPSK:
		if _, err := irconfig.DecodePSK(raw); err != nil {
			m.errMsg = fmt.Sprintf("Invalid PSK: %v", err)
			return m, nil
		}
		m.state.psk = raw
		m.advanceNextPlanned()

	case stepIranIPv6Rotation:
		defCIDR := ""
		if m.hasSnap && m.snap.IPv6 != nil && m.snap.IPv6.SupportsIPv6Rotation() {
			if pfx, ok := m.snap.IPv6.LocalPrefix(); ok {
				defCIDR = pfx.String()
			}
		}
		cidr, err := validateIPv6RotationCIDR(raw, defCIDR)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.ipv6RotationCIDR = cidr
		m.advanceNextPlanned()

	case stepKharejAllowedTargets:
		targets, err := validateAllowedTargetsInput(raw)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.allowedTargets = targets
		m.advanceNextPlanned()

	case stepPeerIPv4:
		ip, err := validateIPv4Addr(raw)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.peerV4 = ip
		m.advanceNextPlanned()

	case stepPeerIPv6:
		ip, err := validateIPv6Addr(raw)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.peerV6 = ip
		m.advanceNextPlanned()

	case stepFwdName:
		if raw == "" {
			m.errMsg = "Forward name is required (e.g. vless-main)"
			return m, nil
		}
		for _, f := range m.state.forwards {
			if f.Name == raw {
				m.errMsg = fmt.Sprintf("Forward name %q is already used", raw)
				return m, nil
			}
		}
		m.draftFwd.Name = raw
		m.advanceNextPlanned()

	case stepFwdListen:
		usedListen := make(map[string]struct{}, len(m.state.forwards))
		for _, f := range m.state.forwards {
			usedListen[f.Protocol+":"+f.Listen] = struct{}{}
		}
		ap, err := validateForwardListen(raw, m.draftFwd.Protocol, usedListen, m.occupied)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.draftFwd.Listen = ap.String()
		m.advanceNextPlanned()

	case stepFwdTarget:
		ap, err := parseBridgeEndpoint(raw)
		if err != nil {
			m.errMsg = fmt.Sprintf("Invalid target address: %v", err)
			return m, nil
		}
		m.draftFwd.Target = ap.String()
		m.state.forwards = append(m.state.forwards, m.draftFwd)
		m.draftFwd = irconfig.ForwardConfig{}
		m.advanceTo(stepFwdMore)

	case stepStatusListen:
		var kharejPort uint16
		if m.state.role == irconfig.RoleKharej {
			kharejPort = m.state.tunnelPort
		}
		usedTCP := make(map[netip.AddrPort]struct{})
		for _, f := range m.state.forwards {
			if f.Protocol == irconfig.ProtoTCP {
				if ap, err := netip.ParseAddrPort(f.Listen); err == nil {
					usedTCP[ap] = struct{}{}
				}
			}
		}
		ap, err := validateStatusListen(raw, kharejPort, usedTCP, m.occupied)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.statusListen = ap.String()
		m.advanceNextPlanned()

	case stepAdvDesyncPoisonTTL:
		n, err := validateIntRange(raw, irconfig.DefaultDesyncPoisonTTL, irconfig.MinDesyncPoisonTTL, irconfig.MaxDesyncPoisonTTL)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.desyncPoisonTTL = n
		m.advanceNextPlanned()

	case stepAdvMultipathIPv6Stripes:
		n, err := validateIntRange(raw, 2, 1, irconfig.MaxIPv6Stripes)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.multipathIPv6Stripes = n
		m.advanceNextPlanned()

	case stepAdvPoolSessions:
		n, err := validateIntRange(raw, irconfig.DefaultPoolSessions, 1, 8)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.poolSessions = n
		m.advanceNextPlanned()

	case stepAdvRotateMin:
		d, err := validateDurationMin(raw, irconfig.DefaultRotateMinDur, time.Minute)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.rotateMin = d
		if m.state.rotateMax < d {
			m.state.rotateMax = d
		}
		m.advanceNextPlanned()

	case stepAdvRotateMax:
		defMax := irconfig.DefaultRotateMaxDur
		if defMax < m.state.rotateMin {
			defMax = m.state.rotateMin
		}
		d, err := validateDurationMin(raw, defMax, m.state.rotateMin)
		if err != nil {
			m.errMsg = err.Error()
			return m, nil
		}
		m.state.rotateMax = d
		m.advanceNextPlanned()
	}

	return m, nil
}

// View renders the Bubble Tea setup wizard interface.
func (m wizardTUIModel) View() string {
	w := m.width
	if w < 64 {
		w = 64
	}

	var sections []string
	sections = append(sections, m.renderHeader(w))
	sections = append(sections, m.renderTopologyBar(w))

	if m.note != "" {
		sections = append(sections, "  "+m.theme.healthy.Render("✓ "+m.note))
	}

	if m.step == stepReview {
		sections = append(sections, m.renderReviewCard(w))
	} else {
		sections = append(sections, m.renderStepCard(w))
	}

	body := strings.Join(sections, "\n")
	footer := m.renderFooter(w)

	bodyLines := strings.Count(body, "\n") + 1
	footerLines := strings.Count(footer, "\n") + 1
	pad := m.height - bodyLines - footerLines
	if pad > 0 {
		body += strings.Repeat("\n", pad)
	}
	return body + "\n" + footer
}

func (m wizardTUIModel) renderHeader(w int) string {
	cur, total := m.stepProgress()

	barWidth := 12
	filled := 0
	if total > 0 {
		filled = (cur * barWidth) / total
		if filled < 1 {
			filled = 1
		}
		if filled > barWidth {
			filled = barWidth
		}
	}
	bar := m.theme.progFilled.Render(strings.Repeat("█", filled)) +
		m.theme.progEmpty.Render(strings.Repeat("░", barWidth-filled))
	stepLabel := m.theme.accent.Render(fmt.Sprintf("Step %d/%d", cur, total))
	right := stepLabel + " " + m.theme.divider.Render("[") + bar + m.theme.divider.Render("]")

	brand := m.theme.brand.Render("PAQET-IR INIT")
	maxDirW := w - lipgloss.Width(brand) - lipgloss.Width(right) - 5
	left := brand
	if maxDirW >= 8 {
		left += " " + m.theme.muted.Render(truncateStr(m.configDir, maxDirW))
	}

	gap := w - lipgloss.Width(left) - lipgloss.Width(right) - 2
	if gap < 2 {
		gap = 2
	}
	return m.theme.headerBar.Width(w).Render(left + strings.Repeat(" ", gap) + right)
}

func (m wizardTUIModel) renderTopologyBar(w int) string {
	sep := m.theme.divider.Render(" │ ")
	var chips []string

	if !m.hasSnap {
		chips = append(chips, m.theme.warn.Render("▲ topology: auto-detect unavailable"))
	} else {
		if m.snap.IPv4 != nil {
			chips = append(chips, m.theme.text.Render(fmt.Sprintf("IPv4 %s/%d (%s)", m.snap.IPv4.LocalIP, m.snap.IPv4.PrefixLen, m.snap.IPv4.InterfaceName)))
		} else {
			chips = append(chips, m.theme.muted.Render("IPv4 none"))
		}

		if m.snap.IPv6 != nil {
			chips = append(chips, m.theme.text.Render(fmt.Sprintf("IPv6 %s/%d (%s)", m.snap.IPv6.LocalIP, m.snap.IPv6.PrefixLen, m.snap.IPv6.InterfaceName)))
			if m.snap.IPv6.SupportsIPv6Rotation() {
				chips = append(chips, m.theme.healthy.Render("/64 rot:OK"))
			} else if m.snap.IPv6.PrefixLen > 0 {
				chips = append(chips, m.theme.warn.Render(fmt.Sprintf("/%d rot:off", m.snap.IPv6.PrefixLen)))
			}
		} else {
			chips = append(chips, m.theme.muted.Render("IPv6 none"))
		}

		if m.snap.IPv4 != nil && m.snap.IPv6 != nil && m.snap.IPv4.InterfaceName != m.snap.IPv6.InterfaceName {
			chips = append(chips, m.theme.accent.Render("split-NIC"))
		}
	}

	if m.occupiedErr != nil {
		chips = append(chips, m.theme.warn.Render("sockets: scan err"))
	} else {
		chips = append(chips, m.theme.muted.Render(fmt.Sprintf("occupied:%d", len(m.occupied))))
	}

	return m.theme.topoBar.Width(w).Render(strings.Join(chips, sep))
}

func (m wizardTUIModel) stepMeta() (section, title, placeholder, help string) {
	roleTag := "SETUP"
	if m.state.role == irconfig.RoleKharej {
		roleTag = "KHAREJ"
	} else if m.state.role == irconfig.RoleIran {
		roleTag = "IRAN"
	}

	switch m.step {
	case stepRole:
		return "NODE ROLE", "Select node role for this server", "",
			"Run Kharej setup on your foreign exit server first to generate a pairing token, then paste that token during Iran setup."
	case stepIranToken:
		return roleTag + " · PAIRING", "Paste Kharej pairing token (or press Enter for manual setup)", "paqet-ir://... (leave empty for manual)",
			"Pasting the paqet-ir:// token auto-fills peer IPs, tunnel port, SNI, PSK, stealth mode, transport engine, cipher, and multipath settings. Leave empty to configure every field manually."
	case stepInstance:
		return roleTag + " · IDENTITY", "Instance slug", "e.g. edge-eu",
			"Short lowercase identifier (a-z, 0-9, _, -, max 32 chars). Saves to <config-dir>/<instance>.yaml and maps to systemd unit paqet-ir@<instance>.service."
	case stepNetMode:
		return roleTag + " · NETWORK", "Select network IP family mode", "",
			"Dual-stack is recommended when both IPv4 and IPv6 are available so paqet-ir can fail over or bond paths automatically."
	case stepPreferIPv6:
		return roleTag + " · NETWORK", "Prefer IPv6 over IPv4 in dual-stack mode?", "",
			"Chooses which IP family carries primary sessions while keeping the secondary family warm for automatic failover."
	case stepKharejLocalV4:
		return roleTag + " · NETWORK", "Kharej public IPv4 address (for pairing token)", "e.g. 198.51.100.20",
			"Reachable public IPv4 of this Kharej server. Embedded into the pairing token so your Iran node knows where to connect."
	case stepKharejLocalV6:
		return roleTag + " · NETWORK", "Kharej public IPv6 address (for pairing token)", "e.g. 2001:db8::20",
			"Reachable public IPv6 of this Kharej server. Embedded into the pairing token so your Iran node knows where to connect."
	case stepKharejTunnelPort:
		return roleTag + " · NETWORK", "Kharej tunnel TCP port (1-65535)", "e.g. 9443 (append '!' to force override)",
			"Public TCP port Kharej listens on for incoming Iran tunnel handshakes. Checked live against occupied sockets (3x-ui, Caddy, SSH); append '!' (e.g. 443!) only when intentionally sharing with a decoy fallback."
	case stepIranTunnelPort:
		return roleTag + " · NETWORK", "Kharej tunnel TCP port (1-65535)", "e.g. 9443",
			"Remote TCP port that your Kharej paqet-ir server listens on for tunnel connections."
	case stepStealthMode:
		return roleTag + " · STEALTH", "Select stealth wire mode", "",
			"auto uses real TLS 1.3 and falls back to zero-SYN stateless PSK automatically if SYN/TLS is disrupted. stateless_psk requires no certificate or SNI."
	case stepKharejCertChoice:
		return roleTag + " · TLS", "Select TLS certificate for real TLS 1.3 camouflage", "",
			"Discovered ACME certificates from Caddy storage. Choosing a valid cert lets active probes see a genuine TLS 1.3 handshake."
	case stepSNI:
		return roleTag + " · TLS", "TLS SNI domain (FQDN)", "e.g. edge.example.net",
			"Fully-qualified domain name matching your Kharej TLS certificate; sent in the TLS 1.3 ClientHello SNI extension."
	case stepKharejCertFile:
		return roleTag + " · TLS", "TLS certificate PEM file path", "e.g. /etc/paqet-ir/certs/site.crt",
			"Absolute path to your fullchain PEM certificate file. Verified for readability right now."
	case stepKharejKeyFile:
		return roleTag + " · TLS", "TLS private key PEM file path", "e.g. /etc/paqet-ir/certs/site.key",
			"Absolute path to your private key PEM file (mode 0600 recommended). Verified for readability right now."
	case stepKharejFallbackAddr:
		return roleTag + " · TLS", "Optional decoy fallback address (leave empty for built-in TLS 404)", "e.g. 443 or 127.0.0.1:8443",
			"Unauthenticated/active-probe TLS connections are transparently proxied to this web server. Enter a bare port (443 -> 127.0.0.1:443), host:port, or leave empty for a built-in TLS 404."
	case stepIranPSK:
		return roleTag + " · STEALTH", "Pre-shared key (32-byte base64 or 64-char hex)", "paste PSK from Kharej YAML",
			"Shared 32-byte secret used to authenticate tunnel handshakes and derive session keys. Must exactly match Kharej stealth.psk."
	case stepIranUTLS:
		return roleTag + " · STEALTH", "Select uTLS ClientHello browser fingerprint", "",
			"Impersonates the exact TLS 1.3 cipher suites, extensions, and JA3/JA4 fingerprint of a mainstream desktop browser."
	case stepIranZeroChatter:
		return roleTag + " · STEALTH", "Enable Zero-Idle-Chatter mode?", "",
			"Tears down idle tunnel flows cleanly after inactivity so no periodic keepalive heartbeat packets leak to traffic classifiers."
	case stepIranIPv6Rotation:
		return roleTag + " · IPV6 ROTATION", "IPv6 source rotation CIDR (/64..128 or \"none\")", "e.g. 2001:db8:a:b::/64 or none",
			"Rotates outgoing IPv6 source addresses across your routed /64 prefix to defeat per-IP DPI throttling. Press Enter to accept the detected /64 or type \"none\" to disable."
	case stepKharejAllowedTargets:
		return roleTag + " · ACCESS CONTROL", "Allowed Kharej loopback target endpoints (optional)", "e.g. 28001 or 127.0.0.1:28001,[::1]:28002 (empty = any loopback)",
			"Fail-closed whitelist of local endpoints Iran forwards may reach. Bare port numbers auto-normalize (e.g. 2053 -> 127.0.0.1:2053); full IP:port (including [::1]:port) also accepted. Empty allows any loopback target."
	case stepProfile:
		return roleTag + " · TRANSPORT", "Select transport performance profile", "",
			"Tunes pacing, window sizes, and Reed-Solomon FEC. balanced is optimal for daily multi-user relays; rescue activates aggressive 10:3 FEC under severe loss."
	case stepPeerIPv4:
		if m.state.role == irconfig.RoleKharej {
			return roleTag + " · PEER", "Iran peer public IPv4 address", "e.g. 203.0.113.10",
				"Public IPv4 of your Iran relay node. Strictly required to scope kernel BPF filters and eBPF/nftables TCP RST suppression."
		}
		return roleTag + " · PEER", "Kharej peer public IPv4 address", "e.g. 198.51.100.20",
			"Public IPv4 of your Kharej exit server."
	case stepPeerIPv6:
		if m.state.role == irconfig.RoleKharej {
			return roleTag + " · PEER", "Iran peer public IPv6 address", "e.g. 2001:db8:1::1",
				"Public IPv6 of your Iran relay node. Strictly required to scope kernel BPF filters and eBPF/nftables TCP RST suppression."
		}
		return roleTag + " · PEER", "Kharej peer public IPv6 address", "e.g. 2001:db8:2::20",
			"Public IPv6 of your Kharej exit server."
	case stepFwdName:
		return roleTag + " · FORWARDS", "Forward mapping name", "e.g. vless-main",
			iranForwardFlowHelp + "\nGive this loopback forward a short unique name (used in 3x-ui outbound tags and status telemetry)."
	case stepFwdProto:
		return roleTag + " · FORWARDS", "Forward protocol", "",
			iranForwardFlowHelp + "\nUse TCP for Xray VLESS/VMess/Trojan streams or UDP for DNS/QUIC/WireGuard."
	case stepFwdListen:
		return roleTag + " · FORWARDS", "Iran local loopback listen address", "e.g. 18001 or 127.0.0.1:18001 or [::1]:18001",
			iranForwardFlowHelp + "\nLocal port on Iran where your Iran Xray outbound connects. Bare port (e.g. 18001) auto-normalizes to 127.0.0.1:18001; checked live against occupied sockets."
	case stepFwdTarget:
		return roleTag + " · FORWARDS", "Kharej loopback target address", "e.g. 28001 or 127.0.0.1:28001 or [::1]:28001",
			iranForwardFlowHelp + "\nLoopback port on Kharej where your Kharej Xray inbound listens. Bare port (e.g. 28001) auto-normalizes to 127.0.0.1:28001."
	case stepFwdMore:
		return roleTag + " · FORWARDS", "Add another loopback forward?", "",
			iranForwardFlowHelp + "\nYou can forward multiple TCP and/or UDP services through the same encrypted tunnel."
	case stepStatusEnabled:
		return roleTag + " · TELEMETRY", "Enable loopback-only JSON status endpoint?", "",
			"Exposes local /status and /healthz endpoints on 127.0.0.1 / ::1 for `paqet-ir manage` live dashboard (never bound publicly)."
	case stepStatusListen:
		return roleTag + " · TELEMETRY", "Status loopback listen address", "e.g. 19101 or 127.0.0.1:19101 or [::1]:19101",
			"Strictly loopback-only port for live telemetry. Bare port (e.g. 19101) auto-normalizes to 127.0.0.1:19101; checked live against occupied sockets and forwards."
	case stepAdvancedPrompt:
		return roleTag + " · ADVANCED V2", "Configure advanced v2 options (Multi-Path, Anti-DPI Desync, Engine, Cipher, Firewall)?", "",
			"Guided defaults already enable v2 irproto engine, auto eBPF/nftables RST guard, and auto hardware AEAD cipher. Choose Yes only if you want custom tuning."
	case stepAdvDesyncStrategy:
		return roleTag + " · ADVANCED V2", "Select Anti-DPI desync strategy", "",
			"Applies raw-packet ClientHello splitting or decoy injection to bypass stateful SNI/TLS DPI middleboxes."
	case stepAdvDesyncPoisonMode:
		return roleTag + " · ADVANCED V2", "Select TTL poison decoy mode", "",
			"Choose whether the fake ClientHello decoy expires via low IP TTL/HopLimit or is dropped at Kharej via bad TCP checksum."
	case stepAdvDesyncPoisonTTL:
		return roleTag + " · ADVANCED V2", "Decoy poison TTL / HopLimit (1-16)", "default: 5",
			"Hop limit for ttl_poison decoys (1..16). Values 3-6 usually cross ISP DPI middleboxes while expiring safely before reaching Kharej."
	case stepAdvMultipathMode:
		return roleTag + " · ADVANCED V2", "Select Active-Active Multi-Path mode", "",
			"Stripes or duplicates packets across IPv6/IPv4 or multiple /64 source addresses. Kharej embeds this choice in its pairing token."
	case stepAdvMultipathBondDual:
		return roleTag + " · ADVANCED V2", "Bond IPv6 and IPv4 simultaneously (bond_dual_stack)?", "",
			"Uses both IPv6 and IPv4 links concurrently when dual-stack peers are configured."
	case stepAdvMultipathIPv6Stripes:
		return roleTag + " · ADVANCED V2", "IPv6 /64 source stripes (1-4)", "default: 2",
			"Number of concurrent distinct source IPv6 addresses rotated from " + m.state.ipv6RotationCIDR + " (1..4)."
	case stepAdvPoolSessions:
		return roleTag + " · ADVANCED V2", "Pool concurrent sessions (1-8)", "default: 2",
			"Number of parallel encrypted tunnel sessions in the pool. 2 is balanced for most servers; higher counts spread load across flows."
	case stepAdvRotateMin:
		return roleTag + " · ADVANCED V2", "Session rotation minimum duration (>= 1m)", "default: 20m",
			"Minimum lifetime before proactively rotating a tunnel session to a fresh ephemeral port/IPv6 (Go duration syntax: e.g. 15m, 20m)."
	case stepAdvRotateMax:
		return roleTag + " · ADVANCED V2", fmt.Sprintf("Session rotation maximum duration (>= %s)", m.state.rotateMin), "default: 45m",
			"Maximum lifetime before forced session rotation; actual interval is randomized uniformly between min and max."
	case stepAdvFirewallBackend:
		return roleTag + " · ADVANCED V2", "Select firewall TCP RST-guard backend", "",
			"Prevents the Linux kernel from sending RST packets for raw shadow TCP sockets. auto prefers eBPF TCX and falls back to isolated nftables."
	case stepAdvEngine:
		return roleTag + " · ADVANCED V2", "Select transport engine", "",
			"v2 is the native high-speed irproto engine (BBRv2 pacing, SACK, Multi-Path). Both Kharej and Iran must match."
	case stepAdvCipher:
		return roleTag + " · ADVANCED V2", "Select stealth AEAD cipher", "",
			"auto selects AES-128-GCM on AES-NI CPUs and ChaCha20-Poly1305 otherwise. Propagated in Kharej pairing token."
	}
	return roleTag, "", "", ""
}

func (m wizardTUIModel) liveInputHint() (hint string, isErr bool) {
	raw := strings.TrimSpace(m.input)
	if raw == "" {
		return "", false
	}

	switch m.step {
	case stepKharejTunnelPort:
		port, warn, err := validateKharejTunnelPort(raw, m.occupied)
		if err != nil {
			if strings.Contains(err.Error(), "already in use") {
				return "▲ " + err.Error(), true
			}
			return "", false
		}
		if warn != "" {
			return "▲ " + warn, false
		}
		return fmt.Sprintf("✓ TCP port %d is available", port), false

	case stepFwdListen:
		usedListen := make(map[string]struct{}, len(m.state.forwards))
		for _, f := range m.state.forwards {
			usedListen[f.Protocol+":"+f.Listen] = struct{}{}
		}
		ap, err := validateForwardListen(raw, m.draftFwd.Protocol, usedListen, m.occupied)
		if err != nil {
			if strings.Contains(err.Error(), "conflicts") || strings.Contains(err.Error(), "already configured") {
				return "▲ " + err.Error(), true
			}
			return "", false
		}
		if isAllDigits(raw) {
			return fmt.Sprintf("→ normalizes to %s (%s available)", ap.String(), m.draftFwd.Protocol), false
		}
		return fmt.Sprintf("✓ %s (%s) available", ap.String(), m.draftFwd.Protocol), false

	case stepFwdTarget:
		if isAllDigits(raw) {
			if ap, err := parseBridgeEndpoint(raw); err == nil {
				return fmt.Sprintf("→ normalizes to %s", ap.String()), false
			}
		}

	case stepKharejAllowedTargets:
		if targets, err := validateAllowedTargetsInput(raw); err == nil && len(targets) > 0 {
			return fmt.Sprintf("→ normalized: %s", strings.Join(targets, ", ")), false
		}

	case stepKharejFallbackAddr:
		if isAllDigits(raw) {
			if norm, err := validateOptionalHostPort(raw); err == nil && norm != "" {
				return fmt.Sprintf("→ normalizes to %s", norm), false
			}
		}

	case stepStatusListen:
		var kharejPort uint16
		if m.state.role == irconfig.RoleKharej {
			kharejPort = m.state.tunnelPort
		}
		usedTCP := make(map[netip.AddrPort]struct{})
		for _, f := range m.state.forwards {
			if f.Protocol == irconfig.ProtoTCP {
				if ap, err := netip.ParseAddrPort(f.Listen); err == nil {
					usedTCP[ap] = struct{}{}
				}
			}
		}
		ap, err := validateStatusListen(raw, kharejPort, usedTCP, m.occupied)
		if err != nil {
			if strings.Contains(err.Error(), "collides") || strings.Contains(err.Error(), "conflicts") {
				return "▲ " + err.Error(), true
			}
			return "", false
		}
		if isAllDigits(raw) {
			return fmt.Sprintf("→ normalizes to %s (available)", ap.String()), false
		}
		return fmt.Sprintf("✓ %s available", ap.String()), false
	}

	return "", false
}

func (m wizardTUIModel) renderStepCard(w int) string {
	section, title, placeholder, help := m.stepMeta()
	cardW := w - 4
	if cardW < 56 {
		cardW = 56
	}
	innerW := cardW - 6

	var b strings.Builder
	b.WriteString(m.theme.sectionTag.Render(section))
	b.WriteString("\n")
	b.WriteString(m.theme.title.Render(title))
	b.WriteString("\n\n")

	// Show already-configured forwards summary during Iran forward steps.
	if (m.step == stepFwdName || m.step == stepFwdProto || m.step == stepFwdListen || m.step == stepFwdTarget || m.step == stepFwdMore) &&
		len(m.state.forwards) > 0 {
		b.WriteString(m.theme.muted.Render(fmt.Sprintf("Configured forwards (%d):", len(m.state.forwards))))
		b.WriteString("\n")
		for i, f := range m.state.forwards {
			b.WriteString(m.theme.healthy.Render(fmt.Sprintf("  %d) %s [%s] %s -> %s", i+1, f.Name, f.Protocol, f.Listen, f.Target)))
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	// Show MTU clamp notices if token imported with constrained local link.
	if m.step == stepIranIPv6Rotation || (m.step == stepProfile && len(m.state.mtuClampNotes) > 0) {
		for _, n := range m.state.mtuClampNotes {
			b.WriteString(m.theme.warn.Render("▲ " + n))
			b.WriteString("\n")
		}
		if len(m.state.mtuClampNotes) > 0 {
			b.WriteString("\n")
		}
	}

	if m.isChoiceStep(m.step) {
		opts := m.currentChoices()
		maxLabel := 0
		for _, opt := range opts {
			if len(opt.Label) > maxLabel {
				maxLabel = len(opt.Label)
			}
		}
		if maxLabel > 24 {
			maxLabel = 24
		}

		for i, opt := range opts {
			selected := i == m.cursor
			num := fmt.Sprintf("%d)", i+1)
			label := padRightStr(opt.Label, maxLabel)
			descBudget := innerW - len(num) - maxLabel - 8
			if descBudget < 16 {
				descBudget = 16
			}
			desc := truncateStr(opt.Desc, descBudget)

			if selected {
				line := fmt.Sprintf(" %s %s  %s ", num, label, desc)
				b.WriteString(m.theme.accent.Render("▍") + m.theme.rowSelect.Render(line))
			} else {
				b.WriteString("  " + m.theme.accent.Render(num) + " " + m.theme.rowNormal.Render(label) + "  " + m.theme.muted.Render(desc))
			}
			b.WriteString("\n")
		}
	} else {
		// Text input box.
		display := m.input
		var rendered string
		if display == "" {
			rendered = m.theme.accent.Render("█") + " " + m.theme.muted.Render(placeholder)
		} else {
			rendered = m.theme.text.Render(display) + m.theme.accent.Render("█")
		}
		boxStyle := m.theme.inputBox
		if m.errMsg != "" {
			boxStyle = m.theme.inputBoxErr
		}
		b.WriteString(boxStyle.Width(innerW).Render(rendered))
		b.WriteString("\n")

		if hint, isErr := m.liveInputHint(); hint != "" && m.errMsg == "" {
			if isErr {
				b.WriteString(m.theme.err.Render("  " + hint))
			} else {
				b.WriteString(m.theme.healthy.Render("  " + hint))
			}
			b.WriteString("\n")
		}
	}

	if m.errMsg != "" {
		b.WriteString("\n")
		b.WriteString(m.theme.err.Render("✕ " + m.errMsg))
		b.WriteString("\n")
	}

	if help != "" {
		b.WriteString("\n")
		helpLines := wrapText(help, innerW-4)
		b.WriteString(m.theme.helpCard.Width(innerW).Render(m.theme.muted.Render(helpLines)))
	}

	return "\n" + lipgloss.NewStyle().Padding(0, 2).Render(m.theme.card.Width(cardW).Render(b.String()))
}

func (m wizardTUIModel) renderReviewCard(w int) string {
	cardW := w - 4
	if cardW < 56 {
		cardW = 56
	}
	innerW := cardW - 6

	cfgPath, exists := configFileExists(m.configDir, m.state.instance)

	var b strings.Builder
	b.WriteString(m.theme.sectionTag.Render("REVIEW & CONFIRM"))
	b.WriteString("\n")
	b.WriteString(m.theme.title.Render(fmt.Sprintf("Configuration Summary · %s (%s)", m.state.instance, m.state.role)))
	b.WriteString("\n\n")

	if exists {
		warnText := fmt.Sprintf("▲ WARNING: %s already exists and will be overwritten if you confirm!", cfgPath)
		b.WriteString(m.theme.warnCard.Width(innerW).Render(m.theme.warn.Render(warnText)))
		b.WriteString("\n\n")
	}

	row := func(k, v string) {
		b.WriteString(m.theme.muted.Render(fmt.Sprintf("%-18s ", k+":")) + m.theme.text.Render(v) + "\n")
	}

	row("Config file", cfgPath+" (mode 0600)")
	row("Role / Instance", fmt.Sprintf("%s / %s", m.state.role, m.state.instance))

	netDesc := m.state.mode
	if m.state.mode == irconfig.ModeDual {
		if m.state.preferIPv6 {
			netDesc += " (prefer IPv6)"
		} else {
			netDesc += " (prefer IPv4)"
		}
	}
	row("Network mode", netDesc)

	var peers []string
	if m.state.peerV4 != "" && (m.state.mode == irconfig.ModeDual || m.state.mode == irconfig.ModeIPv4) {
		peers = append(peers, "v4="+m.state.peerV4)
	}
	if m.state.peerV6 != "" && (m.state.mode == irconfig.ModeDual || m.state.mode == irconfig.ModeIPv6) {
		peers = append(peers, "v6="+m.state.peerV6)
	}
	row("Peer endpoint", fmt.Sprintf("%s  port=%d/tcp", strings.Join(peers, " "), m.state.tunnelPort))

	stealthDesc := fmt.Sprintf("mode=%s  cipher=%s", m.state.stealthMode, m.state.cipher)
	if m.state.sni != "" && m.state.stealthMode != irconfig.StealthModeStatelessPSK {
		stealthDesc += "  sni=" + m.state.sni
	}
	row("Stealth", stealthDesc)

	if m.state.role == irconfig.RoleKharej && m.state.stealthMode != irconfig.StealthModeStatelessPSK {
		row("TLS Cert / Key", fmt.Sprintf("%s  /  %s", m.state.certFile, m.state.keyFile))
		if m.state.fallbackAddr != "" {
			row("Decoy fallback", m.state.fallbackAddr)
		}
	}

	if m.state.role == irconfig.RoleIran {
		desyncDesc := m.state.desyncStrategy
		if desyncDesc == "" {
			desyncDesc = irconfig.DesyncStrategyNone
		}
		if desyncDesc == irconfig.DesyncStrategyTTLPoison {
			desyncDesc = fmt.Sprintf("ttl_poison (%s, ttl=%d)", m.state.desyncPoisonMode, m.state.desyncPoisonTTL)
		}
		row("Anti-DPI desync", desyncDesc)
	}

	mpDesc := m.state.multipathMode
	if mpDesc == "" || mpDesc == irconfig.MultipathModeOff {
		mpDesc = "off"
	} else {
		var mpParts []string
		mpParts = append(mpParts, mpDesc)
		if m.state.role == irconfig.RoleIran && m.state.mode == irconfig.ModeDual && m.state.multipathBondDualStack {
			mpParts = append(mpParts, "bond_dual_stack")
		}
		if m.state.role == irconfig.RoleIran && m.state.ipv6RotationCIDR != "" {
			stripes := m.state.multipathIPv6Stripes
			if stripes <= 0 {
				stripes = 2
			}
			mpParts = append(mpParts, fmt.Sprintf("ipv6_stripes=%d", stripes))
		}
		mpDesc = strings.Join(mpParts, ", ")
	}
	row("Transport", fmt.Sprintf("engine=%s  profile=%s  multipath=%s", m.state.engine, m.state.profile, mpDesc))
	row("Firewall", "backend="+m.state.firewallBackend)

	if m.state.role == irconfig.RoleKharej {
		if len(m.state.allowedTargets) > 0 {
			row("Allowed targets", strings.Join(m.state.allowedTargets, ", "))
		} else {
			row("Allowed targets", "any loopback (127.0.0.1 / ::1)")
		}
	} else {
		if m.state.ipv6RotationCIDR != "" {
			row("IPv6 rotation", m.state.ipv6RotationCIDR)
		}
		row("Pool", fmt.Sprintf("%d sessions  rotate=%s..%s", m.state.poolSessions, m.state.rotateMin, m.state.rotateMax))
		fwdParts := make([]string, len(m.state.forwards))
		for i, f := range m.state.forwards {
			fwdParts[i] = fmt.Sprintf("%s[%s] %s->%s", f.Name, f.Protocol, f.Listen, f.Target)
		}
		row("Forwards", strings.Join(fwdParts, "; "))
	}

	if m.state.statusEnabled {
		row("Status endpoint", "enabled ("+m.state.statusListen+")")
	} else {
		row("Status endpoint", "disabled")
	}

	b.WriteString("\n")
	opts := m.currentChoices()
	for i, opt := range opts {
		selected := i == m.cursor
		num := fmt.Sprintf("%d)", i+1)
		if selected {
			line := fmt.Sprintf(" %s %-30s %s ", num, opt.Label, opt.Desc)
			b.WriteString(m.theme.accent.Render("▍") + m.theme.rowSelect.Render(line))
		} else {
			b.WriteString("  " + m.theme.accent.Render(num) + " " + m.theme.rowNormal.Render(padRightStr(opt.Label, 30)) + " " + m.theme.muted.Render(opt.Desc))
		}
		b.WriteString("\n")
	}

	if m.errMsg != "" {
		b.WriteString("\n")
		b.WriteString(m.theme.err.Render("✕ " + m.errMsg))
		b.WriteString("\n")
	}

	return "\n" + lipgloss.NewStyle().Padding(0, 2).Render(m.theme.card.Width(cardW).Render(b.String()))
}

func (m wizardTUIModel) renderFooter(w int) string {
	hint := func(k, label string) string {
		return m.theme.keyHint.Render(k) + " " + m.theme.keyLabel.Render(label)
	}
	sep := m.theme.divider.Render("  ·  ")

	var parts []string
	if m.isChoiceStep(m.step) {
		parts = append(parts, hint("↑/↓/j/k", "move"), hint("1-9", "quick select"), hint("Enter", "confirm"))
	} else {
		parts = append(parts, hint("Enter", "submit"), hint("Ctrl+U", "clear"))
	}
	if len(m.history) > 0 {
		parts = append(parts, hint("Esc", "back"))
	}
	parts = append(parts, hint("Ctrl+C", "abort"))

	return m.theme.footerBar.Width(w).Render(strings.Join(parts, sep))
}

func padRightStr(s string, width int) string {
	if len(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-len(s))
}

func truncateStr(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	if max <= 1 {
		return s[:max]
	}
	return s[:max-1] + "…"
}

func wrapText(text string, width int) string {
	if width < 20 {
		return text
	}
	var out []string
	for _, para := range strings.Split(text, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		line := words[0]
		for _, w := range words[1:] {
			if len(line)+1+len(w) > width {
				out = append(out, line)
				line = w
			} else {
				line += " " + w
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}
