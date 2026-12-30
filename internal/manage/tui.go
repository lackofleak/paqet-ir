package manage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
	"golang.org/x/term"

	"paqet/internal/irconfig"
	"paqet/internal/status"
)

const (
	tuiRefreshInterval = 2 * time.Second
	tuiToastDuration   = 5 * time.Second

	// Dark-tech flat palette.
	colorAccent  = "#F25C19" // Orange accent
	colorText    = "#F5F5F5" // Primary light text
	colorMuted   = "#8E8E8E" // Muted secondary text
	colorHealthy = "#22C55E" // Healthy / active green
	colorWarn    = "#F59E0B" // Idle / warning amber
	colorError   = "#EF4444" // Error / alert red
	colorBorder  = "#333333" // Subtle flat divider/border
	colorRowBg   = "#241914" // Subtle orange-tinted dark row selection
	colorCardBg  = "#161616" // Subtle dark flat card background
)

// isInteractiveTTY reports whether in and out are both interactive terminal file
// descriptors and TERM is not "dumb". Non-TTY / piped I/O automatically falls back
// to the classic numbered text menu.
func isInteractiveTTY(in io.Reader, out io.Writer) bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
		return false
	}
	inFD, okIn := in.(interface{ Fd() uintptr })
	outFD, okOut := out.(interface{ Fd() uintptr })
	if !okIn || !okOut {
		return false
	}
	return term.IsTerminal(int(inFD.Fd())) && term.IsTerminal(int(outFD.Fd()))
}

// RunTUI launches the interactive Bubble Tea management console over m.In and m.Out.
func (m *Manager) RunTUI(ctx context.Context) error {
	noColor := os.Getenv("NO_COLOR") != ""
	renderer := lipgloss.NewRenderer(m.Out)
	if noColor {
		renderer.SetColorProfile(termenv.Ascii)
	}
	model := newTUIModel(ctx, m, renderer, noColor)
	prog := tea.NewProgram(
		model,
		tea.WithContext(ctx),
		tea.WithInput(m.In),
		tea.WithOutput(m.Out),
		tea.WithAltScreen(),
	)
	if _, err := prog.Run(); err != nil && !errors.Is(err, tea.ErrProgramKilled) {
		return err
	}
	return nil
}

type tuiViewMode int

const (
	viewMain tuiViewMode = iota
	viewSessions
	viewPicker
	viewDoctor
	viewToken
	viewConfirmRemove
	viewHelp
)

type toastSeverity int

const (
	toastInfo toastSeverity = iota
	toastOK
	toastWarn
	toastErr
)

type tuiToast struct {
	seq      uint64
	severity toastSeverity
	text     string
}

type pickerKind int

const (
	pickerProfile pickerKind = iota
	pickerStealth
	pickerFamily
	pickerService
	pickerDoctor
)

type pickerOption struct {
	value string
	label string
	desc  string
}

type tuiPickerState struct {
	kind     pickerKind
	title    string
	instance string
	current  string
	options  []pickerOption
	cursor   int
}

type tuiTheme struct {
	noColor bool

	brand     lipgloss.Style
	headerBar lipgloss.Style
	text      lipgloss.Style
	muted     lipgloss.Style
	accent    lipgloss.Style
	healthy   lipgloss.Style
	warn      lipgloss.Style
	err       lipgloss.Style
	colHeader lipgloss.Style
	rowNormal lipgloss.Style
	rowSelect lipgloss.Style
	card      lipgloss.Style
	modal     lipgloss.Style
	modalErr  lipgloss.Style
	footerBar lipgloss.Style
	keyHint   lipgloss.Style
	keyLabel  lipgloss.Style
	toastOK   lipgloss.Style
	toastWarn lipgloss.Style
	toastErr  lipgloss.Style
	toastInfo lipgloss.Style
	divider   lipgloss.Style
	inputBox  lipgloss.Style
}

func newTUITheme(r *lipgloss.Renderer, noColor bool) tuiTheme {
	s := func() lipgloss.Style {
		if r != nil {
			return r.NewStyle()
		}
		return lipgloss.NewStyle()
	}

	if noColor {
		return tuiTheme{
			noColor:   true,
			brand:     s().Bold(true),
			headerBar: s().Padding(0, 1),
			text:      s(),
			muted:     s(),
			accent:    s().Bold(true),
			healthy:   s().Bold(true),
			warn:      s(),
			err:       s().Bold(true),
			colHeader: s().Bold(true).Underline(true),
			rowNormal: s(),
			rowSelect: s().Bold(true).Reverse(true),
			card:      s().Border(lipgloss.NormalBorder()).Padding(0, 1),
			modal:     s().Border(lipgloss.RoundedBorder()).Padding(1, 2),
			modalErr:  s().Border(lipgloss.RoundedBorder()).Padding(1, 2),
			footerBar: s().Padding(0, 1),
			keyHint:   s().Bold(true),
			keyLabel:  s(),
			toastOK:   s().Bold(true).Padding(0, 1),
			toastWarn: s().Bold(true).Padding(0, 1),
			toastErr:  s().Bold(true).Padding(0, 1),
			toastInfo: s().Padding(0, 1),
			divider:   s(),
			inputBox:  s().Border(lipgloss.NormalBorder()).Padding(0, 1),
		}
	}

	return tuiTheme{
		noColor:   false,
		brand:     s().Bold(true).Foreground(lipgloss.Color(colorText)).Background(lipgloss.Color(colorAccent)).Padding(0, 1),
		headerBar: s().Foreground(lipgloss.Color(colorText)).Background(lipgloss.Color(colorCardBg)).Padding(0, 1),
		text:      s().Foreground(lipgloss.Color(colorText)),
		muted:     s().Foreground(lipgloss.Color(colorMuted)),
		accent:    s().Bold(true).Foreground(lipgloss.Color(colorAccent)),
		healthy:   s().Bold(true).Foreground(lipgloss.Color(colorHealthy)),
		warn:      s().Bold(true).Foreground(lipgloss.Color(colorWarn)),
		err:       s().Bold(true).Foreground(lipgloss.Color(colorError)),
		colHeader: s().Bold(true).Foreground(lipgloss.Color(colorMuted)),
		rowNormal: s().Foreground(lipgloss.Color(colorText)),
		rowSelect: s().Bold(true).Foreground(lipgloss.Color(colorText)).Background(lipgloss.Color(colorRowBg)),
		card:      s().Border(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color(colorBorder)).Padding(0, 1),
		modal:     s().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(colorAccent)).Padding(1, 2),
		modalErr:  s().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(colorError)).Padding(1, 2),
		footerBar: s().Background(lipgloss.Color(colorCardBg)).Padding(0, 1),
		keyHint:   s().Bold(true).Foreground(lipgloss.Color(colorAccent)),
		keyLabel:  s().Foreground(lipgloss.Color(colorMuted)),
		toastOK:   s().Bold(true).Foreground(lipgloss.Color(colorHealthy)).Padding(0, 1),
		toastWarn: s().Bold(true).Foreground(lipgloss.Color(colorWarn)).Padding(0, 1),
		toastErr:  s().Bold(true).Foreground(lipgloss.Color(colorError)).Padding(0, 1),
		toastInfo: s().Foreground(lipgloss.Color(colorText)).Padding(0, 1),
		divider:   s().Foreground(lipgloss.Color(colorBorder)),
		inputBox:  s().Border(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color(colorAccent)).Padding(0, 1),
	}
}

// Bubble Tea messages.
type (
	tuiTickMsg struct{}
	tuiListMsg struct {
		items []InstanceSummary
		err   error
	}
	tuiDetailMsg struct {
		detail *DetailedStatus
		err    error
	}
	tuiActionResultMsg struct {
		summary  string
		severity toastSeverity
		err      error
		refresh  bool
	}
	tuiDoctorMsg struct {
		instance string
		live     bool
		output   string
		err      error
	}
	tuiTokenMsg struct {
		instance string
		token    string
		err      error
	}
	tuiExecDoneMsg struct {
		label string
		err   error
	}
	tuiToastClearMsg struct {
		seq uint64
	}
)

type tuiModel struct {
	ctx   context.Context
	mgr   *Manager
	theme tuiTheme

	width  int
	height int

	mode         tuiViewMode
	items        []InstanceSummary
	cursor       int
	selectedName string
	lastRefresh  time.Time

	busy         bool
	busyLabel    string
	toast        *tuiToast
	toastSeq     uint64
	detail       *DetailedStatus
	detailScroll int

	picker        tuiPickerState
	doctorTitle   string
	doctorLines   []string
	doctorScroll  int
	doctorHasErr  bool
	tokenInstance string
	tokenValue    string

	removeTarget   string
	removeInput    string
	removeMismatch bool

	// Injectable command builders for unit testing ExecProcess paths.
	buildLogsCmd func(unit string) (*exec.Cmd, error)
	buildInitCmd func(configDir string) (*exec.Cmd, error)
}

func newTUIModel(ctx context.Context, mgr *Manager, renderer *lipgloss.Renderer, noColor bool) tuiModel {
	if ctx == nil {
		ctx = context.Background()
	}
	return tuiModel{
		ctx:          ctx,
		mgr:          mgr,
		theme:        newTUITheme(renderer, noColor),
		width:        112,
		height:       34,
		mode:         viewMain,
		buildLogsCmd: defaultBuildLogsExecCmd,
		buildInitCmd: defaultBuildInitExecCmd,
	}
}

func defaultBuildLogsExecCmd(unit string) (*exec.Cmd, error) {
	path, err := exec.LookPath("journalctl")
	if err != nil {
		return nil, fmt.Errorf("journalctl not found in PATH: %w", err)
	}
	return exec.Command(path, "-u", unit, "-n", "100", "-f"), nil
}

func defaultBuildInitExecCmd(configDir string) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve paqet-ir binary path: %w", err)
	}
	return exec.Command(exe, "init", "--config-dir", configDir), nil
}

func (m tuiModel) Init() tea.Cmd {
	return tea.Batch(m.fetchListCmd(), m.scheduleTickCmd())
}

func (m tuiModel) scheduleTickCmd() tea.Cmd {
	return tea.Tick(tuiRefreshInterval, func(time.Time) tea.Msg {
		return tuiTickMsg{}
	})
}

func (m tuiModel) fetchListCmd() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(m.ctx, 4*time.Second)
		defer cancel()
		items, err := m.mgr.List(ctx)
		return tuiListMsg{items: items, err: err}
	}
}

func (m tuiModel) fetchDetailCmd(instance string) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(m.ctx, 4*time.Second)
		defer cancel()
		ds, err := m.mgr.GetStatus(ctx, instance)
		return tuiDetailMsg{detail: ds, err: err}
	}
}

func (m *tuiModel) setToast(sev toastSeverity, text string) tea.Cmd {
	m.toastSeq++
	seq := m.toastSeq
	m.toast = &tuiToast{
		seq:      seq,
		severity: sev,
		text:     text,
	}
	return tea.Tick(tuiToastDuration, func(time.Time) tea.Msg {
		return tuiToastClearMsg{seq: seq}
	})
}

func (m *tuiModel) currentInstance() (InstanceSummary, bool) {
	if len(m.items) == 0 || m.cursor < 0 || m.cursor >= len(m.items) {
		return InstanceSummary{}, false
	}
	return m.items[m.cursor], true
}

func (m *tuiModel) syncCursorAfterList(items []InstanceSummary) {
	m.items = items
	if len(items) == 0 {
		m.cursor = 0
		m.selectedName = ""
		return
	}
	if m.selectedName != "" {
		for i, it := range items {
			if it.Instance == m.selectedName {
				m.cursor = i
				return
			}
		}
	}
	if m.cursor >= len(items) {
		m.cursor = len(items) - 1
	}
	if m.cursor < 0 {
		m.cursor = 0
	}
	m.selectedName = items[m.cursor].Instance
}

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		return m, nil

	case tuiTickMsg:
		cmds := []tea.Cmd{m.scheduleTickCmd()}
		if !m.busy {
			cmds = append(cmds, m.fetchListCmd())
			if m.mode == viewSessions && m.detail != nil {
				cmds = append(cmds, m.fetchDetailCmd(m.detail.Instance))
			}
		}
		return m, tea.Batch(cmds...)

	case tuiToastClearMsg:
		if m.toast != nil && m.toast.seq == msg.seq {
			m.toast = nil
		}
		return m, nil

	case tuiListMsg:
		m.lastRefresh = time.Now()
		if msg.err != nil {
			cmd := m.setToast(toastErr, fmt.Sprintf("Refresh failed: %v", msg.err))
			return m, cmd
		}
		m.syncCursorAfterList(msg.items)
		return m, nil

	case tuiDetailMsg:
		m.busy = false
		m.busyLabel = ""
		if msg.err != nil {
			cmd := m.setToast(toastErr, fmt.Sprintf("Status load failed: %v", msg.err))
			return m, cmd
		}
		m.detail = msg.detail
		if m.mode != viewSessions {
			m.detailScroll = 0
			m.mode = viewSessions
		}
		return m, nil

	case tuiActionResultMsg:
		m.busy = false
		m.busyLabel = ""
		var cmds []tea.Cmd
		if msg.err != nil {
			cmds = append(cmds, m.setToast(toastErr, msg.err.Error()))
		} else {
			cmds = append(cmds, m.setToast(msg.severity, msg.summary))
		}
		if msg.refresh {
			cmds = append(cmds, m.fetchListCmd())
		}
		return m, tea.Batch(cmds...)

	case tuiDoctorMsg:
		m.busy = false
		m.busyLabel = ""
		scope := "preflight"
		if msg.live {
			scope = "live"
		}
		m.doctorTitle = fmt.Sprintf("Doctor (%s) · %s", scope, msg.instance)
		text := strings.TrimRight(msg.output, "\n")
		if text == "" && msg.err != nil {
			text = fmt.Sprintf("Doctor error: %v", msg.err)
		}
		m.doctorLines = strings.Split(text, "\n")
		m.doctorScroll = 0
		m.doctorHasErr = msg.err != nil
		m.mode = viewDoctor
		if msg.err != nil {
			return m, m.setToast(toastWarn, fmt.Sprintf("Doctor (%s) for %s: %v", scope, msg.instance, msg.err))
		}
		return m, m.setToast(toastOK, fmt.Sprintf("Doctor (%s) passed for %s", scope, msg.instance))

	case tuiTokenMsg:
		m.busy = false
		m.busyLabel = ""
		if msg.err != nil {
			return m, m.setToast(toastErr, fmt.Sprintf("Token export failed: %v", msg.err))
		}
		m.tokenInstance = msg.instance
		m.tokenValue = msg.token
		m.mode = viewToken
		return m, m.setToast(toastOK, fmt.Sprintf("Exported pairing token for %s", msg.instance))

	case tuiExecDoneMsg:
		m.busy = false
		m.busyLabel = ""
		var toastCmd tea.Cmd
		if msg.err != nil {
			// Ctrl-C / SIGINT exit from journalctl -f is expected normal exit.
			if strings.Contains(msg.label, "logs") && strings.Contains(msg.err.Error(), "signal: interrupt") {
				toastCmd = m.setToast(toastInfo, fmt.Sprintf("Closed %s", msg.label))
			} else {
				toastCmd = m.setToast(toastWarn, fmt.Sprintf("%s exited: %v", msg.label, msg.err))
			}
		} else {
			toastCmd = m.setToast(toastOK, fmt.Sprintf("Completed %s", msg.label))
		}
		return m, tea.Batch(toastCmd, m.fetchListCmd())

	case tea.KeyMsg:
		return m.handleKey(msg)
	}

	return m, nil
}

func (m tuiModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if key == "ctrl+c" {
		return m, tea.Quit
	}

	switch m.mode {
	case viewMain:
		return m.handleMainKey(key)
	case viewSessions:
		return m.handleSessionsKey(key)
	case viewPicker:
		return m.handlePickerKey(key)
	case viewDoctor:
		return m.handleDoctorKey(key)
	case viewToken:
		if key == "esc" || key == "q" || key == "enter" {
			m.mode = viewMain
		}
		return m, nil
	case viewConfirmRemove:
		return m.handleConfirmRemoveKey(msg)
	case viewHelp:
		if key == "esc" || key == "?" || key == "q" || key == "enter" {
			m.mode = viewMain
		}
		return m, nil
	}
	return m, nil
}

func (m tuiModel) handleMainKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "q":
		return m, tea.Quit
	case "?":
		m.mode = viewHelp
		return m, nil
	case "up", "k":
		if len(m.items) > 0 && m.cursor > 0 {
			m.cursor--
			m.selectedName = m.items[m.cursor].Instance
		}
		return m, nil
	case "down", "j":
		if len(m.items) > 0 && m.cursor < len(m.items)-1 {
			m.cursor++
			m.selectedName = m.items[m.cursor].Instance
		}
		return m, nil
	case "r":
		toastCmd := m.setToast(toastInfo, "Refreshing fleet status...")
		return m, tea.Batch(toastCmd, m.fetchListCmd())
	case "n":
		if m.busy {
			return m, nil
		}
		cmd, err := m.buildInitCmd(m.mgr.ConfigDir)
		if err != nil {
			return m, m.setToast(toastErr, fmt.Sprintf("Cannot launch init wizard: %v", err))
		}
		m.busy = true
		m.busyLabel = "init wizard"
		return m, tea.ExecProcess(cmd, func(err error) tea.Msg {
			return tuiExecDoneMsg{label: "init wizard", err: err}
		})
	}

	if m.busy {
		return m, nil
	}

	sel, ok := m.currentInstance()
	if !ok {
		switch key {
		case "enter", "p", "m", "f", "s", "d", "l", "t", "x":
			return m, m.setToast(toastWarn, "No instance selected (press 'n' to create one)")
		}
		return m, nil
	}

	switch key {
	case "enter":
		m.busy = true
		m.busyLabel = "loading sessions"
		return m, m.fetchDetailCmd(sel.Instance)

	case "p":
		m.picker = newProfilePicker(sel)
		m.mode = viewPicker
		return m, nil

	case "m":
		m.picker = newStealthPicker(sel)
		m.mode = viewPicker
		return m, nil

	case "f":
		m.picker = newFamilyPicker(sel)
		m.mode = viewPicker
		return m, nil

	case "s":
		m.picker = newServicePicker(sel)
		m.mode = viewPicker
		return m, nil

	case "d":
		m.picker = newDoctorPicker(sel)
		m.mode = viewPicker
		return m, nil

	case "l":
		unit := UnitName(sel.Instance)
		cmd, err := m.buildLogsCmd(unit)
		if err != nil {
			return m, m.setToast(toastErr, err.Error())
		}
		m.busy = true
		m.busyLabel = "live logs"
		return m, tea.ExecProcess(cmd, func(err error) tea.Msg {
			return tuiExecDoneMsg{label: fmt.Sprintf("live logs (%s)", sel.Instance), err: err}
		})

	case "t":
		if sel.Role != irconfig.RoleKharej {
			return m, m.setToast(toastWarn, fmt.Sprintf("Pairing token is only available for kharej instances (%s is %s)", sel.Instance, sel.Role))
		}
		m.busy = true
		m.busyLabel = "exporting token"
		inst := sel.Instance
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(m.ctx, 5*time.Second)
			defer cancel()
			tok, err := m.mgr.ExportToken(ctx, inst, "", "")
			return tuiTokenMsg{instance: inst, token: tok, err: err}
		}

	case "x":
		m.removeTarget = sel.Instance
		m.removeInput = ""
		m.removeMismatch = false
		m.mode = viewConfirmRemove
		return m, nil
	}

	return m, nil
}

func (m tuiModel) handleSessionsKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "esc", "q", "enter":
		m.mode = viewMain
		return m, nil
	case "up", "k":
		if m.detailScroll > 0 {
			m.detailScroll--
		}
		return m, nil
	case "down", "j":
		if m.detail != nil && m.detail.Snapshot != nil && m.detailScroll < len(m.detail.Snapshot.Sessions)-1 {
			m.detailScroll++
		}
		return m, nil
	case "r":
		if m.detail != nil {
			return m, m.fetchDetailCmd(m.detail.Instance)
		}
		return m, nil
	}
	return m, nil
}

func (m tuiModel) handlePickerKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "esc", "q":
		m.mode = viewMain
		return m, nil
	case "up", "k":
		if m.picker.cursor > 0 {
			m.picker.cursor--
		}
		return m, nil
	case "down", "j":
		if m.picker.cursor < len(m.picker.options)-1 {
			m.picker.cursor++
		}
		return m, nil
	case "enter":
		if m.picker.cursor >= 0 && m.picker.cursor < len(m.picker.options) {
			return m.executePickerChoice(m.picker.options[m.picker.cursor].value)
		}
		return m, nil
	}

	// Quick numeric selection 1..9.
	if len(key) == 1 && key[0] >= '1' && key[0] <= '9' {
		idx := int(key[0] - '1')
		if idx < len(m.picker.options) {
			m.picker.cursor = idx
			return m.executePickerChoice(m.picker.options[idx].value)
		}
	}
	return m, nil
}

func (m tuiModel) executePickerChoice(val string) (tea.Model, tea.Cmd) {
	inst := m.picker.instance
	kind := m.picker.kind
	m.mode = viewMain
	m.busy = true

	switch kind {
	case pickerProfile:
		m.busyLabel = fmt.Sprintf("switching %s profile -> %s", inst, val)
		return m, func() tea.Msg {
			res, err := m.mgr.SwitchProfile(m.ctx, inst, val)
			if err != nil {
				return tuiActionResultMsg{err: fmt.Errorf("profile switch failed: %w", err), refresh: true}
			}
			return tuiActionResultMsg{
				summary:  formatSwitchToast("Profile", res),
				severity: toastOK,
				refresh:  true,
			}
		}

	case pickerStealth:
		m.busyLabel = fmt.Sprintf("switching %s stealth -> %s", inst, val)
		return m, func() tea.Msg {
			res, err := m.mgr.SwitchStealthMode(m.ctx, inst, val)
			if err != nil {
				return tuiActionResultMsg{err: fmt.Errorf("stealth mode switch failed: %w", err), refresh: true}
			}
			return tuiActionResultMsg{
				summary:  formatSwitchToast("Stealth mode", res),
				severity: toastOK,
				refresh:  true,
			}
		}

	case pickerFamily:
		m.busyLabel = fmt.Sprintf("switching %s family -> %s", inst, val)
		return m, func() tea.Msg {
			res, err := m.mgr.SwitchFamily(m.ctx, inst, val)
			if err != nil {
				return tuiActionResultMsg{err: fmt.Errorf("family switch failed: %w", err), refresh: true}
			}
			return tuiActionResultMsg{
				summary:  formatSwitchToast("IP family", res),
				severity: toastOK,
				refresh:  true,
			}
		}

	case pickerService:
		m.busyLabel = fmt.Sprintf("%s %s", val, inst)
		return m, func() tea.Msg {
			if err := m.mgr.ServiceAction(m.ctx, inst, val); err != nil {
				return tuiActionResultMsg{err: fmt.Errorf("service %s %s failed: %w", val, inst, err), refresh: true}
			}
			state := m.mgr.Systemd.State(m.ctx, UnitName(inst))
			return tuiActionResultMsg{
				summary:  fmt.Sprintf("Executed %s on %s (state: %s)", val, UnitName(inst), state),
				severity: toastOK,
				refresh:  true,
			}
		}

	case pickerDoctor:
		live := val == "live"
		m.busyLabel = fmt.Sprintf("running doctor (%s) on %s", val, inst)
		return m, func() tea.Msg {
			cfg, _, err := m.mgr.LoadInstance(inst)
			if err != nil {
				return tuiDoctorMsg{instance: inst, live: live, err: err}
			}
			var buf bytes.Buffer
			err = m.mgr.DoctorRunner(m.ctx, cfg, live, &buf)
			return tuiDoctorMsg{instance: inst, live: live, output: buf.String(), err: err}
		}
	}

	m.busy = false
	m.busyLabel = ""
	return m, nil
}

func formatSwitchToast(label string, res *SwitchResult) string {
	msg := fmt.Sprintf("%s %s: %s -> %s", label, res.Instance, res.OldValue, res.NewValue)
	if res.Restarted {
		if res.HealthVerified {
			msg += fmt.Sprintf(" (restarted, /healthz OK, rst_leaks=%d)", res.RSTLeaks)
		} else {
			msg += " (restarted)"
		}
	} else if res.Hint != "" {
		msg += " (saved; not restarted)"
	}
	return msg
}

func (m tuiModel) handleDoctorKey(key string) (tea.Model, tea.Cmd) {
	maxScroll := len(m.doctorLines) - m.doctorViewportHeight()
	if maxScroll < 0 {
		maxScroll = 0
	}
	switch key {
	case "esc", "q", "enter":
		m.mode = viewMain
	case "up", "k":
		if m.doctorScroll > 0 {
			m.doctorScroll--
		}
	case "down", "j":
		if m.doctorScroll < maxScroll {
			m.doctorScroll++
		}
	case "pgup":
		m.doctorScroll -= 10
		if m.doctorScroll < 0 {
			m.doctorScroll = 0
		}
	case "pgdown":
		m.doctorScroll += 10
		if m.doctorScroll > maxScroll {
			m.doctorScroll = maxScroll
		}
	}
	return m, nil
}

func (m tuiModel) doctorViewportHeight() int {
	h := m.height - 9
	if h < 8 {
		h = 8
	}
	return h
}

func (m tuiModel) handleConfirmRemoveKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.mode = viewMain
		m.removeInput = ""
		m.removeMismatch = false
		return m, m.setToast(toastInfo, fmt.Sprintf("Removal of %s cancelled", m.removeTarget))

	case tea.KeyBackspace:
		if len(m.removeInput) > 0 {
			runes := []rune(m.removeInput)
			m.removeInput = string(runes[:len(runes)-1])
			m.removeMismatch = false
		}
		return m, nil

	case tea.KeyCtrlU:
		m.removeInput = ""
		m.removeMismatch = false
		return m, nil

	case tea.KeyEnter:
		if strings.TrimSpace(m.removeInput) != m.removeTarget {
			m.removeMismatch = true
			return m, nil
		}
		target := m.removeTarget
		m.mode = viewMain
		m.removeInput = ""
		m.removeMismatch = false
		m.busy = true
		m.busyLabel = fmt.Sprintf("removing %s", target)
		return m, func() tea.Msg {
			path, err := m.mgr.Remove(m.ctx, target)
			if err != nil {
				return tuiActionResultMsg{err: fmt.Errorf("remove %s failed: %w", target, err), refresh: true}
			}
			return tuiActionResultMsg{
				summary:  fmt.Sprintf("Removed %s cleanly (deleted %s)", target, path),
				severity: toastOK,
				refresh:  true,
			}
		}

	case tea.KeyRunes:
		m.removeInput += string(msg.Runes)
		m.removeMismatch = false
		return m, nil
	}
	return m, nil
}

func newProfilePicker(sel InstanceSummary) tuiPickerState {
	opts := []pickerOption{
		{value: irconfig.ProfileEco, label: "eco", desc: "metered bandwidth, compact wnd=256, FEC off"},
		{value: irconfig.ProfileBalanced, label: "balanced", desc: "daily multi-user default, wnd=1024, FEC off"},
		{value: irconfig.ProfileGaming, label: "gaming", desc: "low p99 jitter, 10ms tick, 4:1 FEC"},
		{value: irconfig.ProfileThroughput, label: "throughput", desc: "max BDP bulk speed, wnd=2048, FEC off"},
		{value: irconfig.ProfileRescue, label: "rescue", desc: "heavy loss / throttling, 10:3 FEC"},
	}
	cur := 0
	for i, o := range opts {
		if o.value == sel.Profile {
			cur = i
			break
		}
	}
	return tuiPickerState{
		kind:     pickerProfile,
		title:    "Switch KCP Preset Profile",
		instance: sel.Instance,
		current:  sel.Profile,
		options:  opts,
		cursor:   cur,
	}
}

func newStealthPicker(sel InstanceSummary) tuiPickerState {
	opts := []pickerOption{
		{value: irconfig.StealthModeAuto, label: "auto", desc: "tls13_real with automatic zero-SYN stateless_psk fallback"},
		{value: irconfig.StealthModeTLS13Real, label: "tls13_real", desc: "real Shadow TCP + uTLS 1.3 handshake + decoy fallback"},
		{value: irconfig.StealthModeStatelessPSK, label: "stateless_psk", desc: "zero-SYN X25519 PFS 0-RTT PSK survival mode"},
	}
	cur := 0
	for i, o := range opts {
		if o.value == sel.StealthMode {
			cur = i
			break
		}
	}
	return tuiPickerState{
		kind:     pickerStealth,
		title:    "Switch Stealth Wire Mode",
		instance: sel.Instance,
		current:  sel.StealthMode,
		options:  opts,
		cursor:   cur,
	}
}

func newFamilyPicker(sel InstanceSummary) tuiPickerState {
	opts := []pickerOption{
		{value: FamilyDualV6, label: "dual-v6", desc: "dual-stack, prefer IPv6 with IPv4 failover"},
		{value: FamilyDualV4, label: "dual-v4", desc: "dual-stack, prefer IPv4 with IPv6 failover"},
		{value: FamilyIPv6, label: "ipv6", desc: "IPv6 only"},
		{value: FamilyIPv4, label: "ipv4", desc: "IPv4 only"},
	}
	cur := 0
	for i, o := range opts {
		if o.value == sel.ModePrefer {
			cur = i
			break
		}
	}
	return tuiPickerState{
		kind:     pickerFamily,
		title:    "Switch IP Family Preference",
		instance: sel.Instance,
		current:  sel.ModePrefer,
		options:  opts,
		cursor:   cur,
	}
}

func newServicePicker(sel InstanceSummary) tuiPickerState {
	return tuiPickerState{
		kind:     pickerService,
		title:    "Service Control",
		instance: sel.Instance,
		current:  sel.SystemdState,
		options: []pickerOption{
			{value: "start", label: "start", desc: "systemctl start " + UnitName(sel.Instance)},
			{value: "stop", label: "stop", desc: "systemctl stop " + UnitName(sel.Instance)},
			{value: "restart", label: "restart", desc: "systemctl restart " + UnitName(sel.Instance)},
		},
		cursor: 2, // default to restart
	}
}

func newDoctorPicker(sel InstanceSummary) tuiPickerState {
	return tuiPickerState{
		kind:     pickerDoctor,
		title:    "Run Doctor Diagnostics",
		instance: sel.Instance,
		options: []pickerOption{
			{value: "preflight", label: "preflight", desc: "offline config, privileges, NIC offloads, TLS cert & firewall checks"},
			{value: "live", label: "live (--live)", desc: "all preflight checks + active live peer probe"},
		},
		cursor: 0,
	}
}

// View renders the full-screen Bubble Tea interface.
func (m tuiModel) View() string {
	w := m.width
	if w < 60 {
		w = 60
	}

	var sections []string
	sections = append(sections, m.renderHeader(w))

	if toastLine := m.renderToast(w); toastLine != "" {
		sections = append(sections, toastLine)
	}

	switch m.mode {
	case viewMain:
		sections = append(sections, m.renderTable(w))
		sections = append(sections, m.renderInspector(w))
	case viewSessions:
		sections = append(sections, m.renderSessionsView(w))
	case viewPicker:
		sections = append(sections, m.renderPickerModal(w))
	case viewDoctor:
		sections = append(sections, m.renderDoctorView(w))
	case viewToken:
		sections = append(sections, m.renderTokenModal(w))
	case viewConfirmRemove:
		sections = append(sections, m.renderConfirmRemoveModal(w))
	case viewHelp:
		sections = append(sections, m.renderHelpModal(w))
	}

	body := strings.Join(sections, "\n")
	footer := m.renderFooter(w)

	// Pin footer cleanly to the bottom of the terminal viewport.
	bodyLines := strings.Count(body, "\n") + 1
	footerLines := strings.Count(footer, "\n") + 1
	pad := m.height - bodyLines - footerLines
	if pad > 0 {
		body += strings.Repeat("\n", pad)
	}
	return body + "\n" + footer
}

func (m tuiModel) renderHeader(w int) string {
	var (
		activeCount  int
		totalStreams int64
		totalTx      uint64
		totalRx      uint64
		totalLeaks   uint64
	)
	for _, it := range m.items {
		if it.SystemdState == "active" {
			activeCount++
		}
		if it.Snapshot != nil {
			totalStreams += it.Snapshot.ActiveStreams
			totalLeaks += it.Snapshot.RSTLeaks
			for _, s := range it.Snapshot.Sessions {
				totalTx += s.BytesTx
				totalRx += s.BytesRx
			}
		}
	}

	left := m.theme.brand.Render("PAQET-IR") + " " + m.theme.muted.Render(m.mgr.ConfigDir)

	var healthChip string
	if totalLeaks > 0 {
		healthChip = m.theme.err.Render(fmt.Sprintf("RST LEAKS:%d", totalLeaks))
	} else {
		healthChip = m.theme.healthy.Render("RST:0")
	}

	fleetChip := m.theme.text.Render(fmt.Sprintf("%d/%d active", activeCount, len(m.items)))
	streamChip := m.theme.muted.Render(fmt.Sprintf("streams:%d", totalStreams))
	trafficChip := m.theme.muted.Render(fmt.Sprintf("TX %s / RX %s", FormatBytes(totalTx), FormatBytes(totalRx)))

	refreshChip := m.theme.accent.Render("● 2s")
	if m.busy {
		refreshChip = m.theme.warn.Render("⟳ " + m.busyLabel)
	}

	sep := m.theme.divider.Render(" │ ")
	right := strings.Join([]string{fleetChip, streamChip, trafficChip, healthChip, refreshChip}, sep)

	gap := w - lipgloss.Width(left) - lipgloss.Width(right) - 2
	if gap < 2 {
		gap = 2
	}
	line := left + strings.Repeat(" ", gap) + right
	return m.theme.headerBar.Width(w).Render(line)
}

func (m tuiModel) renderToast(w int) string {
	if m.toast == nil {
		return ""
	}
	var prefix string
	var st lipgloss.Style
	switch m.toast.severity {
	case toastOK:
		prefix = "✓ "
		st = m.theme.toastOK
	case toastWarn:
		prefix = "▲ "
		st = m.theme.toastWarn
	case toastErr:
		prefix = "✕ "
		st = m.theme.toastErr
	default:
		prefix = "● "
		st = m.theme.toastInfo
	}
	return st.Width(w).Render(prefix + truncateStr(m.toast.text, w-4))
}

func (m tuiModel) renderTable(w int) string {
	var b strings.Builder
	b.WriteString("\n")

	if len(m.items) == 0 {
		empty := m.theme.muted.Render(fmt.Sprintf("  No paqet-ir instances found in %s. Press ", m.mgr.ConfigDir)) +
			m.theme.accent.Render("n") +
			m.theme.muted.Render(" to launch the init wizard.")
		b.WriteString(empty)
		b.WriteString("\n")
		return b.String()
	}

	// Column widths tuned for crisp 100-120 col SSH terminals.
	const (
		wInst    = 14
		wRole    = 6
		wState   = 11
		wStealth = 18
		wProfile = 10
		wFamily  = 8
		wPort    = 6
		wBridge  = 14
		wSess    = 8
		wRST     = 4
	)

	hdr := fmt.Sprintf("  %-*s %-*s %-*s %-*s %-*s %-*s %-*s %-*s %-*s %*s",
		wInst, "INSTANCE",
		wRole, "ROLE",
		wState, "STATE",
		wStealth, "STEALTH",
		wProfile, "PROFILE",
		wFamily, "FAMILY",
		wPort, "PORT",
		wBridge, "BRIDGE",
		wSess, "SESSIONS",
		wRST, "RST",
	)
	b.WriteString(m.theme.colHeader.Render(truncateStr(hdr, w)))
	b.WriteString("\n")
	b.WriteString(m.theme.divider.Render(strings.Repeat("─", w)))
	b.WriteString("\n")

	maxRows := m.height - 17
	if maxRows < 4 {
		maxRows = 4
	}
	startIdx := 0
	if m.cursor >= maxRows {
		startIdx = m.cursor - maxRows + 1
	}
	endIdx := startIdx + maxRows
	if endIdx > len(m.items) {
		endIdx = len(m.items)
	}

	for i := startIdx; i < endIdx; i++ {
		it := m.items[i]
		selected := i == m.cursor

		stealthStr := it.StealthMode
		if stealthStr == "" {
			stealthStr = "-"
		}
		if it.ActiveStealthMode != "" && it.ActiveStealthMode != "-" {
			if it.StealthMode == irconfig.StealthModeAuto {
				stealthStr = fmt.Sprintf("auto(%s)", it.ActiveStealthMode)
			} else {
				stealthStr = it.ActiveStealthMode
			}
		}

		portStr := "-"
		if it.TunnelPort > 0 {
			portStr = fmt.Sprintf("%d", it.TunnelPort)
		}
		bridgeStr := it.Bridge
		if bridgeStr == "" {
			bridgeStr = "-"
		}
		famStr := it.ActiveFamily
		if famStr == "" || famStr == "-" {
			famStr = it.ModePrefer
		}

		statePlain, stateStyled := m.formatStateBadge(it, wState)
		rstPlain, rstStyled := m.formatRSTBadge(it, wRST)

		marker := "  "
		if selected {
			marker = m.theme.accent.Render("▍ ")
		}

		rowPlain := fmt.Sprintf("%-*s %-*s %s %-*s %-*s %-*s %-*s %-*s %-*s %s",
			wInst, truncateStr(it.Instance, wInst),
			wRole, truncateStr(it.Role, wRole),
			padRight(statePlain, wState),
			wStealth, truncateStr(stealthStr, wStealth),
			wProfile, truncateStr(it.Profile, wProfile),
			wFamily, truncateStr(famStr, wFamily),
			wPort, truncateStr(portStr, wPort),
			wBridge, truncateStr(bridgeStr, wBridge),
			wSess, truncateStr(it.Sessions, wSess),
			padLeft(rstPlain, wRST),
		)

		if selected {
			// Highlight entire selected row cleanly.
			line := marker + m.theme.rowSelect.Render(truncateStr(rowPlain, w-2))
			b.WriteString(line)
		} else {
			line := marker +
				m.theme.rowNormal.Render(fmt.Sprintf("%-*s ", wInst, truncateStr(it.Instance, wInst))) +
				m.theme.muted.Render(fmt.Sprintf("%-*s ", wRole, truncateStr(it.Role, wRole))) +
				stateStyled + " " +
				m.theme.rowNormal.Render(fmt.Sprintf("%-*s ", wStealth, truncateStr(stealthStr, wStealth))) +
				m.theme.rowNormal.Render(fmt.Sprintf("%-*s ", wProfile, truncateStr(it.Profile, wProfile))) +
				m.theme.muted.Render(fmt.Sprintf("%-*s ", wFamily, truncateStr(famStr, wFamily))) +
				m.theme.muted.Render(fmt.Sprintf("%-*s ", wPort, truncateStr(portStr, wPort))) +
				m.theme.rowNormal.Render(fmt.Sprintf("%-*s ", wBridge, truncateStr(bridgeStr, wBridge))) +
				m.theme.rowNormal.Render(fmt.Sprintf("%-*s ", wSess, truncateStr(it.Sessions, wSess))) +
				rstStyled
			b.WriteString(line)
		}
		b.WriteString("\n")
	}

	if len(m.items) > maxRows {
		b.WriteString(m.theme.muted.Render(fmt.Sprintf("  showing %d-%d of %d instances", startIdx+1, endIdx, len(m.items))))
		b.WriteString("\n")
	}
	return b.String()
}

func (m tuiModel) formatStateBadge(it InstanceSummary, width int) (string, string) {
	if it.LoadError != "" {
		plain := "✕ invalid"
		return plain, m.theme.err.Render(padRight(plain, width))
	}
	if it.Snapshot != nil {
		if !it.Snapshot.RSTCanaryOK || it.Snapshot.Degraded {
			plain := "▲ degraded"
			return plain, m.theme.warn.Render(padRight(plain, width))
		}
		if it.Snapshot.IdleSleeping {
			plain := "◐ idle"
			return plain, m.theme.warn.Render(padRight(plain, width))
		}
	}
	switch it.SystemdState {
	case "active":
		plain := "● active"
		return plain, m.theme.healthy.Render(padRight(plain, width))
	case "activating", "reloading":
		plain := "◐ starting"
		return plain, m.theme.warn.Render(padRight(plain, width))
	case "failed":
		plain := "✕ failed"
		return plain, m.theme.err.Render(padRight(plain, width))
	default:
		plain := "○ " + it.SystemdState
		return truncateStr(plain, width), m.theme.muted.Render(padRight(truncateStr(plain, width), width))
	}
}

func (m tuiModel) formatRSTBadge(it InstanceSummary, width int) (string, string) {
	rst := it.RSTLeaks
	if rst == "" {
		rst = "-"
	}
	padded := padLeft(rst, width)
	switch {
	case rst == "-":
		return rst, m.theme.muted.Render(padded)
	case rst == "0":
		return rst, m.theme.healthy.Render(padded)
	default:
		return rst, m.theme.err.Render(padded)
	}
}

func (m tuiModel) renderInspector(w int) string {
	cardW := w - 2
	if cardW < 56 {
		cardW = 56
	}

	sel, ok := m.currentInstance()
	if !ok {
		return m.theme.card.Width(cardW).Render(
			m.theme.accent.Render("INSPECTOR") + "\n" +
				m.theme.muted.Render("No instance selected."),
		)
	}

	var lines []string
	title := m.theme.accent.Render(fmt.Sprintf("INSPECTOR · %s", sel.Instance)) +
		m.theme.muted.Render(fmt.Sprintf(" (%s · %s)", sel.Role, sel.ConfigPath))
	lines = append(lines, title)

	if sel.LoadError != "" {
		lines = append(lines, m.theme.err.Render("Config load error: "+sel.LoadError))
		return m.theme.card.Width(cardW).Render(strings.Join(lines, "\n"))
	}

	unit := UnitName(sel.Instance)
	snap := sel.Snapshot
	if snap == nil {
		lines = append(lines,
			m.theme.muted.Render(fmt.Sprintf("Unit: %s (%s)  │  Bridge: %s  │  Port: %d", unit, sel.SystemdState, sel.Bridge, sel.TunnelPort)),
			m.theme.muted.Render(fmt.Sprintf("Profile: %s  │  Stealth: %s  │  Family: %s", sel.Profile, sel.StealthMode, sel.ModePrefer)),
			m.theme.warn.Render("Runtime telemetry offline (start service or enable loopback status endpoint)"),
		)
		return m.theme.card.Width(cardW).Render(strings.Join(lines, "\n"))
	}

	var txSum, rxSum uint64
	var minRTT int64
	for _, s := range snap.Sessions {
		txSum += s.BytesTx
		rxSum += s.BytesRx
		if s.RTTMs > 0 && (minRTT == 0 || s.RTTMs < minRTT) {
			minRTT = s.RTTMs
		}
	}

	healthBadge := m.theme.healthy.Render("OK")
	if !snap.RSTCanaryOK || snap.Degraded {
		reason := snap.DegradedReason
		if reason == "" {
			reason = "degraded"
		}
		healthBadge = m.theme.warn.Render("DEGRADED (" + reason + ")")
	}
	if snap.RSTLeaks > 0 {
		healthBadge = m.theme.err.Render(fmt.Sprintf("RST LEAKS=%d", snap.RSTLeaks))
	}

	activeStealth := snap.ActiveStealthMode
	if activeStealth == "" {
		activeStealth = sel.StealthMode
	}
	rttStr := "-"
	if minRTT > 0 {
		rttStr = fmt.Sprintf("%dms", minRTT)
	}

	lines = append(lines,
		fmt.Sprintf("%s %s (%s)  │  %s %s  │  %s %v  │  %s %s",
			m.theme.muted.Render("Unit:"), m.theme.text.Render(unit), sel.SystemdState,
			m.theme.muted.Render("Health:"), healthBadge,
			m.theme.muted.Render("Idle:"), snap.IdleSleeping,
			m.theme.muted.Render("Failover:"), m.theme.text.Render(nonEmpty(snap.FailoverState, "-")),
		),
		fmt.Sprintf("%s %s (active: %s)  │  %s %s  │  %s %s (active: %s)",
			m.theme.muted.Render("Stealth:"), m.theme.text.Render(sel.StealthMode), m.theme.accent.Render(activeStealth),
			m.theme.muted.Render("Profile:"), m.theme.text.Render(sel.Profile),
			m.theme.muted.Render("Family:"), m.theme.text.Render(sel.ModePrefer), m.theme.text.Render(nonEmpty(snap.ActiveFamily, "-")),
		),
		fmt.Sprintf("%s %s  │  %s %d  │  %s %d  │  %s %d  │  %s %s / %s  │  %s %s",
			m.theme.muted.Render("Bridge:"), m.theme.text.Render(nonEmpty(sel.Bridge, "-")),
			m.theme.muted.Render("Sessions:"), len(snap.Sessions),
			m.theme.muted.Render("Streams:"), snap.ActiveStreams,
			m.theme.muted.Render("Rotations:"), snap.TotalRotations,
			m.theme.muted.Render("TX/RX:"), FormatBytes(txSum), FormatBytes(rxSum),
			m.theme.muted.Render("RTT:"), rttStr,
		),
	)

	if snap.LinkSnapshot != nil {
		ls := snap.LinkSnapshot
		parts := []string{"NIC " + ls.InterfaceName}
		if ls.IPv4 != nil {
			parts = append(parts, "IPv4 "+ls.IPv4.LocalIP)
		}
		if ls.IPv6 != nil {
			parts = append(parts, "IPv6 "+ls.IPv6.LocalIP)
		}
		lines = append(lines, m.theme.muted.Render("Link: "+strings.Join(parts, "  │  ")))
	}

	innerW := cardW - 4
	if innerW < 40 {
		innerW = 40
	}
	lines = append(lines, m.renderBattleTelemetryLines(snap, sel.Config, minRTT, innerW)...)

	return m.theme.card.Width(cardW).Render(strings.Join(lines, "\n"))
}

// renderBattleTelemetryLines builds the 80-column-safe v3.0 Battle Telemetry section:
//   - Compact badge strip: Engine, Guard, Desync, Cipher, MTU
//   - Live link metrics: BtlBw, SRTT, Loss%, FEC%, Retx%, Overhead, UDP Bypass
//   - Compact Multi-Path subflow table (rendered when len(snap.PathStats) > 0)
func (m tuiModel) renderBattleTelemetryLines(snap *status.Snapshot, cfg *irconfig.Config, fallbackRTTMs int64, innerW int) []string {
	if snap == nil {
		return nil
	}
	if innerW < 40 {
		innerW = 40
	}

	engine := strings.TrimSpace(snap.Engine)
	if engine == "" && cfg != nil {
		engine = cfg.Transport.EffectiveEngine()
	}
	engine = nonEmpty(engine, "-")

	guard := nonEmpty(strings.TrimSpace(snap.FirewallBackend), "-")
	desync := strings.TrimSpace(snap.ActiveDesyncStrategy)
	if desync == "" && cfg != nil {
		desync = cfg.Stealth.Desync.EffectiveStrategy()
	}
	desync = nonEmpty(desync, "-")

	cipher := strings.TrimSpace(snap.Cipher)
	if cipher == "" && cfg != nil {
		cipher = cfg.Stealth.EffectiveCipher()
	}
	cipher = nonEmpty(cipher, "-")

	mtuVal := snap.MTU
	if mtuVal <= 0 && cfg != nil {
		if snap.ActiveFamily == "ipv6" {
			mtuVal = cfg.Network.MTUIPv6
		} else if snap.ActiveFamily == "ipv4" {
			mtuVal = cfg.Network.MTUIPv4
		}
	}
	mtuStr := "-"
	if mtuVal > 0 {
		mtuStr = fmt.Sprintf("%d", mtuVal)
	}

	btlStr := "-"
	if snap.BtlBwMbps > 0 {
		btlStr = fmt.Sprintf("%.1fMbps", snap.BtlBwMbps)
	}
	srttStr := "-"
	if snap.SRTTMs > 0 {
		srttStr = fmt.Sprintf("%.1fms", snap.SRTTMs)
	} else if fallbackRTTMs > 0 {
		srttStr = fmt.Sprintf("%dms", fallbackRTTMs)
	}
	lossStr := fmt.Sprintf("%.1f%%", clampNonNeg(snap.LossRate)*100)
	fecStr := fmt.Sprintf("%.1f%%", clampNonNeg(snap.FECRatio)*100)
	retxStr := fmt.Sprintf("%.1f%%", clampNonNeg(snap.RetransmitRate)*100)
	overheadStr := "-"
	if snap.WireOverheadRatio > 0 {
		overheadStr = fmt.Sprintf("%.2fx", snap.WireOverheadRatio)
	}
	udpStr := fmt.Sprintf("%d", snap.UDPBypassPackets)

	var out []string
	out = append(out, m.theme.divider.Render(strings.Repeat("─", innerW)))
	out = append(out, m.theme.accent.Render("BATTLE TELEMETRY"))

	badgeChips := []telemetryChip{
		{plain: "Engine: " + engine, styled: m.theme.muted.Render("Engine: ") + m.theme.text.Render(engine)},
		{plain: "Guard: " + guard, styled: m.theme.muted.Render("Guard: ") + m.styleGuardValue(guard)},
		{plain: "Desync: " + desync, styled: m.theme.muted.Render("Desync: ") + m.theme.accent.Render(desync)},
		{plain: "Cipher: " + cipher, styled: m.theme.muted.Render("Cipher: ") + m.theme.text.Render(cipher)},
		{plain: "MTU: " + mtuStr, styled: m.theme.muted.Render("MTU: ") + m.theme.text.Render(mtuStr)},
	}
	out = append(out, m.wrapTelemetryChips(badgeChips, innerW)...)

	metricChips := []telemetryChip{
		{plain: "BtlBw: " + btlStr, styled: m.theme.muted.Render("BtlBw: ") + m.theme.text.Render(btlStr)},
		{plain: "SRTT: " + srttStr, styled: m.theme.muted.Render("SRTT: ") + m.theme.text.Render(srttStr)},
		{plain: "Loss: " + lossStr, styled: m.theme.muted.Render("Loss: ") + m.styleRateValue(snap.LossRate, lossStr)},
		{plain: "FEC: " + fecStr, styled: m.theme.muted.Render("FEC: ") + m.theme.text.Render(fecStr)},
		{plain: "Retx: " + retxStr, styled: m.theme.muted.Render("Retx: ") + m.styleRateValue(snap.RetransmitRate, retxStr)},
		{plain: "Overhead: " + overheadStr, styled: m.theme.muted.Render("Overhead: ") + m.theme.text.Render(overheadStr)},
		{plain: "UDP Bypass: " + udpStr, styled: m.theme.muted.Render("UDP Bypass: ") + m.theme.text.Render(udpStr)},
	}
	out = append(out, m.wrapTelemetryChips(metricChips, innerW)...)

	if len(snap.PathStats) > 0 {
		hdr := fmt.Sprintf("%-6s %-6s %8s %7s %10s  %-8s", "PATH", "FAMILY", "SRTT", "LOSS", "BTLBW", "STATE")
		out = append(out, m.theme.colHeader.Render(truncateStr(hdr, innerW)))
		for _, p := range snap.PathStats {
			pSRTT := "-"
			if p.SRTTMs > 0 {
				pSRTT = fmt.Sprintf("%.1fms", p.SRTTMs)
			}
			pLoss := fmt.Sprintf("%.1f%%", clampNonNeg(p.LossRate)*100)
			pBW := "-"
			if p.BtlBwMbps > 0 {
				pBW = fmt.Sprintf("%.1fMbps", p.BtlBwMbps)
			}
			statePlain := "OK"
			stateStyled := m.theme.healthy.Render("OK")
			if p.Degraded {
				statePlain = "DEGRADED"
				stateStyled = m.theme.warn.Render("DEGRADED")
			}
			prefix := fmt.Sprintf("#%-5d %-6s %8s %7s %10s  ",
				p.PathID,
				truncateStr(nonEmpty(p.Family, "-"), 6),
				pSRTT,
				pLoss,
				pBW,
			)
			if len([]rune(prefix))+len([]rune(statePlain)) > innerW {
				out = append(out, m.theme.rowNormal.Render(truncateStr(prefix+statePlain, innerW)))
			} else {
				out = append(out, m.theme.rowNormal.Render(prefix)+stateStyled)
			}
		}
	}

	return out
}

type telemetryChip struct {
	plain  string
	styled string
}

func (m tuiModel) wrapTelemetryChips(chips []telemetryChip, maxWidth int) []string {
	const sepPlain = " | "
	sepStyled := m.theme.divider.Render(sepPlain)

	var lines []string
	var curPlain strings.Builder
	var curStyled strings.Builder
	curWidth := 0

	for _, ch := range chips {
		chW := len([]rune(ch.plain))
		if curWidth == 0 {
			if chW > maxWidth {
				lines = append(lines, m.theme.text.Render(truncateStr(ch.plain, maxWidth)))
				continue
			}
			curPlain.WriteString(ch.plain)
			curStyled.WriteString(ch.styled)
			curWidth = chW
			continue
		}
		if curWidth+len(sepPlain)+chW <= maxWidth {
			curPlain.WriteString(sepPlain)
			curPlain.WriteString(ch.plain)
			curStyled.WriteString(sepStyled)
			curStyled.WriteString(ch.styled)
			curWidth += len(sepPlain) + chW
		} else {
			lines = append(lines, curStyled.String())
			curPlain.Reset()
			curStyled.Reset()
			if chW > maxWidth {
				lines = append(lines, m.theme.text.Render(truncateStr(ch.plain, maxWidth)))
				curWidth = 0
				continue
			}
			curPlain.WriteString(ch.plain)
			curStyled.WriteString(ch.styled)
			curWidth = chW
		}
	}
	if curWidth > 0 {
		lines = append(lines, curStyled.String())
	}
	return lines
}

func (m tuiModel) styleGuardValue(guard string) string {
	switch guard {
	case "ebpf_tcx":
		return m.theme.healthy.Render(guard)
	case "nftables":
		return m.theme.text.Render(guard)
	case "disabled":
		return m.theme.warn.Render(guard)
	default:
		return m.theme.muted.Render(guard)
	}
}

func (m tuiModel) styleRateValue(rate float64, formatted string) string {
	switch {
	case rate >= 0.10:
		return m.theme.err.Render(formatted)
	case rate >= 0.03:
		return m.theme.warn.Render(formatted)
	default:
		return m.theme.text.Render(formatted)
	}
}

func clampNonNeg(v float64) float64 {
	if v < 0 {
		return 0
	}
	return v
}

func (m tuiModel) renderSessionsView(w int) string {
	cardW := w - 2
	if cardW < 56 {
		cardW = 56
	}
	if m.detail == nil {
		return m.theme.card.Width(cardW).Render(m.theme.muted.Render("Loading session telemetry..."))
	}

	ds := m.detail
	var b strings.Builder
	b.WriteString(m.theme.accent.Render(fmt.Sprintf("SESSIONS DETAIL · %s (%s)", ds.Instance, ds.Role)))
	b.WriteString("\n")
	b.WriteString(m.theme.muted.Render(fmt.Sprintf("Unit: %s (%s)  │  Profile: %s  │  Stealth: %s  │  Family: %s  │  Port: %d",
		ds.SystemdUnit, ds.SystemdState, ds.Profile, ds.StealthMode, ds.ModePrefer, ds.TunnelPort)))
	b.WriteString("\n\n")

	if !ds.Online || ds.Snapshot == nil {
		b.WriteString(m.theme.warn.Render("Runtime offline: " + ds.OfflineNote))
		b.WriteString("\n")
		return m.theme.card.Width(cardW).Render(b.String())
	}

	snap := ds.Snapshot
	activeStealth := nonEmpty(snap.ActiveStealthMode, ds.StealthMode)
	b.WriteString(fmt.Sprintf("Active Stealth: %s  │  Active Family: %s  │  Failover: %s  │  Streams: %d  │  Rotations: %d  │  RST Leaks: %d\n",
		m.theme.accent.Render(activeStealth),
		m.theme.text.Render(nonEmpty(snap.ActiveFamily, "-")),
		m.theme.text.Render(nonEmpty(snap.FailoverState, "-")),
		snap.ActiveStreams,
		snap.TotalRotations,
		snap.RSTLeaks,
	))
	for _, tl := range m.renderBattleTelemetryLines(snap, nil, 0, cardW-4) {
		b.WriteString(tl)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')

	if len(snap.Sessions) == 0 {
		note := "No active sessions."
		if snap.IdleSleeping {
			note = "Pool is idle-sleeping (Zero-Idle-Chatter: 0 active sessions)."
		}
		b.WriteString(m.theme.muted.Render(note))
		b.WriteString("\n")
		return m.theme.card.Width(cardW).Render(b.String())
	}

	hdr := fmt.Sprintf("%-10s %-6s %-13s %-22s %-22s %-8s %7s %6s %9s %9s %-5s",
		"ID", "FAM", "STEALTH", "LOCAL", "REMOTE", "AGE", "STREAMS", "RTT", "TX", "RX", "DRAIN")
	b.WriteString(m.theme.colHeader.Render(truncateStr(hdr, cardW-4)))
	b.WriteString("\n")

	maxRows := m.height - 14
	if maxRows < 4 {
		maxRows = 4
	}
	start := m.detailScroll
	if start > len(snap.Sessions)-1 {
		start = len(snap.Sessions) - 1
	}
	if start < 0 {
		start = 0
	}
	end := start + maxRows
	if end > len(snap.Sessions) {
		end = len(snap.Sessions)
	}

	for _, s := range snap.Sessions[start:end] {
		drain := "no"
		if s.Draining {
			drain = "yes"
		}
		line := fmt.Sprintf("%-10s %-6s %-13s %-22s %-22s %-8s %7d %5dms %9s %9s %-5s",
			truncateStr(s.ID, 10),
			truncateStr(s.Family, 6),
			truncateStr(nonEmpty(s.StealthMode, activeStealth), 13),
			truncateStr(s.LocalAddr, 22),
			truncateStr(s.RemoteAddr, 22),
			truncateStr(FormatAge(s.AgeSec), 8),
			s.ActiveStreams,
			s.RTTMs,
			FormatBytes(s.BytesTx),
			FormatBytes(s.BytesRx),
			drain,
		)
		b.WriteString(m.theme.rowNormal.Render(truncateStr(line, cardW-4)))
		b.WriteString("\n")
	}

	b.WriteString("\n" + m.theme.muted.Render("Press ↑↓/jk to scroll, r to refresh, esc/enter/q to return."))
	return m.theme.card.Width(cardW).Render(b.String())
}

func (m tuiModel) renderPickerModal(w int) string {
	modalW := w - 8
	if modalW > 78 {
		modalW = 78
	}
	if modalW < 48 {
		modalW = 48
	}

	var b strings.Builder
	b.WriteString(m.theme.accent.Render(m.picker.title))
	b.WriteString(m.theme.muted.Render(fmt.Sprintf("  ·  instance: %s", m.picker.instance)))
	b.WriteString("\n\n")

	for i, opt := range m.picker.options {
		curTag := ""
		if m.picker.current != "" && opt.value == m.picker.current {
			curTag = " (current)"
		}
		line := fmt.Sprintf("%d) %-14s %s%s", i+1, opt.label, opt.desc, curTag)
		if i == m.picker.cursor {
			b.WriteString(m.theme.accent.Render("▍ ") + m.theme.rowSelect.Render(truncateStr(line, modalW-8)))
		} else {
			b.WriteString("  " + m.theme.text.Render(fmt.Sprintf("%d) %-14s ", i+1, opt.label)) +
				m.theme.muted.Render(truncateStr(opt.desc+curTag, modalW-26)))
		}
		b.WriteString("\n")
	}

	b.WriteString("\n")
	b.WriteString(m.theme.muted.Render("↑↓/jk select  ·  1-9 quick pick  ·  enter apply  ·  esc cancel"))
	return "\n" + m.theme.modal.Width(modalW).Render(b.String())
}

func (m tuiModel) renderDoctorView(w int) string {
	cardW := w - 2
	if cardW < 56 {
		cardW = 56
	}
	var b strings.Builder
	titleStyle := m.theme.healthy
	if m.doctorHasErr {
		titleStyle = m.theme.warn
	}
	b.WriteString(titleStyle.Render(m.doctorTitle))
	b.WriteString("\n\n")

	vp := m.doctorViewportHeight()
	start := m.doctorScroll
	if start < 0 {
		start = 0
	}
	end := start + vp
	if end > len(m.doctorLines) {
		end = len(m.doctorLines)
	}
	for _, ln := range m.doctorLines[start:end] {
		switch {
		case strings.Contains(ln, "[PASS]"):
			b.WriteString(m.theme.healthy.Render(truncateStr(ln, cardW-4)))
		case strings.Contains(ln, "[WARN]"):
			b.WriteString(m.theme.warn.Render(truncateStr(ln, cardW-4)))
		case strings.Contains(ln, "[FAIL]"):
			b.WriteString(m.theme.err.Render(truncateStr(ln, cardW-4)))
		default:
			b.WriteString(m.theme.text.Render(truncateStr(ln, cardW-4)))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(m.theme.muted.Render(fmt.Sprintf("Lines %d-%d of %d  ·  ↑↓/jk/pgup/pgdn scroll  ·  esc/enter/q close",
		minInt(start+1, len(m.doctorLines)), end, len(m.doctorLines))))
	return m.theme.card.Width(cardW).Render(b.String())
}

func (m tuiModel) renderTokenModal(w int) string {
	modalW := w - 4
	if modalW < 56 {
		modalW = 56
	}
	var b strings.Builder
	b.WriteString(m.theme.accent.Render(fmt.Sprintf("KHAREJ PAIRING TOKEN · %s", m.tokenInstance)))
	b.WriteString("\n\n")
	b.WriteString(m.theme.muted.Render("Paste this token into `paqet-ir init` on your Iran node:"))
	b.WriteString("\n\n")
	b.WriteString(m.theme.text.Render(wrapText(m.tokenValue, modalW-6)))
	b.WriteString("\n\n")
	b.WriteString(m.theme.muted.Render("Press esc / enter / q to return."))
	return "\n" + m.theme.modal.Width(modalW).Render(b.String())
}

func (m tuiModel) renderConfirmRemoveModal(w int) string {
	modalW := w - 8
	if modalW > 74 {
		modalW = 74
	}
	if modalW < 48 {
		modalW = 48
	}

	var b strings.Builder
	b.WriteString(m.theme.err.Render(fmt.Sprintf("PERMANENTLY REMOVE INSTANCE · %s", m.removeTarget)))
	b.WriteString("\n\n")
	b.WriteString(m.theme.text.Render(fmt.Sprintf("This will stop/disable %s, delete its isolated firewall rules,", UnitName(m.removeTarget))))
	b.WriteString("\n")
	b.WriteString(m.theme.text.Render(fmt.Sprintf("and delete %s/%s.yaml.", m.mgr.ConfigDir, m.removeTarget)))
	b.WriteString("\n\n")
	b.WriteString(m.theme.muted.Render(fmt.Sprintf("Type exact instance slug %q and press Enter to confirm:", m.removeTarget)))
	b.WriteString("\n")
	b.WriteString(m.theme.inputBox.Width(modalW - 8).Render(m.removeInput + "█"))
	b.WriteString("\n")
	if m.removeMismatch {
		b.WriteString(m.theme.err.Render(fmt.Sprintf("Slug mismatch: expected %q", m.removeTarget)))
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(m.theme.muted.Render("enter confirm  ·  ctrl+u clear  ·  esc cancel"))
	return "\n" + m.theme.modalErr.Width(modalW).Render(b.String())
}

func (m tuiModel) renderHelpModal(w int) string {
	modalW := w - 8
	if modalW > 76 {
		modalW = 76
	}
	if modalW < 50 {
		modalW = 50
	}
	rows := [][2]string{
		{"↑↓ / j k", "Move instance selection"},
		{"enter", "Open detailed live sessions view"},
		{"p", "Switch KCP preset profile (eco/balanced/gaming/throughput/rescue)"},
		{"m", "Switch stealth wire mode (auto/tls13_real/stateless_psk)"},
		{"f", "Switch IP family preference (dual-v6/dual-v4/ipv6/ipv4)"},
		{"s", "Start / stop / restart systemd service"},
		{"d", "Run doctor diagnostics (preflight or --live)"},
		{"l", "Stream live journalctl logs (Ctrl-C to return)"},
		{"t", "Display Kharej paqet-ir:// pairing token"},
		{"n", "Launch interactive init wizard for a new instance"},
		{"x", "Remove selected instance (typed-slug confirmation)"},
		{"r", "Force immediate refresh (auto-refreshes every 2s)"},
		{"?", "Toggle this help screen"},
		{"q / Ctrl-C", "Quit management console"},
	}
	var b strings.Builder
	b.WriteString(m.theme.accent.Render("PAQET-IR KEYBINDINGS"))
	b.WriteString("\n\n")
	for _, r := range rows {
		b.WriteString(fmt.Sprintf("  %s  %s\n",
			m.theme.keyHint.Render(padRight(r[0], 11)),
			m.theme.text.Render(r[1]),
		))
	}
	b.WriteString("\n")
	b.WriteString(m.theme.muted.Render("Press esc / ? / enter / q to return."))
	return "\n" + m.theme.modal.Width(modalW).Render(b.String())
}

func (m tuiModel) renderFooter(w int) string {
	pairs := [][2]string{
		{"↑↓/jk", "select"},
		{"enter", "sessions"},
		{"p", "profile"},
		{"m", "mode"},
		{"f", "family"},
		{"s", "service"},
		{"d", "doctor"},
		{"l", "logs"},
		{"t", "token"},
		{"n", "init"},
		{"x", "remove"},
		{"r", "refresh"},
		{"?", "help"},
		{"q", "quit"},
	}
	parts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		parts = append(parts, m.theme.keyHint.Render(p[0])+" "+m.theme.keyLabel.Render(p[1]))
	}
	line := strings.Join(parts, "  ")
	return m.theme.footerBar.Width(w).Render(line)
}

func nonEmpty(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}

func truncateStr(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}

func padRight(s string, width int) string {
	r := []rune(s)
	if len(r) >= width {
		return string(r[:width])
	}
	return s + strings.Repeat(" ", width-len(r))
}

func padLeft(s string, width int) string {
	r := []rune(s)
	if len(r) >= width {
		return string(r[:width])
	}
	return strings.Repeat(" ", width-len(r)) + s
}

func wrapText(s string, width int) string {
	if width <= 0 || len(s) <= width {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i += width {
		end := i + width
		if end > len(s) {
			end = len(s)
		}
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(s[i:end])
	}
	return b.String()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
