// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// Options configures one console session.
type Options struct {
	API    API
	Screen tcell.Screen // the terminal; tests pass a simulation screen
	Socket string       // shown when Core cannot be reached
	// TTY1 is the host's own screen: it starts locked, locks again after IdleLock without input
	// and cannot be quit. Otherwise the session is an already signed-in root shell.
	TTY1     bool
	ViaSSH   bool          // SSH_CONNECTION is set: disabling SSH here would cut this session
	IdleLock time.Duration // default 10 minutes
	Poll     time.Duration // screen refresh period, default 5 seconds
	OpPoll   time.Duration // operation follow period, default 1 second
	Colors   int           // colours the terminal shows; 0 asks Screen
	Now      func() time.Time
	Stdout   io.Writer // where "print to copy" writes, default os.Stdout

	// LinuxPalette says the terminal is the Linux console with linuxPalette loaded into it.
	LinuxPalette bool
}

// screenDef is one menu entry: a view of Core's state and the primitive that takes the keyboard
// when the operator steps into it.
type screenDef struct {
	title   string
	view    tview.Primitive
	focus   tview.Primitive
	refresh func()
	tick    func() // repaint once a second (countdowns)
}

// App is the console. It holds what Core last reported and nothing else; every change is a call to API.
type App struct {
	opt     Options
	api     API
	tv      *tview.Application
	scr     tcell.Screen
	pal     palette
	ctx     context.Context
	cancel  context.CancelFunc
	pending sync.WaitGroup

	pages     *tview.Pages
	root      *tview.Flex
	header    *tview.Flex
	headLeft  *tview.TextView
	headRight *tview.TextView
	splashRow *tview.Flex
	menu      *tview.List
	content   *tview.Pages
	footer    *tview.TextView
	down      *tview.TextView
	splash    *tview.Flex
	splashTop *tview.TextView
	splashClk *tview.TextView
	splashMid *tview.TextView
	splashEnd *tview.TextView

	screens   []*screenDef
	cur       int
	inContent bool
	dialogs   []*dialog
	dialogSeq int

	locked      bool
	isDown      bool
	idle        *time.Timer
	refreshedAt time.Time
	refreshing  bool

	host Host // last good GET /host

	dash    *dashboard
	vms     vmsView
	cluster clusterView
	updates updatesView
	network networkView
	hostScr hostView
}

// New builds the console on opt.Screen.
func New(opt Options) *App {
	if opt.IdleLock == 0 {
		opt.IdleLock = 10 * time.Minute
	}
	if opt.Poll == 0 {
		opt.Poll = 5 * time.Second
	}
	if opt.OpPoll == 0 {
		opt.OpPoll = time.Second
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Stdout == nil {
		opt.Stdout = os.Stdout
	}
	a := &App{opt: opt, api: opt.API, scr: opt.Screen, tv: tview.NewApplication(), locked: opt.TTY1}
	a.ctx, a.cancel = context.WithCancel(context.Background())
	a.tv.SetScreen(opt.Screen)
	opt.Screen.EnablePaste()
	colors := opt.Colors
	if colors == 0 {
		colors = opt.Screen.Colors()
	}
	a.pal = paletteFor(colors, opt.LinuxPalette)
	a.pal.apply()
	a.build()
	if opt.TTY1 {
		a.idle = time.AfterFunc(opt.IdleLock, func() { a.ui(a.lock) })
	}
	return a
}

// splashWidth is the width of the card on the lock screen: the lockup and a little room around it.
const splashWidth = 76

func (a *App) build() {
	p := a.pal
	canvas := p.color(p.canvas)
	text := func(align int) *tview.TextView {
		v := tview.NewTextView().SetDynamicColors(true).SetTextAlign(align)
		v.SetBackgroundColor(canvas)
		return v
	}
	a.headLeft, a.headRight = text(tview.AlignLeft), text(tview.AlignRight)
	a.header = tview.NewFlex().AddItem(a.headLeft, 0, 1, false).AddItem(a.headRight, 30, 0, false)
	a.footer = text(tview.AlignLeft)

	a.menu = tview.NewList().ShowSecondaryText(false).SetHighlightFullLine(true)
	a.menu.SetBorder(true).SetBorderPadding(0, 0, 1, 0)
	a.menu.SetMainTextColor(p.color(p.text))
	a.menu.SetSelectedStyle(p.selected())
	a.content = tview.NewPages()
	a.content.SetBackgroundColor(canvas)

	a.screens = []*screenDef{a.statusScreen(), a.vmsScreen(), a.clusterScreen(), a.updatesScreen(), a.networkScreen(), a.hostScreen()}
	for i, s := range a.screens {
		a.menu.AddItem(fmt.Sprintf("%d  %s", i+1, s.title), "", 0, nil)
		a.content.AddPage(s.title, s.view, true, i == 0)
	}
	a.menu.SetChangedFunc(func(i int, _, _ string, _ rune) { a.show(i) })
	a.menu.SetSelectedFunc(func(int, string, string, rune) { a.enter() })

	body := tview.NewFlex().AddItem(a.menu, 24, 0, true).AddItem(a.content, 0, 1, false)
	a.root = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(a.header, 1, 0, false).
		AddItem(body, 0, 1, true).
		AddItem(a.footer, 1, 0, false)

	// The lock screen: a bar on top, one navy card in the middle with the lockup, what to read
	// off the host and the prompt, and the key hints below. A Flex draws no background of its own,
	// so the space around the card is filled boxes.
	space := func() *tview.Box { return tview.NewBox().SetBackgroundColor(canvas) }
	a.splashTop, a.splashClk = text(tview.AlignLeft), text(tview.AlignRight)
	a.splashEnd = text(tview.AlignCenter)
	a.splashMid = tview.NewTextView().SetDynamicColors(true).SetTextAlign(tview.AlignCenter)
	a.splashMid.SetBorder(true).SetBorderPadding(1, 1, 2, 2)
	a.splashRow = tview.NewFlex().AddItem(space(), 0, 1, false).AddItem(a.splashMid, splashWidth, 0, true).AddItem(space(), 0, 1, false)
	top := tview.NewFlex().AddItem(a.splashTop, 0, 1, false).AddItem(a.splashClk, 12, 0, false)
	a.splash = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(top, 1, 0, false).AddItem(space(), 0, 1, false).AddItem(a.splashRow, 0, 0, true).
		AddItem(space(), 0, 1, false).AddItem(a.splashEnd, 1, 0, false)

	a.down = tview.NewTextView().SetDynamicColors(true).SetTextAlign(tview.AlignCenter)
	a.down.SetBorder(true).SetTitle(" Nex Core ")
	downPage := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(nil, 0, 1, false).AddItem(a.down, 21, 0, true).AddItem(nil, 0, 1, false)

	a.pages = tview.NewPages().AddPage("main", a.root, true, true).AddPage("splash", a.splash, true, a.locked).AddPage("down", downPage, true, false)
	a.tv.SetRoot(a.pages, true).SetInputCapture(a.capture)
	a.refocus()
	a.redrawChrome()
}

// Run shows the console until the operator quits or Stop is called.
func (a *App) Run() error {
	defer a.cancel()
	if a.idle != nil {
		defer a.idle.Stop()
	}
	a.refresh()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-a.ctx.Done():
				return
			case <-t.C:
				a.ui(a.tick)
			}
		}
	}()
	return a.tv.Run()
}

// Stop ends Run.
func (a *App) Stop() {
	a.cancel()
	a.tv.Stop()
}

// ui runs f on the interface goroutine, and redraws.
func (a *App) ui(f func()) {
	if a.ctx.Err() == nil {
		a.tv.QueueUpdateDraw(f)
	}
}

// readTimeout bounds a background read, so a Core that stopped answering shows an error
// instead of a screen that never changes. actionTimeout bounds an operator's action.
const (
	readTimeout   = 15 * time.Second
	actionTimeout = 3 * time.Minute
)

// fetch calls Core in the background and delivers the result on the interface goroutine.
func fetch[T any](a *App, call func(context.Context) (T, error), done func(T, error)) {
	fetchWithin(a, readTimeout, call, done)
}

func fetchWithin[T any](a *App, limit time.Duration, call func(context.Context) (T, error), done func(T, error)) {
	a.pending.Add(1)
	go func() {
		defer a.pending.Done()
		ctx, cancel := context.WithTimeout(a.ctx, limit)
		defer cancel()
		v, err := call(ctx)
		if errors.Is(err, context.DeadlineExceeded) && a.ctx.Err() == nil {
			err = errors.New("Nex Core did not answer in time.")
		}
		a.ui(func() { done(v, err) })
	}()
}

// work is fetch for an operator's action: a dialog says it is under way, and Core's refusal
// is shown instead of done being called. An answer that arrives after the console locked is
// dropped, so nothing opens over the lock screen.
func work[T any](a *App, title string, call func(context.Context) (T, error), done func(T)) {
	wasLocked := a.locked
	progress := a.open(dialogSpec{title: title, text: "Waiting for Nex Core...", buttons: []buttonSpec{cancelButton("Hide")}})
	fetchWithin(a, actionTimeout, call, func(v T, err error) {
		a.closeDialog(progress)
		if a.locked && !wasLocked {
			return
		}
		if err != nil {
			a.fail(title, err)
			return
		}
		done(v)
	})
}

func (a *App) now() time.Time { return a.opt.Now() }

// refresh reads Core again for the header and the screen being shown.
func (a *App) refresh() {
	a.refreshedAt = a.now()
	a.refreshing = true
	fetch(a, a.api.Host, func(h Host, err error) {
		a.refreshing = false
		if a.readFailed(err) {
			return
		}
		a.host = h
		a.redrawChrome()
		a.renderStatus()
		a.renderNetwork()
		a.renderHostScreen()
	})
	if s := a.screens[a.cur]; s.refresh != nil {
		s.refresh()
	}
}

// readFailed handles a failed background read. It returns true when err is set. An unreachable
// Core brings up the "not running" page; any success takes it down again.
func (a *App) readFailed(err error) bool {
	if err == nil {
		a.setDown(false)
		return false
	}
	if errors.Is(err, ErrUnreachable) {
		a.setDown(true)
	}
	return true
}

func (a *App) setDown(down bool) {
	if down == a.isDown {
		return
	}
	a.isDown = down
	if down {
		a.down.SetText("\n" + strings.Join(a.pal.lockup(a.pal.card), "\n") + fmt.Sprintf("\n\n[::b]Nex Core is not running[-::-]\n\nThe console cannot reach Nex Core on\n%s\n\nIt starts by itself at boot. Start it with: systemctl start nex-core-local\n\nPress Enter to try again.", tview.Escape(a.opt.Socket)))
		a.pages.ShowPage("down")
		a.tv.SetFocus(a.down)
	} else {
		a.pages.HidePage("down")
		a.refocus()
	}
	a.redrawChrome()
}

func (a *App) tick() {
	a.redrawChrome()
	if s := a.screens[a.cur]; s.tick != nil {
		s.tick()
	}
	if !a.refreshing && a.now().Sub(a.refreshedAt) >= a.opt.Poll && (!a.hasDialog() || a.isDown) {
		a.refresh()
	}
}

// show switches the content to screen i and reads it.
func (a *App) show(i int) {
	a.cur = i
	a.content.SwitchToPage(a.screens[i].title)
	if s := a.screens[i]; s.refresh != nil {
		s.refresh()
	}
	a.redrawChrome()
}

// enter moves the keyboard from the menu into the screen the menu highlights. A menu shortcut
// reports the selection before it reports the change, so the screen is shown here too.
func (a *App) enter() {
	if i := a.menu.GetCurrentItem(); i != a.cur {
		a.show(i)
	}
	a.inContent = true
	a.tv.SetFocus(a.screens[a.cur].focus)
	a.redrawChrome()
}

func (a *App) back() {
	a.inContent = false
	a.tv.SetFocus(a.menu)
	a.redrawChrome()
}

// lock covers the console with the lock screen on the host's own screen.
func (a *App) lock() {
	a.closeDialogs()
	a.back()
	a.setLocked(true)
}

// setLocked shows or hides the lock screen. Unlocking opens the dashboard.
func (a *App) setLocked(locked bool) {
	a.locked = locked
	if locked {
		a.pages.ShowPage("splash")
	} else {
		a.pages.HidePage("splash")
		a.menu.SetCurrentItem(0)
		a.show(0)
	}
	a.refocus()
	a.redrawChrome()
}

func (a *App) unlockDialog() {
	a.open(dialogSpec{
		title:  "Unlock",
		text:   "Enter the root password to use this console.",
		fields: []fieldSpec{{label: "Password", mask: true}},
		buttons: []buttonSpec{
			{label: "Unlock", run: func(v values) {
				work(a, "Unlock", func(ctx context.Context) (struct{}, error) {
					return struct{}{}, unlockError(a.api.Unlock(ctx, v["Password"]))
				}, func(struct{}) { a.setLocked(false) })
			}},
			cancelButton("Cancel"),
		},
	})
}

// unlockError words a refused unlock: Core's sentence, with the wait when it is rate limiting.
func unlockError(err error) error {
	var e *APIError
	if errors.As(err, &e) && e.Status == 401 {
		return errors.New("Wrong password. Try again.")
	}
	if errors.As(err, &e) && e.Status == 429 && e.RetryAfter > 0 {
		return fmt.Errorf("Too many attempts. Try again in %d seconds.", e.RetryAfter)
	}
	return err
}

func (a *App) capture(ev *tcell.EventKey) *tcell.EventKey {
	if a.idle != nil {
		a.idle.Reset(a.opt.IdleLock)
	}
	switch {
	case ev.Key() == tcell.KeyCtrlC:
		if a.opt.TTY1 {
			return nil
		}
		return ev
	case a.isDown:
		switch {
		case ev.Key() == tcell.KeyEnter:
			a.refresh()
		case ev.Rune() == 'q' && !a.opt.TTY1:
			a.Stop()
		}
		return nil
	case a.hasDialog():
		return ev
	case a.locked:
		if ev.Key() == tcell.KeyEnter || ev.Rune() == 'u' || ev.Rune() == 'U' {
			a.unlockDialog()
		}
		return nil
	}
	switch {
	case ev.Rune() == 'q' && ev.Key() == tcell.KeyRune:
		if !a.opt.TTY1 {
			a.Stop()
		}
		return nil
	case ev.Rune() == 'L' && a.opt.TTY1:
		a.lock()
		return nil
	case ev.Key() == tcell.KeyRune && ev.Rune() >= '1' && int(ev.Rune()-'1') < len(a.screens):
		a.menu.SetCurrentItem(int(ev.Rune() - '1'))
		a.enter()
		return nil
	case ev.Key() == tcell.KeyEscape || ev.Key() == tcell.KeyLeft:
		if a.inContent {
			a.back()
			return nil
		}
	case ev.Key() == tcell.KeyRight && !a.inContent:
		a.enter()
		return nil
	}
	return ev
}

// redrawChrome repaints the header, the key hints and the lock screen.
func (a *App) redrawChrome() {
	a.paintHeader()
	a.paintFooter()
	a.paintSplash()
}

// paintHeader is one row: the name, the host and its version, and on the right the state and time.
func (a *App) paintHeader() {
	p, h := a.pal, a.host
	left := " " + p.boldText("nex") + " " + p.accentText("│ Core")
	if h.Hostname != "" {
		left += p.mutedText("  ·  ") + p.boldText(h.Hostname)
	}
	if h.Version != "" {
		left += p.mutedText("  ·  " + h.Version)
	}
	right := p.boldText(a.now().Format("15:04")) + " "
	if a.opt.TTY1 {
		right = p.okText("Unlocked") + "   " + right
	}
	a.headLeft.SetText(left)
	a.headRight.SetText(right)
}

func (a *App) paintFooter() {
	p := a.pal
	var hint string
	switch {
	case a.isDown:
		hint = p.keycap("Enter", "Try again")
	case a.hasDialog():
		hint = p.keycap("Tab", "Next field") + p.keycap("Enter", "Select") + p.keycap("Esc", "Cancel")
	default:
		hint = p.keycap("↑↓", "Move") + p.keycap("Enter", "Select") + p.keycap("Esc", "Back") + p.keycap("1-6", "Screens")
		if a.opt.TTY1 {
			hint += p.keycap("L", "Lock") + p.keycap("Alt+F2", "Login prompt")
		} else {
			hint += p.keycap("q", "Quit")
		}
	}
	a.footer.SetText(" " + hint)
}

// paintSplash writes the lock screen: one card with the lockup, what to read off this host, and
// the prompt, between the top bar and the key hints.
func (a *App) paintSplash() {
	if !a.opt.TTY1 {
		return
	}
	p, h := a.pal, a.host
	lines := append(p.lockup(p.card), "")
	if h.Hostname == "" && h.Version == "" {
		lines = append(lines, p.mutedText("Reading from Nex Core..."))
	} else {
		lines = append(lines, p.boldText(h.Hostname), "Nex Core "+tview.Escape(h.Version), tview.Escape(managementLine(h.Management)))
		if h.WebURL != "" {
			lines = append(lines, p.mutedText("Manage this host at ")+p.accentText(h.WebURL))
		}
		lines = append(lines, controllerLine(p, h.Controller, a.now()))
	}
	const prompt = "   Press Enter to unlock   "
	blank := strings.Repeat(" ", len(prompt))
	lines = append(lines, "", p.button(blank), p.button(prompt), p.button(blank))
	a.splashMid.SetText(strings.Join(lines, "\n"))
	a.splash.ResizeItem(a.splashRow, len(lines)+4, 0) // the lines, the border and its padding
	a.splashTop.SetText(" " + p.warnText("Locked"))
	a.splashClk.SetText(p.boldText(a.now().Format("15:04")) + " ")
	a.splashEnd.SetText(p.keycap("Enter", "Unlock") + p.keycap("Alt+F2", "Login prompt"))
}

// newRequestID is a fresh operation ID in the form `nex` prints.
func newRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("nex-%x", b)
}

// opState says whether an operation record is finished and, if it failed, why. Each of Core's
// operation routes has its own words for the same thing.
type opState func(Operation) (done bool, failure string)

func vmOp(o Operation) (bool, string) {
	switch o.Status {
	case "completed", "succeeded":
		return true, ""
	case "running", "pending", "queued", "":
		return false, ""
	}
	return true, firstOf(o.Failure(), "The operation did not finish: "+o.Status)
}

func updateOp(o Operation) (bool, string) {
	if o.FinishedAt == nil {
		return false, ""
	}
	return true, o.Failure()
}

func firstOf(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

// follow shows an operation's progress until Core reports it finished, then runs then. The
// operation lives in Core: closing the dialog only stops watching.
func (a *App) follow(title string, op Operation, poll func(context.Context, string) (Operation, error), state opState, then func()) {
	id := firstOf(op.OperationID, op.ID)
	d := a.open(dialogSpec{title: title, text: "Request ID: " + id + "\nStatus: starting\n\n", buttons: []buttonSpec{cancelButton("Hide")}})
	var step func(Operation)
	step = func(o Operation) {
		if d.closed {
			return
		}
		if done, failure := state(o); done {
			a.closeDialog(d)
			if failure != "" {
				a.fail(title, errors.New(failure))
				return
			}
			a.message(title, "Done.")
			if then != nil {
				then()
			}
			return
		}
		d.text.SetText(strings.TrimSpace(fmt.Sprintf("Request ID: %s\nStatus: %s %s\n%s", id, firstOf(o.Status, o.Phase), o.Stage, o.Failure())))
		go func() {
			select {
			case <-a.ctx.Done():
				return
			case <-time.After(a.opt.OpPoll):
			}
			next, err := poll(a.ctx, id)
			// A Core that is restarting is still working; keep watching until the dialog is hidden.
			a.ui(func() {
				if err != nil && !errors.Is(err, ErrUnreachable) {
					a.closeDialog(d)
					a.fail(title, err)
					return
				}
				if err != nil {
					next = o
				}
				step(next)
			})
		}()
	}
	step(op)
}
