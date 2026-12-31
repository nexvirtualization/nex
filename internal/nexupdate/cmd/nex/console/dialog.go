// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// values are what the operator entered, by field label. A ticked box is "yes".
type values map[string]string

type fieldSpec struct {
	label   string
	value   string
	mask    bool     // password field
	check   bool     // checkbox
	options []string // drop-down; value picks the initial option
}

type buttonSpec struct {
	label  string
	cancel bool // closes without validation or run
	run    func(values)
}

// dialogSpec describes one dialog: explanatory text, optional fields, buttons. check runs before
// a non-cancel button closes the dialog; the sentence it returns is shown and the dialog stays.
type dialogSpec struct {
	title    string
	text     string
	danger   bool
	fields   []fieldSpec
	textRows int // reserve room and scrolling for text that will be updated
	buttons  []buttonSpec
	check    func(values) string
}

type dialog struct {
	name   string
	form   *tview.Form // nil for a plain view such as the log
	text   *tview.TextView
	focus  tview.Primitive
	at     int // form element that had the keyboard when another dialog opened above
	closed bool
}

// rememberFocus notes which field or button has the keyboard, for when the dialog above closes.
func (d *dialog) rememberFocus() {
	if d.form == nil {
		return
	}
	if item, button := d.form.GetFocusedItemIndex(); item >= 0 {
		d.at = item
	} else if button >= 0 {
		d.at = d.form.GetFormItemCount() + button
	}
}

func cancelButton(label string) buttonSpec { return buttonSpec{label: label, cancel: true} }

func (a *App) hasDialog() bool { return len(a.dialogs) > 0 }

// open shows a dialog over everything and gives it the keyboard.
func (a *App) open(s dialogSpec) *dialog {
	d := &dialog{}
	width, height := a.scr.Size()
	w := min(70, width-2)
	var lines []string
	for _, para := range strings.Split(s.text, "\n") {
		if para == "" {
			lines = append(lines, "")
			continue
		}
		lines = append(lines, tview.WordWrap(para, w-4)...)
	}

	border := a.pal.color(a.pal.accent)
	if s.danger {
		border = a.pal.color(a.pal.bad)
	}
	d.text = tview.NewTextView().SetText(strings.Join(lines, "\n"))
	d.form = tview.NewForm().SetItemPadding(0).SetButtonsAlign(tview.AlignCenter)
	// Fields are sunk into the screen colour. Buttons are action blue, red in a dialog that
	// warns; the focused one turns platinum.
	ink := a.pal.color(a.pal.canvas)
	d.form.SetLabelColor(a.pal.color(a.pal.muted)).SetFieldBackgroundColor(ink).SetFieldTextColor(a.pal.color(a.pal.text)).SetBorderPadding(0, 0, 1, 1)
	button := tcell.StyleDefault.Background(a.pal.color(a.pal.action)).Foreground(a.pal.color(a.pal.text))
	if s.danger {
		button = tcell.StyleDefault.Background(border).Foreground(ink)
	}
	d.form.SetButtonStyle(button.Bold(true))
	d.form.SetButtonActivatedStyle(tcell.StyleDefault.Background(a.pal.color(a.pal.text)).Foreground(ink).Bold(true))
	for _, f := range s.fields {
		switch {
		case f.check:
			d.form.AddCheckbox(f.label, f.value != "", nil)
		case len(f.options) > 0:
			initial := 0
			for i, o := range f.options {
				if o == f.value {
					initial = i
				}
			}
			d.form.AddDropDown(f.label, f.options, initial, nil)
		case f.mask:
			d.form.AddPasswordField(f.label, f.value, 30, '*', nil)
		default:
			d.form.AddInputField(f.label, f.value, w-30, nil, nil)
		}
	}
	var primary func()
	for _, b := range s.buttons {
		b := b
		press := func() {
			v := d.values(s.fields)
			if !b.cancel && s.check != nil {
				if msg := s.check(v); msg != "" {
					a.message("Check the form", msg)
					return
				}
			}
			a.closeDialog(d)
			if !b.cancel && b.run != nil {
				b.run(v)
			}
		}
		if primary == nil && !b.cancel {
			primary = press
		}
		d.form.AddButton(b.label, press)
	}
	d.form.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		_, focused := d.form.GetFocusedItemIndex()
		if focused >= 0 && (ev.Key() == tcell.KeyPgUp || ev.Key() == tcell.KeyPgDn) {
			d.text.InputHandler()(ev, func(tview.Primitive) {})
			return nil
		}
		if focused < 0 || (ev.Key() != tcell.KeyLeft && ev.Key() != tcell.KeyRight) {
			return ev
		}
		count := d.form.GetButtonCount()
		if ev.Key() == tcell.KeyLeft {
			focused = (focused + count - 1) % count
		} else {
			focused = (focused + 1) % count
		}
		a.tv.SetFocus(d.form.GetButton(focused))
		return nil
	})
	d.form.SetCancelFunc(func() { a.closeDialog(d) })
	if primary != nil {
		d.form.SetSubmitFunc(primary)
	}

	body := tview.NewFlex().SetDirection(tview.FlexRow)
	body.Box = tview.NewBox().SetBackgroundColor(a.pal.color(a.pal.card))
	body.Box.Primitive = body
	body.SetBorder(true).SetTitle(" " + s.title + " ").SetBorderColor(border)
	if s.danger {
		body.SetTitleColor(border)
	}
	formRows := len(s.fields) + 1 // fields and buttons
	if len(s.fields) > 0 {
		formRows++ // the empty line above the buttons
	}
	textRows := max(len(lines), s.textRows)
	h := min(2+formRows+textRows+1, height-2)
	textRows = min(textRows, max(1, h-2-formRows-1))
	if textRows > 0 {
		body.AddItem(d.text, textRows, 0, false)
		if textRows < len(lines) || s.textRows > 0 {
			hint := tview.NewTextView().SetText("Buttons: PgUp/PgDn scroll text")
			hint.SetTextColor(a.pal.color(a.pal.muted))
			body.AddItem(hint, 1, 0, false)
		} else {
			body.AddItem(nil, 1, 0, false)
		}
	}
	body.AddItem(d.form, 0, 1, true)

	layout := tview.NewFlex().
		AddItem(nil, 0, 1, false).
		AddItem(tview.NewFlex().SetDirection(tview.FlexRow).
			AddItem(nil, 0, 1, false).
			AddItem(body, h, 0, true).
			AddItem(nil, 0, 1, false), w, 0, true).
		AddItem(nil, 0, 1, false)
	a.push(d, layout, d.form)
	return d
}

// push puts a whole-screen layout above everything and gives the keyboard to focus. It is
// closed like a dialog.
func (a *App) push(d *dialog, layout, focus tview.Primitive) {
	a.dialogSeq++
	d.name, d.focus = fmt.Sprintf("dialog%d", a.dialogSeq), focus
	if n := len(a.dialogs); n > 0 {
		a.dialogs[n-1].rememberFocus() // before the new page takes the keyboard
	}
	a.pages.AddPage(d.name, layout, true, true)
	a.dialogs = append(a.dialogs, d)
	a.tv.SetFocus(focus)
	a.redrawChrome()
}

func (d *dialog) values(fields []fieldSpec) values {
	v := values{}
	for _, f := range fields {
		switch item := d.form.GetFormItemByLabel(f.label).(type) {
		case *tview.InputField:
			v[f.label] = item.GetText()
		case *tview.Checkbox:
			if item.IsChecked() {
				v[f.label] = "yes"
			}
		case *tview.DropDown:
			_, v[f.label] = item.GetCurrentOption()
		}
	}
	return v
}

// closeDialog removes d, whether or not it is the top one, and returns the keyboard to the
// dialog beneath or to the screen.
func (a *App) closeDialog(d *dialog) {
	if d.closed {
		return
	}
	d.closed = true
	a.pages.RemovePage(d.name)
	for i, o := range a.dialogs {
		if o == d {
			a.dialogs = append(a.dialogs[:i], a.dialogs[i+1:]...)
			break
		}
	}
	a.refocus()
	a.redrawChrome()
}

func (a *App) closeDialogs() {
	for len(a.dialogs) > 0 {
		a.closeDialog(a.dialogs[len(a.dialogs)-1])
	}
}

// refocus puts the keyboard on the top dialog, or on the menu or screen the operator was in.
func (a *App) refocus() {
	switch {
	case a.hasDialog():
		top := a.dialogs[len(a.dialogs)-1]
		if top.form != nil {
			top.form.SetFocus(top.at)
		}
		a.tv.SetFocus(top.focus)
	case a.isDown:
		a.tv.SetFocus(a.down)
	case a.locked:
		a.tv.SetFocus(a.splashMid)
	case a.inContent:
		a.tv.SetFocus(a.screens[a.cur].focus)
	default:
		a.tv.SetFocus(a.menu)
	}
}

// message is a dialog with one OK button.
func (a *App) message(title, text string) *dialog {
	return a.open(dialogSpec{title: title, text: text, buttons: []buttonSpec{cancelButton("OK")}})
}

// fail shows Core's own sentence for a refused or failed action.
func (a *App) fail(title string, err error) {
	a.open(dialogSpec{title: title, text: err.Error(), danger: true, buttons: []buttonSpec{cancelButton("OK")}})
}

// confirm asks a yes/no question; danger paints the dialog red.
func (a *App) confirm(title, text, yes string, danger bool, run func()) {
	a.open(dialogSpec{title: title, text: text, danger: danger, buttons: []buttonSpec{
		{label: yes, run: func(values) { run() }},
		cancelButton("Cancel"),
	}})
}
