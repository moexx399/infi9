package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// Palette modelled on k9s' default skin.
var (
	colBg          = tcell.ColorBlack
	colFg          = tcell.ColorWhite
	colLogo        = tcell.ColorOrange
	colInfoLabel   = tcell.ColorOrange
	colInfoValue   = tcell.ColorWhite
	colMenuKey     = tcell.ColorDodgerBlue
	colMenuNumKey  = tcell.ColorFuchsia
	colMenuDesc    = tcell.ColorWhite
	colBorder      = tcell.ColorDodgerBlue
	colBorderFocus = tcell.ColorLightSkyBlue
	colTitle       = tcell.ColorAqua
	colTitleScope  = tcell.ColorFuchsia
	colCounter     = tcell.ColorPapayaWhip
	colFilter      = tcell.ColorSeaGreen
	colHeader      = tcell.ColorWhite
	colRow         = tcell.ColorLightSkyBlue
	colFolder      = tcell.ColorDodgerBlue
	colDim         = tcell.ColorSlateGray
	colOK          = tcell.ColorPaleGreen
	colWarn        = tcell.ColorOrange
	colErr         = tcell.ColorOrangeRed
	colCursorBg    = tcell.ColorAqua
	colCursorFg    = tcell.ColorBlack
	colCrumbBg     = tcell.ColorAqua
	colCrumbActive = tcell.ColorOrange
	colFlashInfo   = tcell.ColorNavajoWhite
	colDanger      = tcell.ColorRed
)

// tag renders a tview color tag for a tcell color.
func tag(c tcell.Color) string { return "[" + c.CSS() + "]" }

func init() {
	tview.Styles.PrimitiveBackgroundColor = colBg
	tview.Styles.ContrastBackgroundColor = colBg
	tview.Styles.MoreContrastBackgroundColor = colBg
	tview.Styles.BorderColor = colBorder
	tview.Styles.TitleColor = colTitle
	tview.Styles.GraphicsColor = colBorder
	tview.Styles.PrimaryTextColor = colFg
	tview.Styles.SecondaryTextColor = colInfoLabel
	tview.Styles.TertiaryTextColor = colOK
	tview.Styles.InverseTextColor = colCursorFg
	tview.Styles.ContrastSecondaryTextColor = colMenuKey
	// k9s draws single-line borders whether or not a view has focus.
	tview.Borders.HorizontalFocus = tview.Borders.Horizontal
	tview.Borders.VerticalFocus = tview.Borders.Vertical
	tview.Borders.TopLeftFocus = tview.Borders.TopLeft
	tview.Borders.TopRightFocus = tview.Borders.TopRight
	tview.Borders.BottomLeftFocus = tview.Borders.BottomLeft
	tview.Borders.BottomRightFocus = tview.Borders.BottomRight
}

const mask = "••••••••"

// age renders a k9s-style short age ("5d", "3h", "12m", "40s").
func age(t time.Time) string {
	if t.IsZero() {
		return "n/a"
	}
	d := time.Since(t)
	switch {
	case d < 0:
		return "0s"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d < 365*24*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	default:
		return fmt.Sprintf("%dy", int(d.Hours()/24/365))
	}
}

// oneLine flattens multi-line values for table cells.
func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if max > 0 && len([]rune(s)) > max {
		r := []rune(s)
		return string(r[:max-1]) + "…"
	}
	return s
}

// logo is "infi9" in figlet's standard font.
var logo = func() []string {
	glyphs := [][]string{
		{" _ ", "(_)", "| |", "| |", "|_|"},                       // i
		{"       ", " _ __  ", "| '_ \\ ", "| | | |", "|_| |_|"},  // n
		{"  __ ", " / _|", "| |_ ", "|  _|", "|_|  "},             // f
		{" _ ", "(_)", "| |", "| |", "|_|"},                       // i
		{"  ___  ", " / _ \\ ", "| (_) |", " \\__, |", "   /_/ "}, // 9
	}
	out := make([]string, 5)
	for _, g := range glyphs {
		for i := range out {
			out[i] += g[i]
		}
	}
	return out
}()
