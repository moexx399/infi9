package ui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// skinSlots maps config names to the palette variables they set.
var skinSlots = map[string]*tcell.Color{
	"background":   &colBg,
	"foreground":   &colFg,
	"logo":         &colLogo,
	"info-label":   &colInfoLabel,
	"info-value":   &colInfoValue,
	"menu-key":     &colMenuKey,
	"menu-num-key": &colMenuNumKey,
	"menu-desc":    &colMenuDesc,
	"border":       &colBorder,
	"border-focus": &colBorderFocus,
	"title":        &colTitle,
	"scope":        &colTitleScope,
	"counter":      &colCounter,
	"filter":       &colFilter,
	"header":       &colHeader,
	"row":          &colRow,
	"folder":       &colFolder,
	"dim":          &colDim,
	"ok":           &colOK,
	"warn":         &colWarn,
	"error":        &colErr,
	"cursor-bg":    &colCursorBg,
	"cursor-fg":    &colCursorFg,
	"crumb":        &colCrumbBg,
	"crumb-active": &colCrumbActive,
	"flash":        &colFlashInfo,
	"danger":       &colDanger,
}

// builtinSkins are named palettes; unset slots keep the default (k9s) look.
var builtinSkins = map[string]map[string]string{
	"default": {},
	"dracula": {
		"background": "#282a36", "foreground": "#f8f8f2", "logo": "#ff79c6", "info-label": "#ffb86c", "info-value": "#f8f8f2",
		"menu-key": "#8be9fd", "menu-num-key": "#ff79c6", "border": "#6272a4", "border-focus": "#bd93f9", "title": "#8be9fd",
		"scope": "#ff79c6", "counter": "#f1fa8c", "filter": "#50fa7b", "row": "#bd93f9", "folder": "#8be9fd", "dim": "#6272a4",
		"ok": "#50fa7b", "warn": "#ffb86c", "error": "#ff5555", "cursor-bg": "#44475a", "cursor-fg": "#f8f8f2",
		"crumb": "#6272a4", "crumb-active": "#ff79c6", "flash": "#f1fa8c",
	},
	"nord": {
		"background": "#2e3440", "foreground": "#eceff4", "logo": "#88c0d0", "info-label": "#ebcb8b", "info-value": "#e5e9f0",
		"menu-key": "#81a1c1", "menu-num-key": "#b48ead", "border": "#4c566a", "border-focus": "#88c0d0", "title": "#8fbcbb",
		"scope": "#b48ead", "counter": "#ebcb8b", "filter": "#a3be8c", "row": "#d8dee9", "folder": "#81a1c1", "dim": "#4c566a",
		"ok": "#a3be8c", "warn": "#d08770", "error": "#bf616a", "cursor-bg": "#88c0d0", "cursor-fg": "#2e3440",
		"crumb": "#81a1c1", "crumb-active": "#ebcb8b", "flash": "#e5e9f0",
	},
	"monokai": {
		"background": "#272822", "foreground": "#f8f8f2", "logo": "#fd971f", "info-label": "#fd971f", "info-value": "#f8f8f2",
		"menu-key": "#66d9ef", "menu-num-key": "#ae81ff", "border": "#75715e", "border-focus": "#a6e22e", "title": "#a6e22e",
		"scope": "#f92672", "counter": "#e6db74", "filter": "#a6e22e", "row": "#66d9ef", "folder": "#ae81ff", "dim": "#75715e",
		"ok": "#a6e22e", "warn": "#fd971f", "error": "#f92672", "cursor-bg": "#a6e22e", "cursor-fg": "#272822",
		"crumb": "#66d9ef", "crumb-active": "#fd971f", "flash": "#e6db74",
	},
	"solarized-dark": {
		"background": "#002b36", "foreground": "#eee8d5", "logo": "#cb4b16", "info-label": "#b58900", "info-value": "#eee8d5",
		"menu-key": "#268bd2", "menu-num-key": "#d33682", "border": "#586e75", "border-focus": "#2aa198", "title": "#2aa198",
		"scope": "#d33682", "counter": "#b58900", "filter": "#859900", "row": "#93a1a1", "folder": "#268bd2", "dim": "#586e75",
		"ok": "#859900", "warn": "#cb4b16", "error": "#dc322f", "cursor-bg": "#2aa198", "cursor-fg": "#002b36",
		"crumb": "#268bd2", "crumb-active": "#b58900", "flash": "#eee8d5",
	},
}

// SkinNames lists the built-in skins.
func SkinNames() []string {
	var out []string
	for n := range builtinSkins {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ApplySkin sets the palette from a built-in skin plus per-slot overrides
// (color names like "orange" or "#rrggbb"). Call it before New.
func ApplySkin(name string, overrides map[string]string) error {
	if name == "" {
		name = "default"
	}
	base, ok := builtinSkins[name]
	if !ok {
		return fmt.Errorf("unknown skin %q (built-in: %s)", name, strings.Join(SkinNames(), ", "))
	}
	for _, set := range []map[string]string{base, overrides} {
		for slot, val := range set {
			dst, ok := skinSlots[slot]
			if !ok {
				return fmt.Errorf("unknown skin color %q", slot)
			}
			c := tcell.GetColor(val)
			if c == tcell.ColorDefault && val != "default" {
				return fmt.Errorf("skin color %s: cannot parse %q", slot, val)
			}
			*dst = c
		}
	}
	applyBaseStyles()
	return nil
}

func applyBaseStyles() {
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
}
