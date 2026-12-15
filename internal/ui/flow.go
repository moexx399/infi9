package ui

import (
	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/kube"
	"github.com/rivo/tview"
)

// flowCanvas draws a kube.Layout (a left-to-right flowchart) and lets the
// user walk it: up/down within a column, left/right along the edges. The
// selected box and its edges are highlighted; the view scrolls to keep the
// selection visible.
type flowCanvas struct {
	*tview.Box
	layout   *kube.Layout
	grid     [][]kube.Cell
	sel      int // index into layout.Boxes, -1 = none
	sx, sy   int
	follow   bool // scroll to the selection on the next draw
	onChange func()
}

func newFlowCanvas() *flowCanvas {
	c := &flowCanvas{Box: tview.NewBox(), sel: -1}
	c.SetBorder(true).SetBorderColor(colBorderFocus).SetBorderPadding(0, 0, 1, 1)
	c.SetBackgroundColor(colBg)
	return c
}

// set replaces the chart, keeping the selection on the same node if it is
// still there.
func (c *flowCanvas) set(l *kube.Layout) {
	prev := ""
	if n := c.selected(); n != nil {
		prev = n.Key
	}
	c.layout, c.grid, c.sel = l, l.Render(), -1
	for _, i := range l.Real {
		if l.Boxes[i].Node.Key == prev {
			c.sel = i
		}
	}
	if c.sel < 0 && len(l.Real) > 0 {
		c.sel = l.Real[0]
		c.sx, c.sy = 0, 0
	}
	c.follow = true
}

func (c *flowCanvas) selected() *kube.Node {
	if c.layout == nil || c.sel < 0 {
		return nil
	}
	return c.layout.Boxes[c.sel].Node
}

func (c *flowCanvas) selectBox(i int) {
	if i >= 0 && i != c.sel {
		c.sel, c.follow = i, true
		if c.onChange != nil {
			c.onChange()
		}
	}
}

// Draw implements tview.Primitive.
func (c *flowCanvas) Draw(screen tcell.Screen) {
	c.DrawForSubclass(screen, c)
	if c.layout == nil {
		return
	}
	x0, y0, w, h := c.GetInnerRect()
	if c.sel >= 0 && c.follow {
		c.follow = false
		b := c.layout.Boxes[c.sel]
		if b.X < c.sx {
			c.sx = max(0, b.X-2)
		}
		if b.X+b.W > c.sx+w {
			c.sx = b.X + b.W - w + 2
		}
		if b.Y < c.sy {
			c.sy = max(0, b.Y-1)
		}
		if b.Y+b.H > c.sy+h {
			c.sy = b.Y + b.H - h + 1
		}
	}
	c.sx = max(0, min(c.sx, c.layout.W-w+2))
	c.sy = max(0, min(c.sy, c.layout.H-h+1))
	hot := map[int]bool{}
	for ei, e := range c.layout.Edges {
		if e.From == c.sel || e.To == c.sel {
			hot[ei] = true
		}
	}
	base := tcell.StyleDefault.Background(colBg)
	for y := 0; y < h; y++ {
		gy := c.sy + y
		if gy >= len(c.grid) {
			break
		}
		row := c.grid[gy]
		for x := 0; x < w; x++ {
			gx := c.sx + x
			if gx >= len(row) {
				break
			}
			cell := row[gx]
			if cell.Kind == kube.CellEmpty {
				continue
			}
			screen.SetContent(x0+x, y0+y, cell.R, nil, c.style(base, cell, hot))
		}
	}
}

func healthColor(h kube.Health, ok tcell.Color) tcell.Color {
	switch h {
	case kube.Failing:
		return colErr
	case kube.Pending:
		return colWarn
	}
	return ok
}

func (c *flowCanvas) style(base tcell.Style, cell kube.Cell, hot map[int]bool) tcell.Style {
	switch cell.Kind {
	case kube.CellEdge, kube.CellArrow:
		for _, e := range cell.Edges {
			if hot[e] {
				return base.Foreground(colTitle).Bold(true)
			}
		}
		return base.Foreground(colDim)
	}
	b := c.layout.Boxes[cell.Box]
	n := b.Node
	selected := cell.Box == c.sel
	switch cell.Kind {
	case kube.CellBorder:
		if selected {
			return base.Foreground(colTitle).Bold(true)
		}
		switch {
		case n.Res == nil && n.Pods == 0: // Secret / ConfigMap
			return base.Foreground(healthColor(n.Health, colDim))
		default:
			return base.Foreground(healthColor(n.Health, colBorder))
		}
	case kube.CellKind:
		if selected {
			return base.Foreground(colTitle).Bold(true)
		}
		if n.Res == nil && n.Pods == 0 {
			return base.Foreground(colDim)
		}
		return base.Foreground(colInfoLabel)
	case kube.CellStatus:
		return base.Foreground(healthColor(n.Health, colOK))
	case kube.CellDetail:
		return base.Foreground(colDim)
	}
	st := base.Foreground(colInfoValue)
	if selected {
		st = st.Bold(true)
	}
	return st
}

// InputHandler implements tview.Primitive: arrows walk the chart.
func (c *flowCanvas) InputHandler() func(event *tcell.EventKey, setFocus func(p tview.Primitive)) {
	return c.WrapInputHandler(func(ev *tcell.EventKey, _ func(p tview.Primitive)) {
		if c.layout == nil || len(c.layout.Real) == 0 {
			return
		}
		switch ev.Key() {
		case tcell.KeyUp:
			c.selectBox(c.inColumn(-1))
		case tcell.KeyDown:
			c.selectBox(c.inColumn(1))
		case tcell.KeyRight:
			c.selectBox(c.along(true))
		case tcell.KeyLeft:
			c.selectBox(c.along(false))
		case tcell.KeyHome:
			c.selectBox(c.layout.Real[0])
		case tcell.KeyEnd:
			c.selectBox(c.layout.Real[len(c.layout.Real)-1])
		case tcell.KeyPgDn:
			_, _, _, h := c.GetInnerRect()
			c.sy += h / 2
		case tcell.KeyPgUp:
			_, _, _, h := c.GetInnerRect()
			c.sy = max(0, c.sy-h/2)
		}
	})
}

// inColumn returns the nearest box above (dir -1) or below (dir 1) in the
// selected box's column.
func (c *flowCanvas) inColumn(dir int) int {
	cur := c.layout.Boxes[c.sel]
	best, bestD := -1, 0
	for _, i := range c.layout.Real {
		b := c.layout.Boxes[i]
		if b.Layer != cur.Layer || i == c.sel {
			continue
		}
		d := (b.Y - cur.Y) * dir
		if d > 0 && (best < 0 || d < bestD) {
			best, bestD = i, d
		}
	}
	return best
}

// along follows an edge out of (right) or into (left) the selected box,
// picking the nearest end; without one, it goes to the nearest box in the
// next column.
func (c *flowCanvas) along(right bool) int {
	cur := c.layout.Boxes[c.sel]
	best, bestD := -1, 0
	consider := func(i int) {
		d := c.layout.Boxes[i].Attach() - cur.Attach()
		if d < 0 {
			d = -d
		}
		if best < 0 || d < bestD {
			best, bestD = i, d
		}
	}
	for _, e := range c.layout.Edges {
		if right && e.From == c.sel {
			consider(e.To)
		}
		if !right && e.To == c.sel {
			consider(e.From)
		}
	}
	if best >= 0 {
		return best
	}
	want := cur.Layer + 1
	if !right {
		want = cur.Layer - 1
	}
	for _, i := range c.layout.Real {
		if c.layout.Boxes[i].Layer == want {
			consider(i)
		}
	}
	return best
}

// MouseHandler implements tview.Primitive: click selects, wheel scrolls.
func (c *flowCanvas) MouseHandler() func(action tview.MouseAction, event *tcell.EventMouse, setFocus func(p tview.Primitive)) (bool, tview.Primitive) {
	return c.WrapMouseHandler(func(action tview.MouseAction, ev *tcell.EventMouse, setFocus func(p tview.Primitive)) (bool, tview.Primitive) {
		x, y := ev.Position()
		if !c.InRect(x, y) || c.layout == nil {
			return false, nil
		}
		x0, y0, _, _ := c.GetInnerRect()
		switch action {
		case tview.MouseLeftClick:
			setFocus(c)
			gx, gy := x-x0+c.sx, y-y0+c.sy
			if gy >= 0 && gy < len(c.grid) && gx >= 0 && gx < len(c.grid[gy]) {
				if bi := c.grid[gy][gx].Box; bi >= 0 {
					c.selectBox(bi)
				}
			}
			return true, nil
		case tview.MouseScrollUp:
			c.sy = max(0, c.sy-3)
			return true, nil
		case tview.MouseScrollDown:
			c.sy += 3
			return true, nil
		case tview.MouseScrollLeft:
			c.sx = max(0, c.sx-6)
			return true, nil
		case tview.MouseScrollRight:
			c.sx += 6
			return true, nil
		}
		return false, nil
	})
}
