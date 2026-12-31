// SPDX-License-Identifier: AGPL-3.0-only
package console

//go:generate go run ./artgen -png ../../../../../docs/brand/logo/png -out logo_art.go

// artRow is one row of half-block art: the glyphs and, for each, the class of its foreground and
// background colour. Classes: E electric blue, M mist blue, W white, P platinum, . background.
type artRow struct {
	glyphs, fg, bg string
}
