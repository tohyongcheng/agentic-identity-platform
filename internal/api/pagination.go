package api

import (
	"encoding/base64"
	"net/http"
	"strconv"
)

// Cursor pagination (v1.0, spec §13). Lists accept ?limit= (default
// 50, max 200) and ?cursor= (opaque, base64url of the last seen ID).
// Responses carry next_cursor (omitted when there is no next page).
// Cursors are stable across inserts: a new row sorts after the
// cursor, so a paged client never re-reads or skips a row when the
// list grows mid-walk. Items must be in a stable order (store list
// methods return ID-sorted results; the audit list is newest-first
// and pages within its 200-event window).

const (
	defaultPageLimit = 50
	maxPageLimit     = 200
)

type pageParams struct {
	limit  int
	cursor string
}

func parsePage(r *http.Request) pageParams {
	p := pageParams{limit: defaultPageLimit, cursor: r.URL.Query().Get("cursor")}
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			p.limit = n
		}
	}
	if p.limit < 1 {
		p.limit = 1
	}
	if p.limit > maxPageLimit {
		p.limit = maxPageLimit
	}
	return p
}

// paginate returns the page after cursor and the next cursor (""
// when the page is the last one). id extracts the sort key.
func paginate[T any](items []T, id func(T) string, p pageParams) ([]T, string) {
	start := 0
	if p.cursor != "" {
		if raw, err := base64.RawURLEncoding.DecodeString(p.cursor); err == nil {
			for i, it := range items {
				if id(it) == string(raw) {
					start = i + 1
					break
				}
			}
		}
	}
	if start > len(items) {
		start = len(items)
	}
	end := start + p.limit
	if end > len(items) {
		end = len(items)
	}
	page := items[start:end]
	if end >= len(items) {
		return page, ""
	}
	return page, base64.RawURLEncoding.EncodeToString([]byte(id(page[len(page)-1])))
}
