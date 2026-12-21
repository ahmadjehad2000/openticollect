package server

import "html/template"

// icons is the vendored inline-SVG set: stroke 1.5px, currentColor, no library.
var icons = map[string]template.HTML{
	"eye":         svg(`<path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7-11-7-11-7z"/><circle cx="12" cy="12" r="3"/>`),
	"alert":       svg(`<path d="M12 2 2 21h20L12 2z"/><line x1="12" y1="9" x2="12" y2="14"/><line x1="12" y1="17.4" x2="12" y2="17.5"/>`),
	"check":       svg(`<polyline points="20 6 9 17 4 12"/>`),
	"x":           svg(`<line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/>`),
	"refresh":     svg(`<path d="M21 12a9 9 0 1 1-3-6.7"/><polyline points="21 3 21 9 15 9"/>`),
	"settings":    svg(`<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/>`),
	"search":      svg(`<circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16" y2="16"/>`),
	"dashboard":   svg(`<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>`),
	"findings":    svg(`<path d="M4 6h16M4 12h10M4 18h7"/><circle cx="18" cy="17" r="3"/><path d="m20.2 19.2 1.8 1.8"/>`),
	"archive":     svg(`<rect x="3" y="4" width="18" height="4" rx="1"/><path d="M5 8v11a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8"/><path d="M10 12h4"/>`),
	"correlation": svg(`<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M8 7.5 10.8 16M16 7.5 13.2 16M8.5 6h7"/>`),
	"analytics":   svg(`<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>`),
	"coverage":    svg(`<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M3 15h18M9 3v18M15 3v18"/>`),
	"sources":     svg(`<circle cx="12" cy="12" r="2"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4M4.9 4.9l2.8 2.8M16.3 16.3l2.8 2.8M19.1 4.9l-2.8 2.8M7.7 16.3l-2.8 2.8"/>`),
	"keywords":    svg(`<path d="M20.6 13.4 13.4 20.6a2 2 0 0 1-2.8 0L3 13V3h10l7.6 7.6a2 2 0 0 1 0 2.8z"/><circle cx="7.5" cy="7.5" r="1.5"/>`),
	"logs":        svg(`<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/>`),
	"menu":        svg(`<path d="M4 7h16M4 12h16M4 17h16"/>`),
	"filter":      svg(`<path d="M3 5h18l-7 8v6l-4-2v-4L3 5z"/>`),
	"external":    svg(`<path d="M14 4h6v6"/><path d="M20 4 9 15"/><path d="M19 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5"/>`),
}

func svg(body string) template.HTML {
	return template.HTML(`<svg width="16" height="16" viewBox="0 0 24 24" fill="none" ` +
		`stroke="currentColor" stroke-width="1.5" stroke-linecap="round" ` +
		`stroke-linejoin="round" aria-hidden="true">` + body + `</svg>`)
}

// icon returns the named inline SVG, or empty if unknown.
func icon(name string) template.HTML { return icons[name] }
