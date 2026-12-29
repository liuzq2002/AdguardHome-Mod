package home

import (
	"net/http"

	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/snifilter"
)

// handleSNIStats is the handler for GET /control/sni_stats HTTP API.
func (web *webAPI) handleSNIStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	globalContext.sniLock.Lock()
	f := globalContext.sniFilter
	globalContext.sniLock.Unlock()

	var stats snifilter.Stats
	if f != nil {
		stats = f.Stats()
	}

	aghhttp.WriteJSONResponseOK(ctx, web.logger, w, r, stats)
}
