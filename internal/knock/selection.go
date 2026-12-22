package knock

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"cilium-knock-controller/internal/grants"
)

func (h *handler) status(w http.ResponseWriter, r *http.Request, user, target string, ip netip.Addr, browser bool) {
	expiry, active, err := h.backend.Status(r.Context(), user, ip)
	if err != nil {
		writeUnavailable(w, target, ip, browser)
		return
	}
	if browser {
		if active {
			writePage(w, http.StatusOK, renewPage, target, ip, expiry)
		} else {
			writePage(w, http.StatusOK, formPage, target, ip, time.Time{}, h.durations...)
		}
		return
	}
	response := struct {
		IP        netip.Addr `json:"ip"`
		Active    bool       `json:"active"`
		ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	}{IP: ip, Active: active}
	if active {
		expiry = expiry.UTC()
		response.ExpiresAt = &expiry
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func (h *handler) submit(w http.ResponseWriter, r *http.Request, user, target string, ip netip.Addr, browser bool, form url.Values) {
	var expiry time.Time
	var created bool
	var err error
	switch {
	case form.Get("action") == "renew":
		var active bool
		expiry, active, err = h.backend.RenewKnock(r.Context(), user, ip)
		if err == nil && !active {
			http.Error(w, "grant is no longer active, reload the knock page", http.StatusConflict)
			return
		}
	case form.Get("action") == "grant" && len(h.durations) == 0:
		var renewed bool
		expiry, renewed, err = h.backend.Knock(r.Context(), user, ip)
		created = !renewed
	default:
		value := form.Get("duration")
		i := slices.IndexFunc(h.durations, func(d grants.Duration) bool { return d.String() == value })
		if i < 0 {
			http.Error(w, "invalid grant action or duration", http.StatusBadRequest)
			return
		}
		expiry, created, err = h.backend.SelectDuration(r.Context(), user, ip, h.durations[i])
	}
	switch {
	case err != nil:
		writeUnavailable(w, target, ip, browser)
	case !browser:
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		writeGrant(w, status, ip, expiry)
	case target != "":
		http.Redirect(w, r, target, http.StatusFound)
	default:
		writePage(w, http.StatusOK, grantedPage, target, ip, expiry)
	}
}
