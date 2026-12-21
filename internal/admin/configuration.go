package admin

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"strings"
)

// SetSettings installs the allowlisted, credential-free view once during startup.
func (s *Server) SetSettings(settings map[string]any) { s.settings = settings }

type inspection struct {
	Section string `json:"section"`
}

type catalogItem struct {
	Portal     string `json:"portal"`
	Server     string `json:"server"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Alias      string `json:"alias"`
	Status     string `json:"status"`
	SchemaHash string `json:"schema_hash"`
	SyncedAt   int64  `json:"synced_at"`
}

func (s *Server) configuration(w http.ResponseWriter, r *http.Request) {
	q, err := parseSection(r)
	if err != nil {
		respond(w, 0, nil, err)
		return
	}
	v, err := s.inspect(r.Context(), q)
	respond(w, http.StatusOK, v, err)
}
func parseSection(r *http.Request) (inspection, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return inspection{}, errInput
	}
	if len(q) == 0 {
		return inspection{}, nil
	}
	if len(q) != 1 || len(q["section"]) != 1 || q.Get("section") == "" {
		return inspection{}, errInput
	}
	return inspection{Section: q.Get("section")}, nil
}

func (s *Server) inspect(ctx context.Context, q inspection) (any, error) {
	if q.Section != "" && q.Section != "catalog" {
		data, ok := s.settings[q.Section]
		if !ok {
			return nil, errInput
		}
		return data, nil
	}
	rows, err := s.catalog.List(ctx)
	if err != nil {
		return nil, err
	}
	items := make([]catalogItem, 0, len(rows))
	for _, e := range rows {
		name, alias := e.Name, e.Alias
		// Resource URIs can carry signed paths, credentials or query parameters.
		if e.Kind == "resources" || strings.ContainsAny(name+alias, "?#@") || strings.Contains(name, "://") || strings.Contains(alias, "://") {
			name, alias = "[redacted]", ""
		}
		items = append(items, catalogItem{e.Portal, e.Server, e.Kind, name, alias, e.Status, e.SchemaHash, e.SyncedAt})
	}
	if q.Section == "catalog" {
		return items, nil
	}
	snapshot := maps.Clone(s.settings)
	if snapshot == nil {
		snapshot = map[string]any{}
	}
	snapshot["catalog"] = items
	return snapshot, nil
}
