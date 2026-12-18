package mcpportal

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

type CatalogStore interface {
	List(context.Context) ([]Entry, error)
	SetStatus(ctx context.Context, portal, server, kind, name, status string) error
	Sync(context.Context) error
}

type Entry struct {
	Portal     string          `json:"portal"`
	Server     string          `json:"server"`
	Kind       string          `json:"kind"`
	Name       string          `json:"name"`
	Status     string          `json:"status"`
	Alias      string          `json:"alias"`
	Schema     json.RawMessage `json:"schema"`
	SchemaHash string          `json:"schema_hash"`
	SyncedAt   int64           `json:"synced_at"`
	ApprovedBy string          `json:"approved_by,omitempty"`
}

const columns = `portal_id,server_id,kind,tool_name,approval_status,alias,schema_json,schema_hash,synced_at,approved_by`

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (s *Server) entries(ctx context.Context, q queryer, where string, args ...any) ([]Entry, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+columns+` FROM mcp_tools_catalog `+where+` ORDER BY portal_id,server_id,kind,tool_name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := []Entry{}
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.Portal, &e.Server, &e.Kind, &e.Name, &e.Status, &e.Alias, &e.Schema, &e.SchemaHash, &e.SyncedAt, &e.ApprovedBy); err != nil {
			return nil, err
		}
		if slices.Contains(s.cfg.Portals[e.Portal].Servers, e.Server) {
			entries = append(entries, e)
		}
	}
	return entries, rows.Err()
}

func (s *Server) List(ctx context.Context) ([]Entry, error) { return s.entries(ctx, s.db, "") }

func (s *Server) SetStatus(ctx context.Context, portal, server, kind, name, status string) error {
	switch status {
	case "approved", "disabled", "blocked":
	default:
		return errors.New("invalid catalog status")
	}
	if !slices.Contains(s.cfg.Portals[portal].Servers, server) {
		return sql.ErrNoRows
	}
	res, err := s.db.ExecContext(ctx, `UPDATE mcp_tools_catalog SET approval_status=?,approved_by=? WHERE portal_id=? AND server_id=? AND kind=? AND tool_name=?`, status, auth.Identity(ctx).Subject, portal, server, kind, name)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return sql.ErrNoRows
	}
	s.changed(portal, kind)
	return nil
}

// The SQLite catalog itself is the discovery cache. Reading it at admission
// time means admin revocations also affect already-open sessions and scripts.
func (s *Server) allowed(ctx context.Context, portal, kind, alias string) ([]Entry, error) {
	id := auth.Identity(ctx)
	where := `WHERE portal_id=? AND kind=? AND approval_status='approved'`
	args := []any{portal, kind}
	if alias != "" {
		where += ` AND alias=?`
		args = append(args, alias)
	}
	all, err := s.entries(ctx, s.db, where, args...)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, e := range all {
		if s.policy.MCPEntry(id, portal, e.Server, e.Kind, e.Name, nil) {
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *Server) Sync(ctx context.Context) error {
	var failures []error
	for key, c := range s.cfg.Servers {
		if c.AuthMode == "per_user_oauth" && auth.Identity(ctx).Subject == "" {
			continue
		}
		if err := s.syncServer(ctx, key, nil); err != nil {
			failures = append(failures, fmt.Errorf("sync %s: %w", key, err))
		}
	}
	return errors.Join(failures...)
}

// A background sync never impersonates a random user. The first authorized
// discovery can seed a per-user OAuth catalog when no admin grant exists.
func (s *Server) bootstrap(ctx context.Context, event *telemetry.Event) *rpcError {
	portal := event.Portal
	var discovered string
	for _, server := range s.cfg.Portals[portal].Servers {
		if s.cfg.Servers[server].AuthMode != "per_user_oauth" || !s.policy.MCP(auth.Identity(ctx), portal, server, "", nil) {
			continue
		}
		before := event.Attempts
		if err := s.syncServer(ctx, server, event); err != nil {
			s.attribute(ctx, event, server)
			if errors.Is(err, errUnauthorized) {
				return s.login(server)
			}
			return upstreamFailure
		}
		if event.Attempts > before {
			discovered = server
		}
	}
	if event.Attempts == 1 {
		s.attribute(ctx, event, discovered)
	}
	return nil
}

func (s *Server) syncServer(ctx context.Context, key string, bootstrap *telemetry.Event) error {
	up := s.upstreams[key]
	select {
	case up.lock <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-up.lock }()
	if bootstrap != nil {
		if up.synced {
			return nil
		}
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM mcp_tools_catalog WHERE server_id=?`, key).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	credential, err := s.credential(ctx, key)
	if err != nil {
		return err
	}
	if bootstrap != nil {
		bootstrap.Attempts++
	}
	conn, err := up.transport.connect(ctx, credential)
	if err != nil {
		return discoveryError(err)
	}
	items, err := s.discover(ctx, conn)
	conn.release(err == nil)
	if err != nil {
		return discoveryError(err)
	}
	if err := s.replace(ctx, key, items, !up.synced); err != nil {
		return err
	}
	up.synced = true
	return nil
}

func discoveryError(err error) error {
	if errors.Is(err, errUnauthorized) {
		return errUnauthorized
	}
	// Upstream RPC errors and URLs may contain secrets.
	return errors.New("MCP discovery failed")
}

func (s *Server) discover(ctx context.Context, c *connection) ([]Entry, error) {
	var items []Entry
	for _, kind := range []string{"tools", "prompts", "resources"} {
		if len(c.capabilities) > 0 && c.capabilities[kind] == nil {
			continue
		}
		params := map[string]string{}
		seen := make(map[string]bool)
		for {
			raw, err := c.call(ctx, kind+"/list", params)
			var rpc *rpcError
			if errors.As(err, &rpc) && rpc.Code == -32601 {
				break
			}
			if err != nil {
				return nil, err
			}
			var page map[string]json.RawMessage
			var schemas []map[string]any
			if json.Unmarshal(raw, &page) != nil || json.Unmarshal(page[kind], &schemas) != nil {
				return nil, errors.New("invalid discovery result")
			}
			for _, schema := range schemas {
				name, _ := schema[identifier(kind)].(string)
				if name == "" || seen[name] {
					return nil, errors.New("missing or duplicate catalog name")
				}
				seen[name] = true
				if _, err := s.inspect(ctx, schema, nil); err != nil || name != schema[identifier(kind)] {
					return nil, errors.New("discovery blocked by DLP")
				}
				data, err := json.Marshal(schema)
				if err != nil {
					return nil, err
				}
				items = append(items, Entry{Kind: kind, Name: name, Schema: data, SchemaHash: fmt.Sprintf("%x", sha256.Sum256(data))})
			}
			var cursor string
			if next := page["nextCursor"]; next != nil && json.Unmarshal(next, &cursor) != nil {
				return nil, errors.New("invalid cursor")
			}
			if cursor == "" {
				break
			}
			if cursor == params["cursor"] || len(items) > 100000 {
				return nil, errors.New("invalid discovery pagination")
			}
			params["cursor"] = cursor
		}
	}
	return items, nil
}

func identifier(kind string) string {
	if kind == "resources" {
		return "uri"
	}
	return "name"
}

type itemKey struct{ kind, name string }

func (s *Server) replace(ctx context.Context, server string, items []Entry, applyConfig bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	c := s.cfg.Servers[server]
	now := time.Now().Unix()
	changed := make(map[string]map[string]bool)
	for portal, p := range s.cfg.Portals {
		if !slices.Contains(p.Servers, server) {
			continue
		}
		previous, err := s.entries(ctx, tx, `WHERE portal_id=? AND server_id=?`, portal, server)
		if err != nil {
			return err
		}
		old := make(map[itemKey]Entry, len(previous))
		for _, e := range previous {
			old[itemKey{e.Kind, e.Name}] = e
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM mcp_tools_catalog WHERE portal_id=? AND server_id=?`, portal, server); err != nil {
			return err
		}
		changes := make(map[string]bool)
		changed[portal] = changes
		for _, e := range items {
			key := itemKey{e.Kind, e.Name}
			prior, exists := old[key]
			delete(old, key)
			e.Status = "disabled"
			if c.DefaultDisabled != nil && !*c.DefaultDisabled {
				e.Status = "approved"
			}
			if exists && (prior.SchemaHash == e.SchemaHash || prior.Status != "approved") {
				e.Status, e.ApprovedBy = prior.Status, prior.ApprovedBy
			}
			if status := c.Tools[e.Name].Status; e.Kind == "tools" && status != "" && (!exists || applyConfig) {
				e.Status, e.ApprovedBy = status, "config"
			}
			if prior.SchemaHash != e.SchemaHash || prior.Status != e.Status {
				changes[e.Kind] = true
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO mcp_tools_catalog (`+columns+`) VALUES (?,?,?,?,?,?,?,?,?,?)`, portal, server, e.Kind, e.Name, e.Status, prior.Alias, []byte(e.Schema), e.SchemaHash, now, e.ApprovedBy); err != nil {
				return err
			}
		}
		for key := range old {
			changes[key.kind] = true
		}
		if err := s.resolveAliases(ctx, tx, portal, changes); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for portal, kinds := range changed {
		for kind := range kinds {
			s.changed(portal, kind)
		}
	}
	return nil
}

func exposedName(c config.MCPServer, e Entry) string {
	if a := c.Tools[e.Name].Alias; e.Kind == "tools" && a != "" {
		return a
	}
	return e.Name
}

// Include disabled names when resolving collisions, so a status change can
// never silently transfer an existing alias to a different upstream.
func (s *Server) resolveAliases(ctx context.Context, tx *sql.Tx, portal string, changes map[string]bool) error {
	all, err := s.entries(ctx, tx, `WHERE portal_id=?`, portal)
	if err != nil {
		return err
	}
	names := make(map[itemKey]int)
	for _, e := range all {
		names[itemKey{e.Kind, exposedName(s.cfg.Servers[e.Server], e)}]++
	}
	used := make(map[itemKey]bool, len(all))
	for _, e := range all {
		c := s.cfg.Servers[e.Server]
		alias := exposedName(c, e)
		if names[itemKey{e.Kind, alias}] > 1 {
			prefix := c.Prefix
			if prefix == "" {
				prefix = e.Server
			}
			if e.Kind == "resources" {
				alias = "mcp-resource://" + prefix + "/" + url.PathEscape(alias)
			} else {
				alias = prefix + "__" + alias
			}
		}
		key := itemKey{e.Kind, alias}
		if used[key] {
			return fmt.Errorf("ambiguous %s alias in portal %s", e.Kind, portal)
		}
		used[key] = true
		if alias != e.Alias {
			changes[e.Kind] = true
			if _, err := tx.ExecContext(ctx, `UPDATE mcp_tools_catalog SET alias=? WHERE portal_id=? AND server_id=? AND kind=? AND tool_name=?`, alias, portal, e.Server, e.Kind, e.Name); err != nil {
				return err
			}
		}
	}
	return nil
}
