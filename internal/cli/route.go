package cli

import (
	"database/sql"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"

	"github.com/pablocaminog/agentgw/internal/aigw"
	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
	"github.com/spf13/cobra"
)

func explainDB(path string) (*sql.DB, error) {
	if path == ":memory:" {
		return sqlite.Open(path)
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return sqlite.Open(":memory:")
	} else if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	if err = db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func (o *options) route() *cobra.Command {
	root := &cobra.Command{Use: "route", Short: "Inspect automatic model routing"}
	var model, file, path, strategy string
	var id auth.VerifiedIdentity
	cmd := &cobra.Command{Use: "explain", Short: "Rank auto candidates locally without calling a model or reserving spend", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		c, err := o.load()
		if err != nil {
			return err
		}
		in := o.in
		if file != "-" {
			f, err := os.Open(file)
			if err != nil {
				return err
			}
			defer f.Close()
			in = f
		}
		const max = 32 << 20
		data, err := io.ReadAll(io.LimitReader(in, max+1))
		if err != nil {
			return err
		}
		if len(data) > max {
			return errors.New("request exceeds 32 MiB")
		}
		db, err := explainDB(c.Storage.Path)
		if err != nil {
			return err
		}
		defer db.Close()
		d, err := aigw.Explain(cmd.Context(), db, c, id, model, path, strategy, data)
		if err != nil {
			return err
		}
		if d.Status != 0 {
			return o.report(d, errors.New(d.Code))
		}
		return o.print(d)
	}}
	f := cmd.Flags()
	f.StringVar(&model, "model", "auto", "auto or auto:<profile>")
	f.StringVar(&file, "request", "", "JSON request file or - for stdin")
	f.StringVar(&path, "endpoint", "/v1/chat/completions", "inference endpoint path")
	f.StringVar(&strategy, "strategy", "", "override scoring strategy")
	f.StringVar(&id.Subject, "subject", "developer", "simulated verified subject")
	f.StringSliceVar(&id.Groups, "groups", nil, "simulated group memberships")
	f.StringVar(&id.TokenID, "token-id", "", "simulated gateway token ID, not its secret")
	cmd.MarkFlagRequired("request")
	root.AddCommand(cmd)
	return root
}
