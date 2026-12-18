package cli

import (
	"errors"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
	"github.com/pablocaminog/agentgw/internal/telemetry"
	"github.com/spf13/cobra"
)

func (o *options) logs() *cobra.Command {
	var f telemetry.Filter
	var since string
	var follow bool
	cmd := &cobra.Command{Use: "logs", Short: "Query or follow correlated audit events", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		if since != "" {
			if t, err := time.Parse(time.RFC3339, since); err == nil {
				f.Since = t
			} else if d, err := time.ParseDuration(since); err == nil && d >= 0 {
				f.Since = time.Now().Add(-d)
			} else {
				return errors.New("--since expects RFC3339 or a duration")
			}
		}
		if f.Limit < 1 || f.Limit > 1000 {
			return errors.New("--limit must be 1..1000")
		}
		c, err := o.load()
		if err != nil {
			return err
		}
		db, err := sqlite.Open(c.Storage.Path)
		if err != nil {
			return err
		}
		defer db.Close()
		log, err := telemetry.New(db, config.TelemetryConfig{PayloadStorage: "none"})
		if err != nil {
			return err
		}
		defer log.Close()
		table := tabwriter.NewWriter(o.out, 0, 4, 2, ' ', 0)
		if o.output == "table" {
			fmt.Fprintln(table, "TIME\tPLANE\tIDENTITY\tSTATUS\tTRACE\tTARGET")
		}
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			events, err := log.Query(ctx, f)
			if err != nil {
				return err
			}
			for _, e := range events {
				if o.output == "table" {
					fmt.Fprintf(table, "%s\t%s\t%q\t%d\t%s\t%q\n", e.Time.UTC().Format(time.RFC3339), e.Plane, e.Identity, e.Status, e.TraceID, e.RequestedTarget)
				} else if err = o.print(e); err != nil {
					return err
				}
				f.AfterID = e.ID
			}
			if err := table.Flush(); err != nil {
				return err
			}
			if !follow {
				return nil
			}
			if len(events) == f.Limit {
				continue
			}
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
			}
		}
	}}
	flags := cmd.Flags()
	flags.StringVar(&f.Plane, "plane", "", "ai_gateway or mcp_portal")
	flags.StringVar(&f.Identity, "identity", "", "verified subject")
	flags.StringVar(&f.TraceID, "trace-id", "", "trace ID")
	flags.IntVar(&f.Status, "status", 0, "HTTP status")
	flags.IntVar(&f.Limit, "limit", 100, "initial event count")
	flags.StringVar(&since, "since", "", "RFC3339 timestamp or duration")
	flags.BoolVarP(&follow, "follow", "f", false, "continue reading new events")
	return cmd
}
