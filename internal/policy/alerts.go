package policy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

// Record threshold crossings in the settlement transaction. An estimate alone
// never sends an alert, and reopening the gateway cannot re-arm a sent one.
func (r *Reservation) markAlerts(ctx context.Context, tx *sql.Tx, spent, cost int64) ([]float64, error) {
	var crossed []float64
	for _, threshold := range r.policy.Alerts {
		if float64(spent-cost)/float64(r.cap) >= threshold || float64(spent)/float64(r.cap) < threshold {
			continue
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO budget_alerts(scope_type,scope_id,window_key,threshold)
			VALUES ('policy', ?, ?, ?) ON CONFLICT DO NOTHING`, r.policy.ID, r.window, threshold)
		if err != nil {
			return nil, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n > 0 {
			crossed = append(crossed, threshold)
		}
	}
	return crossed, nil
}

type budgetAlert struct {
	PolicyID    string    `json:"policy_id"`
	WindowStart time.Time `json:"window_start"`
	Threshold   float64   `json:"threshold"`
	SpentUSD    float64   `json:"spent_usd"`
	BudgetUSD   float64   `json:"budget_usd"`
}

var webhookClient = &http.Client{
	Timeout:       5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (r *Reservation) notify(thresholds []float64, spent int64) {
	for _, threshold := range thresholds {
		event := budgetAlert{r.policy.ID, time.Unix(0, r.window).UTC(), threshold, float64(spent) / nanoUSD, r.policy.BudgetUSD}
		slog.Warn("budget threshold reached", "policy_id", event.PolicyID, "threshold", threshold,
			"spent_usd", event.SpentUSD, "budget_usd", event.BudgetUSD, "window_start", event.WindowStart)
		if r.policy.Webhook != "" && !sendAlert(r.policy.Webhook, event) {
			// Request errors can contain the full webhook URL, including credentials.
			slog.Error("budget alert delivery failed", "policy_id", event.PolicyID, "threshold", threshold)
		}
	}
}

func sendAlert(url string, event budgetAlert) bool {
	body, err := json.Marshal(event)
	if err != nil {
		return false
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := webhookClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}
