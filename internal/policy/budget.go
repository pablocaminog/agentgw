package policy

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/config"
)

// BudgetStore reserves against a policy's shared limits before any upstream I/O.
type BudgetStore interface {
	Reserve(context.Context, config.AIPolicy, auth.VerifiedIdentity, int, float64) (*Reservation, error)
}

type LimitError struct {
	Reason     string
	RetryAfter int
}

func (e *LimitError) Error() string { return e.Reason }

func limited(reason string, retry time.Duration) *LimitError {
	return &LimitError{Reason: reason, RetryAfter: max(1, int(math.Ceil(retry.Seconds())))}
}

// Store integer billionths of a dollar so summing small token costs and
// releasing estimates cannot accumulate floating-point drift.
const nanoUSD = 1_000_000_000

func money(usd float64) (int64, error) {
	if usd == 0 {
		return 0, nil
	}
	if !(usd > 0 && usd*nanoUSD < math.MaxInt64) {
		return 0, errors.New("invalid USD amount")
	}
	return max(1, int64(math.Round(usd*nanoUSD))), nil
}

type Reservation struct {
	db                        *sql.DB
	policy                    config.AIPolicy
	id, window, estimate, cap int64
}

func budgetWindow(now int64, width time.Duration) (start int64, remaining time.Duration) {
	if width == 0 {
		width = 24 * time.Hour
	}
	elapsed := now % int64(width)
	return now - elapsed, width - time.Duration(elapsed)
}

// BudgetUsage reads settled spend plus in-flight reservations in the policy's
// current window, in USD. It is advisory: only Reserve admits a request.
func (e *Engine) BudgetUsage(ctx context.Context, p config.AIPolicy) (float64, error) {
	if p.BudgetUSD == 0 {
		return 0, nil
	}
	window, _ := budgetWindow(e.now().UnixNano(), p.Window)
	var used int64
	err := e.db.QueryRowContext(ctx, `SELECT spent_nusd + reserved_nusd FROM budget_state
		WHERE scope_type='policy' AND scope_id=? AND window_key=?`, p.ID, window).Scan(&used)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return float64(used) / nanoUSD, err
}

// Reserve counts requests, estimated tokens and in-flight cost in one SQLite
// transaction. Policy ID, not caller-controlled metadata or the chosen model,
// identifies the quota shared by all matching identities and routes.
func (e *Engine) Reserve(ctx context.Context, p config.AIPolicy, _ auth.VerifiedIdentity, estimatedTokens int, estimatedUSD float64) (*Reservation, error) {
	if p.RPM == 0 && p.TPM == 0 && p.BudgetUSD == 0 {
		return &Reservation{}, nil
	}
	cost, err := money(estimatedUSD)
	if err != nil {
		return nil, err
	}
	capUSD, err := money(p.BudgetUSD)
	if err != nil {
		return nil, err
	}
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := e.now().UnixNano()
	window, remaining := budgetWindow(now, p.Window)
	// Write first so competing SQLite writers serialize before the rate check.
	result, err := tx.ExecContext(ctx, `INSERT INTO spend_ledger
		(scope_type, scope_id, window_key, created_ns, tokens, cost_nusd)
		VALUES ('policy', ?, ?, ?, ?, ?)`, p.ID, window, now, estimatedTokens, cost)
	if err != nil {
		return nil, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return nil, err
	}
	if p.RPM > 0 || p.TPM > 0 {
		if err := checkRate(ctx, tx, p, now); err != nil {
			return nil, err
		}
	}
	if capUSD > 0 {
		if cost > capUSD {
			return nil, limited("budget_exhausted", remaining)
		}
		result, err = tx.ExecContext(ctx, `INSERT INTO budget_state
			(scope_type, scope_id, window_key, reserved_nusd) VALUES ('policy', ?, ?, ?)
			ON CONFLICT(scope_type, scope_id, window_key) DO UPDATE
			SET reserved_nusd = reserved_nusd + excluded.reserved_nusd
			WHERE spent_nusd + reserved_nusd <= ?`, p.ID, window, cost, capUSD-max(1, cost))
		if err != nil {
			return nil, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, limited("budget_exhausted", remaining)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &Reservation{db: e.db, policy: p, id: id, window: window, estimate: cost, cap: capUSD}, nil
}

func checkRate(ctx context.Context, tx *sql.Tx, p config.AIPolicy, now int64) error {
	const recent = ` FROM spend_ledger WHERE scope_type='policy' AND scope_id=? AND created_ns>?`
	cutoff := now - int64(time.Minute)
	var requests, tokens int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), SUM(tokens)`+recent, p.ID, cutoff).Scan(&requests, &tokens); err != nil {
		return err
	}
	within := func() bool { return (p.RPM == 0 || requests <= p.RPM) && (p.TPM == 0 || tokens <= p.TPM) }
	if within() {
		return nil
	}
	// Only denials need to determine how many old calls must expire before
	// both rolling limits can admit this request.
	rows, err := tx.QueryContext(ctx, `SELECT created_ns, tokens`+recent+` ORDER BY created_ns`, p.ID, cutoff)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var created int64
		var used int
		if err := rows.Scan(&created, &used); err != nil {
			return err
		}
		requests--
		tokens -= used
		if within() {
			return limited("rate_limited", time.Duration(created-cutoff))
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return limited("rate_limited", time.Minute)
}

// Finish replaces the estimates once, charging the window in which the request
// started. A failed upstream call can return all tokens and dollars with (0, 0)
// but still consumes one request. Actual usage is recorded even on an overrun.
func (r *Reservation) Finish(ctx context.Context, tokens int, costUSD float64) error {
	if r.db == nil {
		return nil
	}
	cost, err := money(costUSD)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE spend_ledger SET tokens=?, cost_nusd=?, finished=1
		WHERE id=? AND finished=0`, tokens, cost, r.id)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	var spent int64
	var crossed []float64
	if r.cap > 0 {
		err = tx.QueryRowContext(ctx, `UPDATE budget_state SET reserved_nusd=reserved_nusd-?, spent_nusd=spent_nusd+?
			WHERE scope_type='policy' AND scope_id=? AND window_key=? RETURNING spent_nusd`,
			r.estimate, cost, r.policy.ID, r.window).Scan(&spent)
		if err != nil {
			return err
		}
		crossed, err = r.markAlerts(ctx, tx, spent, cost)
		if err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if len(crossed) > 0 {
		go r.notify(crossed, spent)
	}
	return nil
}
