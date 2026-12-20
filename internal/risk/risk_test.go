package risk

import (
	"testing"
	"time"

	"openticollect/internal/ioc"
	"openticollect/internal/models"
)

func TestScoreBoundsAndOrdering(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	low := Score(Signals{Finding: models.Finding{Source: "nvd", Severity: "info", CreatedAt: now.Add(-60 * 24 * time.Hour)}, Now: now})
	high := Score(Signals{
		Finding:     models.Finding{Source: "darkweb", Severity: "critical", CreatedAt: now},
		Indicators:  make([]ioc.Indicator, 20),
		Credentials: 10, Now: now,
	})
	if low < 0 || high > 100 || low >= high {
		t.Fatalf("low=%d high=%d; want 0 <= low < high <= 100", low, high)
	}
	if Band(high) != "high" || Band(low) != "low" || Band(50) != "elevated" {
		t.Fatalf("bands: high=%s low=%s 50=%s", Band(high), Band(low), Band(50))
	}
}
