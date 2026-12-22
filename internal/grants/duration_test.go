package grants

import (
	"testing"
	"time"
)

func TestDurationParseAndLabel(t *testing.T) {
	for _, test := range []struct{ input, token, label string }{
		{" 01d ", "1d", "1 day"}, {"9d", "9d", "9 days"},
		{"1w", "1w", "1 week"}, {"2w", "2w", "2 weeks"},
		{"1mo", "1mo", "1 month"}, {"12mo", "12mo", "12 months"},
	} {
		d, err := ParseDuration(test.input)
		if err != nil || d.String() != test.token || d.Label() != test.label {
			t.Errorf("parse %q = %q, %q, %v", test.input, d, d.Label(), err)
		}
	}
	for _, text := range []string{"", "0d", "-2d", "+1w", "4h", "1.5mo", "1 mo", "3652425d", "521775w", "120000mo", "42949672960w"} {
		if _, err := ParseDuration(text); err == nil {
			t.Errorf("accepted invalid duration %q", text)
		}
	}
}

func TestCalendarExpiry(t *testing.T) {
	for _, test := range []struct{ start, duration, want string }{
		{"2026-01-31T19:15:00-06:00", "1mo", "2026-03-01T01:15:00Z"},
		{"2026-01-31T19:15:00Z", "1mo", "2026-02-28T19:15:00Z"},
		{"2028-01-31T19:15:00Z", "1mo", "2028-02-29T19:15:00Z"},
		{"2026-01-31T19:15:00Z", "2mo", "2026-03-31T19:15:00Z"},
		{"2026-12-31T00:00:00Z", "2w", "2027-01-14T00:00:00Z"},
		{"2026-12-31T00:00:00Z", "2d", "2027-01-02T00:00:00Z"},
	} {
		start, err := time.Parse(time.RFC3339, test.start)
		if err != nil {
			t.Fatal(err)
		}
		d, err := ParseDuration(test.duration)
		if err != nil {
			t.Fatal(err)
		}
		got, err := d.Expiry(start)
		if err != nil || got.Format(time.RFC3339) != test.want {
			t.Errorf("%s + %s = %s, %v", test.start, d, got, err)
		}
	}
	end := time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)
	for _, token := range []string{"1d", "1w", "1mo"} {
		d, err := ParseDuration(token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Expiry(end); err == nil {
			t.Errorf("%s exceeded RFC3339 range", token)
		}
	}
}
