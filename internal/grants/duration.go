package grants

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Duration is a positive number of calendar days, weeks or months in UTC.
type Duration struct {
	count int
	unit  string
}

func ParseDuration(s string) (Duration, error) {
	s = strings.TrimSpace(s)
	unitLength := 1
	if strings.HasSuffix(s, "mo") {
		unitLength = 2
	}
	if len(s) <= unitLength {
		return Duration{}, errors.New("expected a positive duration ending in d, w or mo")
	}
	number, unit := s[:len(s)-unitLength], s[len(s)-unitLength:]
	// From January 1, year 0 to December 31, year 9999.
	maxCount := map[string]uint64{"d": 3652424, "w": 3652424 / 7, "mo": 119999}
	count, err := strconv.ParseUint(number, 10, 32)
	if err != nil || count == 0 || count > maxCount[unit] {
		return Duration{}, fmt.Errorf("invalid duration %q (expected positive d, w or mo)", s)
	}
	return Duration{count: int(count), unit: unit}, nil
}

func (d Duration) String() string {
	if d.count == 0 {
		return ""
	}
	return strconv.Itoa(d.count) + d.unit
}

func (d Duration) MarshalText() ([]byte, error) {
	if d.count == 0 {
		return nil, errors.New("invalid duration")
	}
	return []byte(d.String()), nil
}

func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := ParseDuration(string(text))
	if err == nil {
		*d = parsed
	}
	return err
}

func (d Duration) Label() string {
	unit := map[string]string{"d": "day", "w": "week", "mo": "month"}[d.unit]
	if unit == "" {
		return ""
	}
	if d.count != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", d.count, unit)
}

// Expiry clamps month-end to the last day of the destination month.
func (d Duration) Expiry(start time.Time) (time.Time, error) {
	start = start.UTC()
	var expiry time.Time
	switch d.unit {
	case "d":
		expiry = start.AddDate(0, 0, d.count)
	case "w":
		expiry = start.AddDate(0, 0, 7*d.count)
	case "mo":
		first := start.AddDate(0, 0, 1-start.Day()).AddDate(0, d.count, 0)
		lastDay := first.AddDate(0, 1, -1).Day()
		expiry = first.AddDate(0, 0, min(start.Day(), lastDay)-1)
	default:
		return time.Time{}, errors.New("invalid duration")
	}
	if !expiry.After(start) || expiry.Year() > 9999 || expiry.Year() < 0 {
		return time.Time{}, errors.New("duration exceeds the supported expiry range")
	}
	return expiry, nil
}
