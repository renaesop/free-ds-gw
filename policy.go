package main

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// Lower values win. Ties keep the operator's provider order. The daily
// reserve only disables promotion. It never blocks a usable free fallback.
const (
	pinned = iota
	preferred
	normal
	lowBudget
	standby
	lastResort
	paidOffset
)

func (ch *channel) priority(req *chat, longBytes int, sticky bool) int {
	rank := normal
	q := &ch.quota
	switch {
	case sticky:
		rank = pinned
	case ch.FallbackOnly:
		rank = lastResort
	case ch.DailyReserve > 0 && q.Requests >= ch.Daily-ch.DailyReserve:
		rank = standby
	case q.Points != nil && q.Points.Remaining <= q.Points.Limit*0.1:
		rank = lowBudget
	case ch.PreferLong && req.size >= longBytes:
		rank = preferred
	case !req.stream && ch.PreferPrefix > 0 && req.prefixBytes >= ch.PreferPrefix:
		rank = preferred
	}
	if ch.paid() {
		rank += paidOffset
	}
	return rank
}

// AMD reports evaluation points in headers whose names end in USD.
type dailyPoints struct {
	Limit     float64   `json:"limit"`
	Remaining float64   `json:"remaining"`
	Reset     time.Time `json:"reset_at"`
}

func parseReset(value string, now time.Time) time.Time {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return time.Time{}
		}
		if n >= 1e12 {
			t = time.UnixMilli(n)
		} else {
			t = time.Unix(n, 0)
		}
	}
	if !t.After(now) || t.After(now.Add(48*time.Hour)) {
		return time.Time{}
	}
	return t
}

func readPoints(headers map[string]string, now time.Time) *dailyPoints {
	var limit, remaining, reset string
	for k, v := range headers {
		switch strings.ToLower(k) {
		case "x-ratelimit-limit-user-daily-usd":
			limit = v
		case "x-ratelimit-remaining-user-daily-usd":
			remaining = v
		case "x-ratelimit-reset-user-daily-usd":
			reset = v
		}
	}
	l, err1 := strconv.ParseFloat(limit, 64)
	r, err2 := strconv.ParseFloat(remaining, 64)
	if err1 != nil || err2 != nil || !(l > 0 && r >= 0 && r <= l) || math.IsInf(l, 0) {
		return nil
	}
	t := parseReset(reset, now)
	if t.IsZero() {
		if reset != "" {
			return nil
		}
		local := now.In(time.FixedZone("UTC+8", 8*3600))
		t = time.Date(local.Year(), local.Month(), local.Day()+1, 0, 0, 0, 0, local.Location())
	}
	return &dailyPoints{Limit: l, Remaining: r, Reset: t}
}

// Responses can finish out of order. Never put points back into the same
// period because an older request took longer to complete.
func (q *quota) updatePoints(p *dailyPoints, now time.Time) bool {
	if p == nil || !p.Reset.After(now) {
		return false
	}
	if old := q.Points; old != nil && (old.Reset.After(p.Reset) ||
		(old.Reset.Equal(p.Reset) && old.Remaining <= p.Remaining)) {
		return false
	}
	q.Points = p
	return true
}
