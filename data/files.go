// Package data is the committed scan JSON, compiled into the binary.
// The Vercel function has no durable disk, so this is what the site reads.
// cmd/scan still writes the same files; the next deploy picks them up.
package data

import "embed"

// Files holds the curated list and the latest real scan.
//
//go:embed leaderboard.json targets.json history.json switch.json switch_history.json disclosures.json
var Files embed.FS
