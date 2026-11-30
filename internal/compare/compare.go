// Package compare ranks one result against the curated category it belongs to.
package compare

import "fmt"

// Category labels used in the sentence. Keys are the ids in targets.json.
var Labels = map[string]string{
	"banks":        "big banks",
	"crypto":       "crypto exchanges",
	"tech":         "tech companies",
	"government":   "government sites",
	"universities": "universities",
}

// Input is the daily category tally plus the result on the page.
type Input struct {
	Host        string
	Name        string
	Category    string
	OnList      bool
	StoredOK    bool
	StoredSafe  bool
	DisplayOK   bool
	DisplaySafe bool
	Completed   int
	Safe        int
	// Bank figures are used when this host is not on the list.
	BankCompleted int
	BankSafe      int
}

// Card is the screenshot block.
type Card struct {
	Kicker  string
	Big     string
	Line    string
	Detail  string
	Pct     float64
	ShowBar bool
	Ranked  bool
}

// Build writes the comparison. Counts are adjusted so the sentence matches
// the result on the page when this host is on the list.
func Build(in Input) Card {
	name := in.Name
	if name == "" {
		name = in.Host
	}
	label := Labels[in.Category]
	if label == "" {
		label = "sites"
	}
	if !in.OnList || !in.DisplayOK {
		return unranked(in, name)
	}
	completed, safe := in.Completed, in.Safe
	if in.StoredOK {
		if in.StoredSafe && !in.DisplaySafe && safe > 0 {
			safe--
		} else if !in.StoredSafe && in.DisplaySafe {
			safe++
		}
	} else {
		completed++
		if in.DisplaySafe {
			safe++
		}
	}
	if safe > completed {
		safe = completed
	}
	if safe < 0 {
		safe = 0
	}
	verb := "are"
	if safe == 1 {
		verb = "is"
	}
	place := "is not one of them"
	if in.DisplaySafe {
		place = "is one of them"
	}
	pct := 0.0
	if completed > 0 {
		pct = float64(safe) / float64(completed) * 100
	}
	return Card{
		Kicker:  name + " vs. other " + label,
		Big:     fmt.Sprintf("%d/%d", safe, completed),
		Line:    fmt.Sprintf("%d of %d %s quantum-safe. %s %s.", safe, completed, verb, name, place),
		Detail:  "Counted from the curated " + label + " list. This result is the one in the sentence.",
		Pct:     pct,
		ShowBar: completed > 0,
		Ranked:  true,
	}
}

func unranked(in Input, name string) Card {
	if in.OnList && !in.DisplayOK {
		return Card{
			Kicker: name + " vs. the list",
			Big:    "—",
			Line:   "This check did not finish, so it is not ranked.",
			Detail: "A failed handshake is not counted as classical and not counted as quantum-safe.",
		}
	}
	detail := "This hostname is not on the curated list."
	if in.BankCompleted > 0 {
		detail = fmt.Sprintf("This hostname is not on the curated list. For scale, %d of %d big banks on it are quantum-safe.", in.BankSafe, in.BankCompleted)
	}
	return Card{
		Kicker: "Not on the curated wall",
		Big:    "—",
		Line:   name + " is not ranked against the banks.",
		Detail: detail,
	}
}
