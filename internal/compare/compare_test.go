package compare

import "testing"

func TestChaseSentence(t *testing.T) {
	card := Build(Input{
		Host: "chase.com", Name: "Chase", Category: "banks",
		OnList: true, StoredOK: true, StoredSafe: false,
		DisplayOK: true, DisplaySafe: false,
		Completed: 10, Safe: 3,
	})
	if card.Kicker != "Chase vs. other big banks" {
		t.Fatal(card.Kicker)
	}
	if card.Line != "3 of 10 are quantum-safe. Chase is not one of them." {
		t.Fatal(card.Line)
	}
	if card.Big != "3/10" {
		t.Fatal(card.Big)
	}
}

func TestFlipAdjustsTheCount(t *testing.T) {
	card := Build(Input{
		Host: "cloudflare.com", Name: "Cloudflare", Category: "tech",
		OnList: true, StoredOK: true, StoredSafe: false,
		DisplayOK: true, DisplaySafe: true,
		Completed: 10, Safe: 3,
	})
	if card.Line != "4 of 10 are quantum-safe. Cloudflare is one of them." {
		t.Fatal(card.Line)
	}
}

func TestSingular(t *testing.T) {
	card := Build(Input{
		Name: "MIT", Category: "universities",
		OnList: true, StoredOK: true, StoredSafe: true,
		DisplayOK: true, DisplaySafe: true,
		Completed: 16, Safe: 1,
	})
	if card.Line != "1 of 16 is quantum-safe. MIT is one of them." {
		t.Fatal(card.Line)
	}
}

func TestOffListDoesNotInventARank(t *testing.T) {
	card := Build(Input{
		Host: "example.com", Name: "example.com",
		DisplayOK: true, DisplaySafe: false,
		BankCompleted: 30, BankSafe: 2,
	})
	if card.Ranked {
		t.Fatal("ranked")
	}
	if card.Line != "example.com is not ranked against the banks." {
		t.Fatal(card.Line)
	}
	if card.Detail != "This hostname is not on the curated list. For scale, 2 of 30 big banks on it are quantum-safe." {
		t.Fatal(card.Detail)
	}
}
