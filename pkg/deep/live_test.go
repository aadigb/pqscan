package deep

import (
	"context"
	"testing"
	"time"
)

func countClassical(rep Report) int {
	n := 0
	for _, line := range rep.Related {
		if line.Status == "ok" && !line.QuantumSafe {
			n++
		}
	}
	return n
}

func TestLiveDeepChase(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rep := Scan(ctx, nil, "chase.com", "www.chase.com")
	t.Logf("hybrid=%v group=%s cipher=%s chain=%d letter=%s score=%d tls10=%s tls11=%s tls12=%s relatedClassical=%d",
		rep.Hybrid, rep.Group, rep.Cipher, len(rep.Chain), rep.Letter, rep.Score, rep.TLS10, rep.TLS11, rep.TLS12, countClassical(rep))
	if len(rep.Chain) == 0 || rep.Group == "" {
		t.Fatalf("missing handshake data: %+v", rep)
	}
	if rep.Chain[0].PublicKey == "" {
		t.Fatal("leaf key missing")
	}
	t.Logf("leaf %s sig %s exp %s", rep.Chain[0].PublicKey, rep.Chain[0].Signature, rep.Chain[0].NotAfter)
}
