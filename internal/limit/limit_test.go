package limit

import (
	"testing"
	"time"
)

func TestPerKeyWindow(t *testing.T) {
	l := New(2, time.Minute)
	if !l.Allow("1.2.3.4") || !l.Allow("1.2.3.4") {
		t.Fatal("first two should pass")
	}
	if l.Allow("1.2.3.4") {
		t.Fatal("third should be limited")
	}
	if !l.Allow("5.6.7.8") {
		t.Fatal("other IP should be independent")
	}
}
