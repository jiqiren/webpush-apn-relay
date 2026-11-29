package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sideshow/apns2/payload"
)

func TestAlertIsADictionarySoMutableContentIsHonoured(t *testing.T) {
	p := payload.NewPayload().MutableContent().Custom("p", "zz")
	p.AlertTitle("🎺")
	p.AlertBody("Seloi")
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.Contains(got, `"alert":{"body":"Seloi","title":"🎺"}`) {
		t.Errorf("alert is not a dictionary: %s", got)
	}
	var wire struct {
		Aps struct {
			Alert          map[string]any `json:"alert"`
			MutableContent int            `json:"mutable-content"`
		} `json:"aps"`
	}
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.Aps.Alert == nil {
		t.Fatal("aps.alert decoded as non-dictionary — iOS would never invoke the NSE")
	}
	if wire.Aps.MutableContent != 1 {
		t.Errorf("mutable-content = %d, want 1", wire.Aps.MutableContent)
	}
	if strings.Contains(got, "content-available") {
		t.Errorf("content-available should be gone: %s", got)
	}
}
