package lib

import "testing"

func TestInterpretLog(t *testing.T) {
	m := ParsedMessage{}
	if err := m.SetRecipients("a@one.com, b@one.com, c@two.com, d@three.com"); err != nil {
		t.Fatal(err)
	}
	out := "2026/11/28 10:00:00 Info: connecting to one.com\n" +
		"2026/11/28 10:00:01 Delivered: a@one.com, b@one.com\r\n" +
		"10:00:01.123456 Delivered: c@two.com\n" +
		"2026/11/28 10:00:02 Fatal: setting rcpt d@three.com: 451 try later\n" +
		"2026/11/28 10:00:02 Delivered: d@three.com\n"
	InterpretLog(out, &m)

	remaining := m.RecipientMap()
	if len(remaining) != 1 || !remaining["d@three.com"] {
		t.Fatalf("expected only d@three.com to remain, got %v", remaining)
	}
	if len(m.DestDomain) != 1 || m.DestDomain[0] != "three.com" {
		t.Fatalf("expected only three.com to remain, got %v", m.DestDomain)
	}
}

func TestInterpretLogAllDelivered(t *testing.T) {
	m := ParsedMessage{}
	if err := m.SetRecipients("a@one.com"); err != nil {
		t.Fatal(err)
	}
	InterpretLog("Delivered: a@one.com\n", &m)
	if len(m.RecipientMap()) != 0 || len(m.DestDomain) != 0 {
		t.Fatalf("expected no recipients to remain, got %v", m.Rcpt)
	}
}
