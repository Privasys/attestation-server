package main

import (
	"testing"

	sevPb "github.com/google/go-sev-guest/proto/sevsnp"
	tdxPb "github.com/google/go-tdx-guest/proto/tdx"
)

func tdQuoteWithAttributes(attrs []byte) *tdxPb.QuoteV4 {
	return &tdxPb.QuoteV4{TdQuoteBody: &tdxPb.TDQuoteBody{TdAttributes: attrs}}
}

// A debug TD is refused; the production attributes our TDs report (SEPT_VE
// disabled, bit 28) pass.
func TestDebugTDsAreRefused(t *testing.T) {
	if err := checkTDXNotDebug(tdQuoteWithAttributes([]byte{0x00, 0x00, 0x00, 0x10, 0, 0, 0, 0})); err != nil {
		t.Fatalf("a production TD was refused: %v", err)
	}
	if !tdxAllowDebug {
		if err := checkTDXNotDebug(tdQuoteWithAttributes([]byte{0x01, 0, 0, 0x10, 0, 0, 0, 0})); err == nil {
			t.Fatal("a debug TD was accepted")
		}
	}
	if err := checkTDXNotDebug(tdQuoteWithAttributes(nil)); err == nil {
		t.Fatal("a quote without TD attributes was accepted")
	}
}

func TestDebugSNPGuestsAreRefused(t *testing.T) {
	if err := checkSNPNotDebug(&sevPb.Report{Policy: 0x30000}); err != nil {
		t.Fatalf("a production guest policy was refused: %v", err)
	}
	if !sevSnpAllowDebug {
		if err := checkSNPNotDebug(&sevPb.Report{Policy: 0x30000 | snpPolicyDebug}); err == nil {
			t.Fatal("a guest policy allowing debugging was accepted")
		}
	}
}
