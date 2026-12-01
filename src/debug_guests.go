package main

import (
	"fmt"
	"os"

	sevPb "github.com/google/go-sev-guest/proto/sevsnp"
	tdxPb "github.com/google/go-tdx-guest/proto/tdx"
)

// A debug guest's memory can be read and changed by the host, yet its
// measurements are the same as a production guest's, so every measurement
// pin passes. Debug TDX and SEV-SNP guests are refused, as debug SGX enclaves
// are (sgx.go VerifyNotDebug), unless a deployment that knowingly runs them
// sets TDX_ALLOW_DEBUG=1 or SEV_SNP_ALLOW_DEBUG=1. Production never does.
var (
	tdxAllowDebug    = os.Getenv("TDX_ALLOW_DEBUG") == "1"
	sevSnpAllowDebug = os.Getenv("SEV_SNP_ALLOW_DEBUG") == "1"
)

// tdxDebugBit is TDATTRIBUTES bit 0 (TUD.DEBUG), the first byte of the
// little-endian field.
const tdxDebugBit = 0x01

// snpPolicyDebug is SEV-SNP guest policy bit 19 (DEBUG allowed).
const snpPolicyDebug = uint64(1) << 19

// checkTDXNotDebug refuses a quote whose TD runs in debug mode.
func checkTDXNotDebug(quote any) error {
	q4, ok := quote.(*tdxPb.QuoteV4)
	if !ok || q4.GetTdQuoteBody() == nil {
		return fmt.Errorf("the quote carries no TD report body")
	}
	attrs := q4.GetTdQuoteBody().GetTdAttributes()
	if len(attrs) == 0 {
		return fmt.Errorf("the quote carries no TD attributes")
	}
	if attrs[0]&tdxDebugBit != 0 && !tdxAllowDebug {
		return fmt.Errorf("the TD runs in debug mode (TDATTRIBUTES bit 0 set); refusing: the host can read and change a debug TD's memory")
	}
	return nil
}

// checkSNPNotDebug refuses a report whose guest policy allows debugging.
func checkSNPNotDebug(report *sevPb.Report) error {
	if report.GetPolicy()&snpPolicyDebug != 0 && !sevSnpAllowDebug {
		return fmt.Errorf("the guest policy allows debugging (bit 19 set); refusing: the host can read and change a debug guest's memory")
	}
	return nil
}
