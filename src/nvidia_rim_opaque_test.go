// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
)

// legacyEntry is one pre-CUDA-13.5 opaque entry: type, size, data.
func legacyEntry(typ uint16, data []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, typ)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

// nvdaodEntry is one NVDAOD opaque entry: type, value type, size, data.
func nvdaodEntry(typ, valueType uint16, data []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, typ)
	b = binary.LittleEndian.AppendUint16(b, valueType)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

// nvdaodHeader is the 12-byte NVDAOD header with the given profile and major.
func nvdaodHeader(profile uint16, major, minor byte) []byte {
	h := append([]byte("NVDAOD"), 0, 0, major, minor, 0, 0)
	binary.LittleEndian.PutUint16(h[opaqueProfileOff:], profile)
	return h
}

var (
	testDriver = append([]byte("595.112.13"), 0)
	testVBIOS  = []byte{0x00, 0xaf, 0x00, 0x96, 0x02, 0x00, 0x00, 0x00} // 96.00.af.00.02
)

func TestParseOpaqueData_Legacy(t *testing.T) {
	data := append(legacyEntry(opaqueDriverVersion, testDriver), legacyEntry(opaqueVBIOSVersion, testVBIOS)...)
	data = append(data, legacyEntry(opaqueNVDEC0Status, []byte{nvdec0Disabled})...)
	f, err := parseOpaqueData(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f[opaqueDriverVersion], testDriver) || !bytes.Equal(f[opaqueVBIOSVersion], testVBIOS) || f[opaqueNVDEC0Status][0] != nvdec0Disabled {
		t.Fatalf("fields: %v", f)
	}
}

// The NVDAOD format (595.112.13 on) carries the same ids after a header, with
// a value type in every entry; read as legacy it would misframe every field.
func TestParseOpaqueData_NVDAOD(t *testing.T) {
	data := nvdaodHeader(opaqueProfile, 2, 0)
	data = append(data, nvdaodEntry(opaqueDriverVersion, 1, testDriver)...)
	data = append(data, nvdaodEntry(opaqueVBIOSVersion, 1, testVBIOS)...)
	data = append(data, nvdaodEntry(0x7777, 9, []byte{1, 2, 3})...) // unknown id: kept, not fatal
	f, err := parseOpaqueData(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f[opaqueDriverVersion], testDriver) || !bytes.Equal(f[opaqueVBIOSVersion], testVBIOS) {
		t.Fatalf("fields: %v", f)
	}
	if got := formatVBIOSVersion(f[opaqueVBIOSVersion]); got != "96.00.af.00.02" {
		t.Fatalf("vbios %q", got)
	}
}

func TestParseOpaqueData_Refusals(t *testing.T) {
	good := nvdaodEntry(opaqueDriverVersion, 1, testDriver)
	cases := map[string][]byte{
		"profile 1":          append(nvdaodHeader(1, 2, 0), good...),
		"major 3":            append(nvdaodHeader(opaqueProfile, 3, 0), good...),
		"nvdaod truncated":   append(nvdaodHeader(opaqueProfile, 2, 0), good[:len(good)-1]...),
		"nvdaod short entry": append(nvdaodHeader(opaqueProfile, 2, 0), 3, 0, 1),
		"legacy overrun":     legacyEntry(opaqueDriverVersion, testDriver)[:6],
		"legacy trailing":    append(legacyEntry(opaqueDriverVersion, testDriver), 0x03),
		"duplicate id":       append(legacyEntry(opaqueVBIOSVersion, testVBIOS), legacyEntry(opaqueVBIOSVersion, testVBIOS)...),
	}
	for name, data := range cases {
		if _, err := parseOpaqueData(data); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// A report whose opaque data cannot be parsed never matches a golden table.
func TestMatchGoldenMeasurements_BadOpaqueFailsClosed(t *testing.T) {
	env, err := os.ReadFile("testdata/gpu-evidence-sample.bin")
	if err != nil {
		t.Skipf("sample envelope not present: %v", err)
	}
	ev, err := parseGPUEvidenceEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	r := ev.report[spdmRequestLen:]
	recLen := int(r[5]) | int(r[6])<<8 | int(r[7])<<16
	opaqueLenOff := spdmRequestLen + 8 + recLen + 32
	tam := append([]byte(nil), ev.report...)
	// Turn the first opaque entry's size into one that overruns the data.
	tam[opaqueLenOff+2+2] = 0xff
	tam[opaqueLenOff+2+3] = 0xff
	if ok, msg := matchGoldenMeasurements(tam); ok {
		t.Fatalf("an unparseable opaque block must not match: %s", msg)
	}
}

// GPU_EVIDENCE_EXTRA names extra local envelopes (path list separator) that
// must each match a pinned table, e.g. a live capture from a production GPU
// that is not committed to this public repository.
func TestMatchGoldenMeasurements_ExtraEnvelopes(t *testing.T) {
	paths := os.Getenv("GPU_EVIDENCE_EXTRA")
	if paths == "" {
		t.Skip("GPU_EVIDENCE_EXTRA not set")
	}
	for _, p := range bytes.Split([]byte(paths), []byte{os.PathListSeparator}) {
		env, err := os.ReadFile(string(p))
		if err != nil {
			t.Fatal(err)
		}
		ev, err := parseGPUEvidenceEnvelope(env)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		ok, msg := matchGoldenMeasurements(ev.report)
		if !ok {
			t.Fatalf("%s: %s", p, msg)
		}
		t.Logf("%s: %s", p, msg)
	}
}
