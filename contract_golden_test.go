package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func loadContractGolden(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("testdata", "contract", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v", path, err)
	}
	return data
}

func strictDecodeContract(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing JSON content")
	}
	return nil
}

func injectContractUnknownFields(t *testing.T, raw []byte) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["futureTopLevelField"] = "v99"
	if pools, ok := doc["pools"].([]any); ok {
		for _, p := range pools {
			if pm, ok := p.(map[string]any); ok {
				pm["futurePoolField"] = 123
			}
		}
	}
	if members, ok := doc["members"].([]any); ok {
		for _, m := range members {
			if mm, ok := m.(map[string]any); ok {
				mm["futureMemberField"] = true
				if usage, ok := mm["usage"].([]any); ok {
					for _, u := range usage {
						if um, ok := u.(map[string]any); ok {
							um["futureUsageField"] = []string{"a", "b"}
						}
					}
				}
			}
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAgyContractGoldenMatrixAndBidirectionalDecode(t *testing.T) {
	// 1. Guard against resurrection of the 4 removed server-never-emitted ghost fields.
	if _, ok := reflect.TypeOf(memberPool{}).FieldByName("Reason"); ok {
		t.Fatal("memberPool must not define ghost field Reason")
	}
	if _, ok := reflect.TypeOf(memberPool{}).FieldByName("Recovered"); ok {
		t.Fatal("memberPool must not define ghost field Recovered")
	}
	if _, ok := reflect.TypeOf(memberRow{}).FieldByName("EffectiveUsageSince"); ok {
		t.Fatal("memberRow must not define ghost field EffectiveUsageSince")
	}
	if _, ok := reflect.TypeOf(familyReport{}).FieldByName("AutoUpgrade"); ok {
		t.Fatal("familyReport must not define ghost field AutoUpgrade")
	}

	// 2. Redeem fixtures: strict + permissive decode.
	for _, name := range []string{"redeem_history_off.golden.json", "redeem_history_allow.golden.json"} {
		t.Run(name, func(t *testing.T) {
			raw := loadContractGolden(t, name)
			var strictGot redemption
			if err := strictDecodeContract(raw, &strictGot); err != nil {
				t.Fatalf("strict decode %s failed: %v", name, err)
			}
			var permissiveGot redemption
			if !decodeResponse(injectContractUnknownFields(t, raw), &permissiveGot) {
				t.Fatalf("permissive decode %s failed", name)
			}
			if permissiveGot != strictGot {
				t.Fatalf("permissive decode mismatch for %s", name)
			}
			if strings.Contains(name, "allow") && strictGot.Permit.HistoryFrom == 0 {
				t.Fatalf("expected non-zero historyFrom in %s", name)
			}
			if strings.Contains(name, "off") && strictGot.Permit.HistoryFrom != 0 {
				t.Fatalf("expected zero historyFrom in %s", name)
			}
		})
	}

	// 3. Report fixtures: ALL 11 report matrix fixtures MUST pass both strict decode
	//    (proving agy-family-usage structs cover every server-emitted field with zero drift)
	//    and permissive decode with injected future unknown fields.
	reportFixtures := []string{
		"report_legacy_base.golden.json",
		"report_limits_only.golden.json",
		"report_devices_without_metrics.golden.json",
		"report_presence_without_metrics.golden.json",
		"report_metrics1_only.golden.json",
		"report_metrics1_limits1.golden.json",
		"report_metrics1_devices1.golden.json",
		"report_metrics2.golden.json",
		"report_metrics1_estimate_meta.golden.json",
		"report_metrics1_presence1.golden.json",
		"report_full_early_reset.golden.json",
	}
	for _, name := range reportFixtures {
		t.Run(name, func(t *testing.T) {
			raw := loadContractGolden(t, name)
			var strictGot familyReport
			if err := strictDecodeContract(raw, &strictGot); err != nil {
				t.Fatalf("strict decode %s failed: %v", name, err)
			}
			var permissiveGot familyReport
			if !decodeResponse(injectContractUnknownFields(t, raw), &permissiveGot) {
				t.Fatalf("permissive decode %s failed", name)
			}
			if permissiveGot.Group != strictGot.Group || len(permissiveGot.Pools) != len(strictGot.Pools) || len(permissiveGot.Members) != len(strictGot.Members) {
				t.Fatalf("permissive decode lost known fields for %s", name)
			}
			if name == "report_devices_without_metrics.golden.json" {
				if strictGot.Members[0].DeviceCount != 0 {
					t.Fatalf("expected deviceCount=0 when Metrics is absent, got %d", strictGot.Members[0].DeviceCount)
				}
			}
			if name == "report_presence_without_metrics.golden.json" {
				for i, m := range strictGot.Members {
					if m.Online != nil || m.LastSeen != 0 || m.ClientState != "" {
						t.Fatalf("expected empty presence fields on member[%d] when Metrics is absent, got %+v", i, m)
					}
				}
			}
			if name == "report_metrics1_presence1.golden.json" {
				if len(strictGot.Members) < 3 {
					t.Fatalf("expected at least 3 members in %s, got %d", name, len(strictGot.Members))
				}
				if strictGot.Members[0].Online == nil || !*strictGot.Members[0].Online || strictGot.Members[0].LastSeen == 0 || strictGot.Members[0].ClientState != "online" {
					t.Fatalf("expected online presence fields on member[0], got %+v", strictGot.Members[0])
				}
				if strictGot.Members[1].Online == nil || *strictGot.Members[1].Online || strictGot.Members[1].ClientState != "offline" {
					t.Fatalf("expected offline presence fields on member[1], got %+v", strictGot.Members[1])
				}
				if strictGot.Members[2].Online == nil || *strictGot.Members[2].Online || strictGot.Members[2].ClientState != "uninstalled" {
					t.Fatalf("expected uninstalled presence fields on member[2], got %+v", strictGot.Members[2])
				}
				for i, m := range strictGot.Members {
					if m.Online == nil || m.ClientState == "" {
						t.Fatalf("expected populated online/clientState on member[%d], got %+v", i, m)
					}
					pm := permissiveGot.Members[i]
					if pm.Online == nil || *pm.Online != *m.Online || pm.LastSeen != m.LastSeen || pm.ClientState != m.ClientState {
						t.Fatalf("permissive decode lost presence fields on member[%d]: got %+v want %+v", i, pm, m)
					}
				}
				reEncoded, err := json.Marshal(strictGot)
				if err != nil {
					t.Fatal(err)
				}
				for _, key := range []string{`"online"`, `"lastSeen"`, `"clientState"`} {
					if !bytes.Contains(reEncoded, []byte(key)) {
						t.Fatalf("re-encoded presence report lost key %s", key)
					}
				}
			}
			if name == "report_full_early_reset.golden.json" {
				p := strictGot.Pools[0]
				if p.CycleStart == 0 || p.EarlyResetCount == 0 || p.EarlyResetAt == 0 || len(p.EarlyResets) == 0 ||
					len(p.CycleObservations) == 0 || len(p.CycleUsageTimeline) == 0 {
					t.Fatalf("pool early-reset fields missing: %+v", p)
				}
				if p.EstimateBasis == "" || p.EstimateBias == "" || p.EstimateNote == "" {
					t.Fatalf("pool estimate meta fields missing: %+v", p)
				}
				if strictGot.Members[0].DeviceCount != 2 || strictGot.Members[0].Usage[0].DeviceCount != 2 {
					t.Fatalf("expected deviceCount=2 on row and usage, got row=%d usage=%d", strictGot.Members[0].DeviceCount, strictGot.Members[0].Usage[0].DeviceCount)
				}
				u0 := strictGot.Members[0].Usage[0]
				if u0.PreReset == nil || u0.PreResetTokens == 0 || len(u0.CycleTimeline) == 0 {
					t.Fatalf("active member early-reset fields missing: %+v", u0)
				}
				if len(strictGot.Members) < 2 || len(strictGot.Members[1].Usage) == 0 || !strictGot.Members[1].Usage[0].PreResetEstimatedTokens {
					t.Fatalf("expected pre-reset-only member with preResetEstimatedTokens=true: %+v", strictGot.Members)
				}
				// Re-encode and verify all 10 early-reset JSON keys survive round-trip.
				reEncoded, err := json.Marshal(strictGot)
				if err != nil {
					t.Fatal(err)
				}
				for _, key := range []string{
					`"cycleStart"`, `"earlyResetCount"`, `"earlyResetAt"`, `"earlyResets"`,
					`"cycleObservations"`, `"cycleUsageTimeline"`,
					`"preReset"`, `"preResetTokens"`, `"preResetEstimatedTokens"`, `"cycleTimeline"`,
				} {
					if !bytes.Contains(reEncoded, []byte(key)) {
						t.Fatalf("re-encoded report lost key %s", key)
					}
				}
			}
		})
	}

	// 4. Policy fixtures: strict + permissive decode.
	for _, name := range []string{
		"policy_legacy_base.golden.json",
		"policy_manual_upgrade.golden.json",
		"policy_manual_upgrade_target.golden.json",
	} {
		t.Run(name, func(t *testing.T) {
			raw := loadContractGolden(t, name)
			var strictGot clientPolicy
			if err := strictDecodeContract(raw, &strictGot); err != nil {
				t.Fatalf("strict decode %s failed: %v", name, err)
			}
			var permissiveGot clientPolicy
			if !decodeResponse(injectContractUnknownFields(t, raw), &permissiveGot) {
				t.Fatalf("permissive decode %s failed", name)
			}
			if permissiveGot.IntervalSeconds != strictGot.IntervalSeconds ||
				permissiveGot.ManualTarget != strictGot.ManualTarget ||
				permissiveGot.TargetVersion != strictGot.TargetVersion {
				t.Fatalf("permissive decode mismatch for %s", name)
			}
		})
	}
}

func TestReportOnceAndPanelReportOnceSendIdenticalHeadersAndDecodeEarlyReset(t *testing.T) {
	goldenBody := loadContractGolden(t, "report_full_early_reset.golden.json")
	uploadToken := strings.Repeat("c", 64)
	var captured []http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		captured = append(captured, req.Header.Clone())
		rw.Header().Set("Content-Type", reportMediaType)
		_, _ = rw.Write(goldenBody)
	}))
	defer srv.Close()

	member := membership{
		Server: srv.URL,
		Scope:  scope{CLI: true},
		redemption: redemption{
			Upload: uploadToken,
		},
	}

	rep1, err := member.reportOnce(t.Context())
	if err != nil {
		t.Fatalf("reportOnce failed: %v", err)
	}
	rep2, err := member.panelReportOnce(t.Context())
	if err != nil {
		t.Fatalf("panelReportOnce failed: %v", err)
	}
	if len(captured) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(captured))
	}
	for _, hdr := range []string{
		"Accept",
		"X-Magpie-Family-Metrics",
		"X-Magpie-Family-Limits",
		"X-Magpie-Family-Devices",
		hdrEstimateMeta,
		hdrEarlyReset,
		hdrPresence,
	} {
		v1, v2 := captured[0].Get(hdr), captured[1].Get(hdr)
		if v1 == "" || v1 != v2 {
			t.Fatalf("header %s mismatch between reportOnce (%q) and panelReportOnce (%q)", hdr, v1, v2)
		}
		if hdr == hdrPresence && v1 != "1" {
			t.Fatalf("expected %s=1, got %q", hdrPresence, v1)
		}
	}
	if rep1.Pools[0].EarlyResetCount == 0 || rep2.Pools[0].EarlyResetCount != rep1.Pools[0].EarlyResetCount {
		t.Fatalf("expected identical decoded earlyResetCount, got %d vs %d", rep1.Pools[0].EarlyResetCount, rep2.Pools[0].EarlyResetCount)
	}
}
