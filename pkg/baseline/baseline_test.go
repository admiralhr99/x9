package baseline

import (
	"errors"
	"strings"
	"testing"
)

func learnFrom(t *testing.T, probes []Probe) *Baseline {
	t.Helper()
	b, err := Learn(len(probes), func(i int) (Probe, error) { return probes[i], nil })
	if err != nil {
		t.Fatalf("Learn: %v", err)
	}
	return b
}

func TestLearnBand(t *testing.T) {
	b := learnFrom(t, []Probe{
		{Status: 200, BodyLen: 1000},
		{Status: 200, BodyLen: 1020},
		{Status: 200, BodyLen: 990},
	})
	if b.MinLen != 990 || b.MaxLen != 1020 || b.Samples != 3 {
		t.Fatalf("band = [%d,%d] samples=%d", b.MinLen, b.MaxLen, b.Samples)
	}
	if !b.StatusCodes[200] {
		t.Fatal("status 200 not learned")
	}
}

func TestCompareStatusChange(t *testing.T) {
	b := learnFrom(t, []Probe{{Status: 200, BodyLen: 1000}, {Status: 200, BodyLen: 1000}})
	changed, reason := b.Compare(500, 1000, 0)
	if !changed || !strings.Contains(reason, "status") {
		t.Fatalf("status change not detected: %v %q", changed, reason)
	}
	// Same status, same length: no change.
	if changed, _ := b.Compare(200, 1000, 0); changed {
		t.Fatal("identical response flagged as changed")
	}
}

func TestCompareLengthRespectsVariance(t *testing.T) {
	// Band [1000,1040], width 40. Tolerance = width = 40, so the effective
	// window is [960, 1080]. Natural variance must not flag.
	b := learnFrom(t, []Probe{{Status: 200, BodyLen: 1000}, {Status: 200, BodyLen: 1040}})
	for _, within := range []int{960, 1000, 1040, 1080} {
		if changed, reason := b.Compare(200, within, 0); changed {
			t.Errorf("len %d within tolerance flagged: %q", within, reason)
		}
	}
	for _, outside := range []int{959, 1081, 2000} {
		if changed, _ := b.Compare(200, outside, 0); !changed {
			t.Errorf("len %d outside tolerance not flagged", outside)
		}
	}
}

func TestCompareReflectionAdjusted(t *testing.T) {
	// Static page of 500 bytes; the injected 2000-byte value reflects once.
	b := learnFrom(t, []Probe{{Status: 200, BodyLen: 500}, {Status: 200, BodyLen: 500}})
	// Raw length 2500 would look huge, but subtracting the reflected value
	// brings it back to 500 — not a structural change.
	if changed, reason := b.Compare(200, 2500, 2000); changed {
		t.Errorf("reflected payload mistaken for change: %q", reason)
	}
	// A genuine structural change beyond the payload is still caught.
	if changed, _ := b.Compare(200, 3000, 2000); !changed {
		t.Error("real change masked by reflection adjustment")
	}
}

func TestLearnAllFail(t *testing.T) {
	_, err := Learn(3, func(i int) (Probe, error) { return Probe{}, errors.New("boom") })
	if err == nil {
		t.Fatal("expected error when all probes fail")
	}
}

func TestLearnPartialFailure(t *testing.T) {
	b, err := Learn(3, func(i int) (Probe, error) {
		if i == 1 {
			return Probe{}, errors.New("transient")
		}
		return Probe{Status: 200, BodyLen: 100}, nil
	})
	if err != nil {
		t.Fatalf("partial failure should not error: %v", err)
	}
	if b.Samples != 2 {
		t.Fatalf("samples = %d, want 2", b.Samples)
	}
}
