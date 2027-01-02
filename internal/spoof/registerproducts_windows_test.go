//go:build windows

package spoof

import (
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func TestApplyRegisterProductsNoGUID(t *testing.T) {
	st := &State{}
	changes, warnings := applyRegisterProducts(&model.Report{}, st)
	if len(changes) != 0 || len(warnings) != 0 || len(st.RegisterProductsSpoofed) != 0 {
		t.Fatalf("empty GUID: changes=%v warnings=%v records=%v", changes, warnings, st.RegisterProductsSpoofed)
	}
}

func TestApplyRegisterProductsNilReport(t *testing.T) {
	st := &State{}
	changes, warnings := applyRegisterProducts(nil, st)
	if len(changes) != 0 || len(warnings) != 0 {
		t.Fatalf("nil report: changes=%v warnings=%v", changes, warnings)
	}
}
