package profile

import (
	"github.com/fxamacker/cbor/v2"
	"testing"
)

func TestCompetingAndAmbiguousSelectorsAreRejected(t *testing.T) {
	valid := map[uint64]any{3: []any{[]any{2, "test/item"}}}
	for _, test := range []struct {
		query any
		ok    bool
	}{
		{valid, true},
		{map[uint64]any{3: valid[3], 1: map[uint64]any{}}, false},
		{map[uint64]any{3: []any{[]any{2, "test/item"}, []any{2, "test/other"}}}, false},
		{map[uint64]any{3: []any{[]any{1, "test/item"}}}, false},
	} {
		data, err := cbor.Marshal(test.query)
		if err != nil {
			t.Fatal(err)
		}
		if (ValidateSelection(data, false) == nil) != test.ok {
			t.Fatal("wrong lifecycle selector decision")
		}
		envelope, err := cbor.Marshal(map[uint64]any{0: ID, 1: test.query})
		if err != nil {
			t.Fatal(err)
		}
		if (ValidateSelection(envelope, true) == nil) != test.ok {
			t.Fatal("wrong CoSERV selector decision")
		}
	}
	// Two copies of ELM key 3 are ambiguous even when their values agree.
	if ValidateSelection([]byte{0xa2, 3, 0x80, 3, 0x80}, false) == nil {
		t.Fatal("duplicate selector accepted")
	}
}
