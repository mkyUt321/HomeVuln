package inventory

import "testing"

func TestFilter(t *testing.T) {
	got := filter([]entry{
		{name: "b App", version: "1"},
		{name: "A App", version: "1", publisher: "x\ty"},
		{name: "a app", version: "1"},
		{name: "A App", version: "2"},
		{name: ""},
		{name: "System Thing", system: 1},
		{name: "Child", parent: "Parent"},
		{name: "Security Update (KB5012345)"},
	})
	if len(got) != 3 || got[0].Name != "A App" || got[0].Publisher != "x y" || got[2].Name != "b App" {
		t.Fatalf("%+v", got)
	}
}
