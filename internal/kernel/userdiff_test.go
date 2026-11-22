package kernel

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func TestUserDiffUUIDChangeIsRemoveAndAdd(t *testing.T) {
	oldUsers := []model.UserSpec{
		{ID: 1, UUID: "old-uuid"},
		{ID: 2, UUID: "stable-uuid"},
	}
	newUsers := []model.UserSpec{
		{ID: 1, UUID: "new-uuid"},
		{ID: 2, UUID: "stable-uuid"},
	}

	toAdd, toRemove := UserDiff(oldUsers, newUsers)

	if len(toAdd) != 1 || toAdd[0].ID != 1 || toAdd[0].UUID != "new-uuid" {
		t.Fatalf("toAdd = %+v, want only user 1 with the new UUID", toAdd)
	}
	// Regression: the old entry must be removed, otherwise an incremental
	// kernel keyed by an ID-derived email (xray MemoryValidator) rejects
	// the add as a duplicate and the new UUID never takes effect.
	if len(toRemove) != 1 || toRemove[0].ID != 1 || toRemove[0].UUID != "old-uuid" {
		t.Fatalf("toRemove = %+v, want only user 1 with the old UUID", toRemove)
	}
}

func TestUserDiffAddRemoveAndNoop(t *testing.T) {
	base := []model.UserSpec{{ID: 1, UUID: "u1"}, {ID: 2, UUID: "u2"}}

	toAdd, toRemove := UserDiff(base, base)
	if len(toAdd) != 0 || len(toRemove) != 0 {
		t.Fatalf("identical lists: toAdd=%+v toRemove=%+v, want both empty", toAdd, toRemove)
	}

	toAdd, toRemove = UserDiff(base, []model.UserSpec{{ID: 1, UUID: "u1"}, {ID: 2, UUID: "u2"}, {ID: 3, UUID: "u3"}})
	if len(toAdd) != 1 || toAdd[0].ID != 3 || len(toRemove) != 0 {
		t.Fatalf("pure add: toAdd=%+v toRemove=%+v, want only user 3 added", toAdd, toRemove)
	}

	toAdd, toRemove = UserDiff(base, []model.UserSpec{{ID: 1, UUID: "u1"}})
	if len(toAdd) != 0 || len(toRemove) != 1 || toRemove[0].ID != 2 {
		t.Fatalf("pure remove: toAdd=%+v toRemove=%+v, want only user 2 removed", toAdd, toRemove)
	}

	// Limit-only changes are not add/remove operations.
	toAdd, toRemove = UserDiff(base, []model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 10}, {ID: 2, UUID: "u2"}})
	if len(toAdd) != 0 || len(toRemove) != 0 {
		t.Fatalf("limit-only change: toAdd=%+v toRemove=%+v, want both empty", toAdd, toRemove)
	}
}
