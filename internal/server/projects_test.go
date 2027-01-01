package server_test

import (
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/identity"
)

func TestTheCuratorSeesHowManyProjectsThereAre(t *testing.T) {
	f := newFixture(t)
	writer := f.agent(t, "scribe", anAgent, homeGrant(identity.Write))
	curator := f.agent(t, "keeper", theCurator)
	look := map[string]any{"space": "home", "intent": "look around"}

	empty, ok := curator.ok("check_in", look)["projects"].(map[string]any)
	if !ok || empty["total"] != 0.0 || empty["room_for_at_least"].(float64) < 200 {
		t.Errorf("a new space has projects = %v", empty)
	}

	writer.create("garden", "Garden", "The vegetable beds")
	writer.create("old", "Old", "Finished work")
	cs := curator.checkIn("home", "", nil)
	curator.ok("set_project_state", map[string]any{"session": cs, "write_id": curator.writeID(), "project": "old", "state": "archived"})

	got, _ := curator.ok("check_in", look)["projects"].(map[string]any)
	if got["total"] != 2.0 || got["active"] != 1.0 || got["paused"] != 0.0 || got["archived"] != 1.0 {
		t.Errorf("projects = %v, want 1 active and 1 archived", got)
	}
	// The count would tell others that a project is hidden from them.
	if out := writer.ok("check_in", look); out["projects"] != nil {
		t.Errorf("a writer sees projects = %v", out["projects"])
	}
}
