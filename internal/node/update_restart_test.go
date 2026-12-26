package node

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/rollcall/internal/events"
	"github.com/TAIPANBOX/rollcall/internal/history"
	"github.com/TAIPANBOX/rollcall/internal/ids"
)

// updatedThenDown leaves r01, the sender, with r03's update of what r04 said
// about it, and takes r01 down. r03 comes before r04 in the roster, so a
// restart reads the update before the claim it corrects. It returns the
// update's incident ID and the hash of its entry.
func updatedThenDown(t *testing.T, chatDown bool) (*group, string, ids.Hash) {
	t.Helper()
	g := newGroup(t, setup{n: 4, running: []bool{true, true, true, false}, senders: map[int]int{0: 1}})
	g.run(40 * sec)
	g.chat.setDown(chatDown)
	b1, now := Boot{ID: bootN(2, 1), Seq: 1}, AtOf(g.clk.stampNow())
	inject(g.nodes[0], forge(t, g.ids[3], history.Head{},
		EventBody{Subject: g.ids[2].ID, Type: events.MemberSilent, Last: b1, At: shift(now, -50*sec)},
		EventBody{Subject: g.ids[2].ID, Type: events.RebootUnplanned, Last: b1, Back: b1, At: shift(now, -10*sec)},
	)...)
	g.run(60 * sec)
	id := updateID(t, g.nodes[0])
	want := 1
	if chatDown {
		want = 0
	}
	if n := len(g.chat.messages("[" + id[:8] + "]")); n != want {
		t.Fatalf("before the restart the update reached the chat %d times, want %d", n, want)
	}
	ref := with(g.nodes[0], func() ids.Hash { return g.nodes[0].inc.byID[id].inc.Refs[0] })
	g.stop(0)
	return g, id, ref
}

// rows returns the lines of n's status about incident id.
func rows(n *Node, id string) []IncidentStatus {
	return slices.DeleteFunc(n.Status().Incidents, func(s IncidentStatus) bool { return s.ID != shortID(id) })
}

// TestUpdateNotNewAfterRestart: an update taken before a restart stays what
// it was. On a lab router (2026-12-26) an update of 11 November came back
// after a restart as an incident of that minute: its entry was read before
// the claims it corrects, so it waited for them past the point where the
// state file says what was taken.
func TestUpdateNotNewAfterRestart(t *testing.T) {
	t.Run("told", func(t *testing.T) {
		g, id, _ := updatedThenDown(t, false)
		stopped := g.clk.Now()
		g.clk.advance(48 * time.Hour)
		a := g.start(0)
		g.run(2 * time.Minute)
		held := with(a, func() (out []time.Time) {
			for _, r := range a.inc.recent {
				if r.inc.ID == id {
					out = append(out, r.inc.End.Wall)
				}
			}
			return out
		})
		if len(held) != 1 || held[0].After(stopped) {
			t.Fatalf("r01 keeps the update at %v, want once, at a moment before it stopped at %v", held, stopped)
		}
		if rs := rows(a, id); len(rs) != 1 {
			t.Fatalf("the status lists the update %d times, want 1: %+v", len(rs), rs)
		}
		if n := len(g.chat.messages("[" + id[:8] + "]")); n != 1 {
			t.Fatalf("the update reached the chat %d times, want 1:\n%s", n, strings.Join(g.chat.all(), "\n"))
		}
	})
	t.Run("no state file", func(t *testing.T) {
		g, id, _ := updatedThenDown(t, false)
		if err := g.stores[0].WriteFileAtomic(fileState, []byte("{")); err != nil {
			t.Fatal(err)
		}
		g.clk.advance(48 * time.Hour)
		a := g.start(0)
		g.run(2 * time.Minute)
		if rs := rows(a, id); len(rs) != 0 {
			t.Fatalf("with no state file, what was loaded is history, but the status tells it as news: %+v", rs)
		}
	})
}

// TestUpdateNotTakenBeforeRestartIsTold: an update the state file says was
// not taken yet is still news after the restart, and the chat gets it once.
func TestUpdateNotTakenBeforeRestartIsTold(t *testing.T) {
	g, id, ref := updatedThenDown(t, true)
	b, err := g.stores[0].ReadFile(fileState)
	if err != nil {
		t.Fatal(err)
	}
	var f stateFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	kept := len(f.Recent)
	f.Recent = slices.DeleteFunc(f.Recent, func(s incState) bool { return s.Inc.ID == id })
	if len(f.Recent) != kept-1 {
		t.Fatalf("the state file kept the update %d times, want 1", kept-len(f.Recent))
	}
	f.Pending = append(f.Pending, ref)
	if b, err = json.Marshal(f); err != nil {
		t.Fatal(err)
	}
	if err := g.stores[0].WriteFileAtomic(fileState, b); err != nil {
		t.Fatal(err)
	}
	g.start(0)
	g.chat.setDown(false)
	g.run(3 * time.Minute)
	if n := len(g.chat.messages("[" + id[:8] + "]")); n != 1 {
		t.Fatalf("the update reached the chat %d times, want 1:\n%s", n, strings.Join(g.chat.all(), "\n"))
	}
}
