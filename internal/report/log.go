// Package report turns stored events into text a person can read.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"agentgate/internal/action"
	"agentgate/internal/store"
)

// WriteLog prints events as a table. events must be newest first (as
// store.Recent returns them); the table is printed oldest first so the latest
// call is at the bottom, like a terminal log.
func WriteLog(w io.Writer, events []store.Event, loc *time.Location) error {
	if len(events) == 0 {
		_, err := fmt.Fprintln(w, "No events yet. They appear after an agent makes a tool call.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tAGENT\tVERDICT\tTAINTED\tRULE\tWHAT")
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		tainted := ""
		if ev.Tainted {
			tainted = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			ev.Time.In(loc).Format("2006-01-02 15:04:05"),
			ev.Agent, strings.ToUpper(ev.Verdict), tainted, ev.Rule, Summary(ev))
	}
	return tw.Flush()
}

// Summary describes what the tool call did, in one short line.
func Summary(ev store.Event) string {
	var a action.Action
	if err := json.Unmarshal([]byte(ev.Action), &a); err != nil {
		return ev.Tool
	}
	var s string
	switch {
	case a.Command != "":
		s = a.Command
	case a.Path != "":
		s = a.Path
	case a.URL != "":
		s = a.URL
	case a.Server != "":
		s = a.Server + "/" + a.Tool
	default:
		s = a.Tool
	}
	s = strings.Join(strings.Fields(s), " ") // one line, single spaces
	if r := []rune(s); len(r) > 70 {
		s = string(r[:67]) + "..."
	}
	return s
}
