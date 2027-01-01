// Package plan describes what a hubctl command will do. A dry run prints
// the plan. A real run carries out the same plan, so the two cannot differ.
package plan

import (
	"fmt"
	"io"
)

// Step is one change.
type Step struct {
	Do     string `json:"do"`
	Target string `json:"target"`
	Note   string `json:"note,omitempty"`
	// Permanent marks a step that cannot be undone.
	Permanent bool `json:"permanent,omitempty"`
}

// Plan is what one command will do, in order.
type Plan struct {
	Command string `json:"command"`
	Steps   []Step `json:"steps"`
}

// New returns an empty plan for a command.
func New(command string) *Plan { return &Plan{Command: command, Steps: []Step{}} }

// Add appends a step.
func (p *Plan) Add(do, target, note string) {
	p.Steps = append(p.Steps, Step{Do: do, Target: target, Note: note})
}

// AddPermanent appends a step that cannot be undone.
func (p *Plan) AddPermanent(do, target, note string) {
	p.Steps = append(p.Steps, Step{Do: do, Target: target, Note: note, Permanent: true})
}

// Print writes the plan as plain text.
func (p *Plan) Print(w io.Writer) {
	fmt.Fprintf(w, "plan for %s:\n", p.Command)
	if len(p.Steps) == 0 {
		fmt.Fprintln(w, "  nothing to change")
	}
	for i, s := range p.Steps {
		fmt.Fprintf(w, "  %d. %s: %s\n", i+1, s.Do, s.Target)
		if s.Note != "" {
			fmt.Fprintf(w, "     %s\n", s.Note)
		}
		if s.Permanent {
			fmt.Fprintln(w, "     this step cannot be undone")
		}
	}
}
