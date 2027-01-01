package notebook

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	maxName    = 100
	maxSummary = 300
	maxSlug    = 63 // what SlugPattern allows

	registryHead = "# Projects\n\n"
)

// longestLine is the most room one project can take in the registry.
var longestLine = len(registryLine(Project{
	Slug: strings.Repeat("a", maxSlug), State: Archived,
	Name: strings.Repeat("a", maxName), Summary: strings.Repeat("a", maxSummary),
}))

func registryLine(p Project) string {
	return fmt.Sprintf("- `%s` (%s): %s. %s\n", p.Slug, p.State, oneLine(p.Name), oneLine(p.Summary))
}

func registryText(projects []Project) string {
	var b strings.Builder
	b.WriteString(registryHead)
	for _, p := range projects {
		b.WriteString(registryLine(p))
	}
	return b.String()
}

// registrySize is how large the registry gets with every project archived.
// That is the longest state, so a registry that fits by this measure still
// fits after any change of state.
func registrySize(projects []Project) int {
	size := len(registryHead)
	for _, p := range projects {
		p.State = Archived
		size += len(registryLine(p))
	}
	return size
}

func registryWrite(projects []Project, res *Result, then *rest) write {
	return write{path: RegistryPath, text: registryText(projects), result: res, then: then, mutate: func(st *Stamp) { st.Kind = Registry }}
}

// ProjectCount says how many projects a registry lists.
type ProjectCount struct {
	Total, Active, Paused, Archived int
	// Room is how many more are sure to fit, however long their names and
	// summaries are.
	Room int
}

var countedLine = regexp.MustCompile("^- `[a-z0-9-]+` \\((active|paused|archived)\\): ")

// CountProjects counts the projects in the text of a registry. The registry
// has a line for each, so no project has to be read.
func CountProjects(registry string) ProjectCount {
	var n ProjectCount
	size := len(registryHead)
	for line := range strings.Lines(registry) {
		m := countedLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n.Total++
		switch m[1] {
		case Active:
			n.Active++
		case Paused:
			n.Paused++
		case Archived:
			n.Archived++
		}
		size += len(line) + len(Archived) - len(m[1])
	}
	n.Room = max(0, MaxText-size) / longestLine
	return n
}
