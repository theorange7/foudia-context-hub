package oauth

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/identity"
)

var pages = template.Must(template.New("").Parse(`
{{define "top"}}<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style nonce="{{.Nonce}}">
:root { color-scheme: light dark; }
body { font: 1rem/1.5 system-ui, sans-serif; max-width: 34rem; margin: 3rem auto; padding: 0 1rem; }
h1 { font-size: 1.4rem; line-height: 1.3; }
dt { font-weight: 600; } dd { margin: 0 0 .75rem; overflow-wrap: anywhere; }
fieldset { border: 1px solid; border-radius: .5rem; padding: .5rem 1rem; margin: 1rem 0; }
label { display: block; padding: .5rem 0; }
.note { border-left: .25rem solid; padding-left: .75rem; }
button { font: inherit; padding: .6rem 1.2rem; margin-right: .5rem; }
</style>
<h1>{{.Title}}</h1>
{{end}}

{{define "refused"}}{{template "top" .}}<p>{{.Message}}</p>
{{end}}

{{define "choose"}}{{template "top" .}}
<dl>
<dt>What the client calls itself</dt><dd>{{.Client.Name}}</dd>
<dt>Who vouches for that name</dt><dd>{{.Source}}</dd>
<dt>Where the browser goes next</dt><dd>{{.Host}}</dd>
</dl>
{{if .Loopback}}<p class="note">This client is a program on your own computer. Any program there can use this name, so go on only if you started this sign-in yourself.</p>{{end}}
{{if .Curator}}<p class="note">This is the curator's endpoint. The client will have full access to every space for {{.Lasts}}.</p>{{end}}
{{if .Choices}}<form method="post" action="{{.Action}}">
<input type="hidden" name="flow" value="{{.Flow}}">
<input type="hidden" name="form" value="{{.Form}}">
<fieldset><legend>The client will act as</legend>
{{range .Choices}}<label><input type="radio" name="credential" value="{{.CredentialID}}" required> {{.Alias}}{{if .Device}} on {{.Device}}{{end}} (credential {{.CredentialID}})</label>
{{if .Others}}<p class="note">Already in use by {{.Others}}. Both apps would act as {{.Alias}}, with the same access.</p>{{end}}
{{if .Again}}<p class="note">This app is already connected through it. Allowing it again adds a second connection.</p>{{end}}
{{end}}</fieldset>
<button name="action" value="allow">Allow</button>
<button name="action" value="deny" formnovalidate>Refuse</button>
</form>{{else}}<p>No credential is open to a sign-in here. Enrol one with <code>hubctl enrol --sign-in</code>, then start again from the client.</p>{{end}}
{{end}}
`))

func (s *Server) page(w http.ResponseWriter, status int, name string, data map[string]any) {
	nonce := random()
	data["Nonce"] = nonce
	// There is no form-action. A browser applies it to every redirect after the
	// form, so it would stop a client that sends the owner on to another site.
	csp := "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'nonce-" + nonce + "'"
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = pages.ExecuteTemplate(w, name, data)
}

func spoken(d time.Duration) string {
	n, unit := int(d/time.Minute), "minute"
	if d >= time.Hour && d%time.Hour == 0 {
		n, unit = int(d/time.Hour), "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

func (s *Server) refusePage(w http.ResponseWriter, status int, message string) {
	s.page(w, status, "refused", map[string]any{"Title": "The sign-in stopped", "Message": message})
}

// choice is one credential on offer, with the apps that use it already.
type choice struct {
	identity.Caller
	Others string
	Again  bool
}

func (s *Server) choicePage(w http.ResponseWriter, f *flow) {
	u, err := url.Parse(f.redirect)
	if err != nil {
		s.refusePage(w, http.StatusBadRequest, "The client's return address does not parse.")
		return
	}
	source := "you, in the hub's config"
	switch {
	case isDocument(f.clientID):
		source = f.clientID
	case f.client.Dynamic:
		source = "nobody. The client registered itself"
	}
	curator := f.endpoint == s.opts.CuratorPath
	apps := s.Apps()
	var choices []choice
	for _, c := range s.opts.Credentials.SignInChoices(curator) {
		one := choice{Caller: c}
		var others []string
		for _, a := range apps {
			switch {
			case a.Credential != c.CredentialID:
			case a.Client == f.clientID:
				one.Again = true
			case !slices.Contains(others, a.Name):
				others = append(others, a.Name)
			}
		}
		one.Others = strings.Join(others, ", ")
		choices = append(choices, one)
	}
	s.page(w, http.StatusOK, "choose", map[string]any{
		"Title": "Let this client use the hub?", "Client": f.client, "Source": source, "Host": u.Host,
		"Loopback": u.Scheme == "http", "Curator": curator, "Lasts": spoken(s.opts.CuratorTTL),
		"Choices": choices, "Flow": f.id, "Form": f.form, "Action": ChoosePath,
	})
}
