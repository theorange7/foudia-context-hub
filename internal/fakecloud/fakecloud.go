// Package fakecloud is a small stand-in for Cloudflare's R2 for tests. It
// serves the parts of the management API and of the S3 API that the hub and
// hubctl use. A pass against it does not make an adapter verified.
package fakecloud

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// AdminToken is the management token the fake accepts.
const AdminToken = "fake-admin-token"

// Account is the fake's account ID.
const Account = "0123456789abcdef0123456789abcdef"

const itemWrite = "Workers R2 Storage Bucket Item Write"

type rule struct {
	ID        string `json:"id"`
	Enabled   bool   `json:"enabled"`
	Prefix    string `json:"prefix"`
	Condition struct {
		Type string `json:"type"`
	} `json:"condition"`
}

type bucket struct {
	objects map[string][]byte
	rules   []rule
}

// Cloud is one fake account.
type Cloud struct {
	// URL serves the S3 API at / and the management API at /client/v4.
	URL string

	mu      sync.Mutex
	buckets map[string]*bucket
	// keys maps an access key ID to the buckets it may use.
	keys map[string][]string
	// Calls lists the management calls that changed something.
	Calls []string
}

// New starts a fake that stops with the test.
func New(t *testing.T) *Cloud {
	t.Helper()
	c := &Cloud{buckets: map[string]*bucket{}, keys: map[string][]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/client/v4/accounts/"+Account+"/", c.api)
	mux.HandleFunc("/", c.s3)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	c.URL = ts.URL
	return c
}

// AddBucket makes a bucket with an access key, as if by hand.
func (c *Cloud) AddBucket(name string, lockedPrefixes ...string) (accessKeyID, secret string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := &bucket{objects: map[string][]byte{}}
	for _, p := range lockedPrefixes {
		b.rules = append(b.rules, rule{ID: p, Enabled: true, Prefix: p})
	}
	c.buckets[name] = b
	id := randomID()
	c.keys[id] = []string{name}
	return id, "secret"
}

// Buckets lists the bucket names.
func (c *Cloud) Buckets() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for n := range c.buckets {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Changes returns the management calls that changed something.
func (c *Cloud) Changes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.Calls...)
}

// Overwrite changes a stored object behind the hub's back.
func (c *Cloud) Overwrite(bucket, key string, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buckets[bucket].objects[key] = data
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func apiReply(w http.ResponseWriter, status int, result any, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	errs := []map[string]any{}
	if msg != "" {
		errs = append(errs, map[string]any{"code": 10000 + status, "message": msg})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"success": msg == "", "errors": errs, "messages": []string{}, "result": result})
}

func (c *Cloud) api(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+AdminToken {
		apiReply(w, http.StatusForbidden, nil, "Authentication error")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/client/v4/accounts/"+Account+"/")
	if r.Method != http.MethodGet {
		c.Calls = append(c.Calls, r.Method+" "+path)
	}
	name, isLock := strings.CutSuffix(strings.TrimPrefix(path, "r2/buckets/"), "/lock")
	b := c.buckets[name]
	switch {
	case r.Method == http.MethodPost && path == "r2/buckets":
		var in struct{ Name string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if c.buckets[in.Name] != nil {
			apiReply(w, http.StatusConflict, nil, "The bucket you tried to create already exists, and you own it.")
			return
		}
		c.buckets[in.Name] = &bucket{objects: map[string][]byte{}}
		apiReply(w, http.StatusOK, map[string]string{"name": in.Name}, "")
	case path == "tokens/permission_groups":
		apiReply(w, http.StatusOK, []map[string]string{{"id": "other", "name": "Workers R2 Storage Bucket Item Read"}, {"id": "group-write", "name": itemWrite}}, "")
	case r.Method == http.MethodPost && path == "tokens":
		var in struct {
			Policies []struct {
				Effect    string
				Resources map[string]string
				Groups    []struct{ ID string } `json:"permission_groups"`
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if len(in.Policies) != 1 || in.Policies[0].Effect != "allow" || len(in.Policies[0].Groups) != 1 || in.Policies[0].Groups[0].ID != "group-write" {
			apiReply(w, http.StatusBadRequest, nil, "bad policy")
			return
		}
		id, value := randomID(), randomID()
		for res := range in.Policies[0].Resources {
			c.keys[id] = append(c.keys[id], strings.TrimPrefix(res, "com.cloudflare.edge.r2.bucket."+Account+"_default_"))
		}
		apiReply(w, http.StatusOK, map[string]string{"id": id, "value": value}, "")
	case b == nil:
		apiReply(w, http.StatusNotFound, nil, "The specified bucket does not exist.")
	case isLock && r.Method == http.MethodPut:
		var in struct{ Rules []rule }
		_ = json.NewDecoder(r.Body).Decode(&in)
		b.rules = in.Rules
		apiReply(w, http.StatusOK, struct{}{}, "")
	case isLock:
		apiReply(w, http.StatusOK, map[string]any{"rules": b.rules}, "")
	default:
		apiReply(w, http.StatusOK, map[string]string{"name": name}, "")
	}
}

var keyIDPattern = regexp.MustCompile(`Credential=([^/]+)/`)

func s3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>%s</Message></Error>", code, code)
}

func etag(data []byte) string {
	sum := md5.Sum(data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func (b *bucket) locked(key string) bool {
	for _, r := range b.rules {
		if r.Enabled && strings.HasPrefix(key, r.Prefix) {
			return true
		}
	}
	return false
}

func (c *Cloud) s3(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	name, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	allowed := false
	if m := keyIDPattern.FindStringSubmatch(r.Header.Get("Authorization")); m != nil {
		for _, n := range c.keys[m[1]] {
			allowed = allowed || n == name
		}
	}
	b := c.buckets[name]
	switch {
	case !allowed:
		s3Error(w, http.StatusForbidden, "AccessDenied")
		return
	case b == nil:
		s3Error(w, http.StatusNotFound, "NoSuchBucket")
		return
	case key == "" && r.Method == http.MethodGet:
		b.list(w, r)
		return
	}
	data, exists := b.objects[key]
	switch r.Method {
	case http.MethodGet:
		if !exists {
			s3Error(w, http.StatusNotFound, "NoSuchKey")
			return
		}
		w.Header().Set("ETag", etag(data))
		_, _ = w.Write(data)
	case http.MethodPut:
		// R2 checks its lock before the condition.
		if exists && b.locked(key) {
			s3Error(w, http.StatusConflict, "ObjectLockedByBucketPolicy")
			return
		}
		if match := r.Header.Get("If-Match"); match != "" && (!exists || match != etag(data)) {
			s3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		if r.Header.Get("If-None-Match") == "*" && exists {
			s3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		b.objects[key] = body
		w.Header().Set("ETag", etag(body))
	case http.MethodDelete:
		if exists && b.locked(key) {
			s3Error(w, http.StatusConflict, "ObjectLockedByBucketPolicy")
			return
		}
		delete(b.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		s3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

// listPosition is where R2 lists a key. A key's end sorts just after "9", so
// a key can come after longer keys that begin with it. Seen on the live
// service in December 2026.
func listPosition(key string) string { return key + "9\xff" }

func (b *bucket) list(w http.ResponseWriter, r *http.Request) {
	type item struct{ Key string }
	var out struct {
		XMLName     xml.Name `xml:"ListBucketResult"`
		IsTruncated bool
		Contents    []item

		NextContinuationToken string `xml:",omitempty"`
	}
	q := r.URL.Query()
	limit, err := strconv.Atoi(q.Get("max-keys"))
	if err != nil {
		limit = 1000
	}
	// Resuming after a key seeks to the key's own bytes, so it returns longer
	// keys that begin with it even where the listing had shown them already.
	after := q.Get("start-after")
	if q.Has("continuation-token") {
		last, err := base64.URLEncoding.DecodeString(q.Get("continuation-token"))
		if err != nil {
			s3Error(w, http.StatusBadRequest, "InvalidContinuation")
			return
		}
		after = listPosition(string(last))
	}
	for k := range b.objects {
		if strings.HasPrefix(k, q.Get("prefix")) && listPosition(k) > after && k != after {
			out.Contents = append(out.Contents, item{k})
		}
	}
	sort.Slice(out.Contents, func(i, j int) bool {
		return listPosition(out.Contents[i].Key) < listPosition(out.Contents[j].Key)
	})
	if len(out.Contents) > limit {
		out.Contents, out.IsTruncated = out.Contents[:limit], true
		out.NextContinuationToken = base64.URLEncoding.EncodeToString([]byte(out.Contents[limit-1].Key))
	}
	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(out)
}

// Unlock removes a bucket's lock rules.
func (c *Cloud) Unlock(bucket string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buckets[bucket].rules = nil
}

// Snapshot describes every bucket's rules and objects. It leaves out the
// lease, which a running hub renews.
func (c *Cloud) Snapshot() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var lines []string
	for name, b := range c.buckets {
		lines = append(lines, fmt.Sprintf("%s rules %v", name, b.rules))
		for k, v := range b.objects {
			if k != "lease.json" {
				lines = append(lines, name+"/"+k+" "+etag(v))
			}
		}
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}
