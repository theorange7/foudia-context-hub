// Package stores opens the containers an instance's config names.
package stores

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/theorange7/foudia-context-hub/internal/config"
	"github.com/theorange7/foudia-context-hub/internal/storage"
	"github.com/theorange7/foudia-context-hub/internal/storage/azure"
	"github.com/theorange7/foudia-context-hub/internal/storage/gcs"
	"github.com/theorange7/foudia-context-hub/internal/storage/s3"
)

// Set is an instance's open containers.
type Set struct {
	Instance storage.Store
	Spaces   map[string]storage.Store
	// Locked holds a space's second, locked container where it has one.
	Locked map[string]storage.Store
	// Spares holds the containers that can become a space, by their name. A
	// spare with no key yet is left out.
	Spares map[string]storage.Store
}

// Verified lists the adapters whose conformance suite has passed against
// the live service. The README's table says the same.
var Verified = map[string]bool{"r2": true}

// Open opens every container. Each uses its own credential.
func Open(ctx context.Context, c *config.Config, s *config.Secrets) (*Set, error) {
	set := &Set{Spaces: map[string]storage.Store{}, Locked: map[string]storage.Store{}, Spares: map[string]storage.Store{}}
	var err error
	if set.Instance, err = open(ctx, c.Storage, s, c.Storage.InstanceContainer, c.Storage.CredentialRef, c.Storage.Lock.Storage()); err != nil {
		return nil, fmt.Errorf("instance container: %w", err)
	}
	for _, sp := range c.Spaces {
		lock := sp.Lock.Storage()
		if sp.LockedContainer != "" {
			if set.Locked[sp.Slug], err = open(ctx, c.Storage, s, sp.LockedContainer, sp.CredentialRef, lock); err != nil {
				return nil, fmt.Errorf("space %s, locked container: %w", sp.Slug, err)
			}
			lock = storage.Lock{Kind: "none"}
		}
		if set.Spaces[sp.Slug], err = open(ctx, c.Storage, s, sp.Container, sp.CredentialRef, lock); err != nil {
			return nil, fmt.Errorf("space %s: %w", sp.Slug, err)
		}
	}
	for _, sp := range c.Spares {
		if _, keyed := s.Storage[sp.CredentialRef]; !keyed {
			continue
		}
		if set.Spares[sp.Container], err = open(ctx, c.Storage, s, sp.Container, sp.CredentialRef, sp.Lock.Storage()); err != nil {
			return nil, fmt.Errorf("spare %s: %w", sp.Container, err)
		}
	}
	return set, nil
}

func open(ctx context.Context, c config.Storage, s *config.Secrets, container, ref string, lock storage.Lock) (storage.Store, error) {
	key, ok := s.Storage[ref]
	if !ok {
		return nil, fmt.Errorf("secrets.json has no storage credential named %q", ref)
	}
	verified := Verified[c.Adapter]
	switch c.Adapter {
	case "r2", "s3":
		region := c.Region
		if region == "" {
			region = "auto"
		}
		return s3.New(s3.Options{
			Adapter: c.Adapter, Bucket: container, Region: region, Endpoint: c.S3Endpoint(), PathStyle: c.PathStyle,
			ChecksumWhenRequired: c.ChecksumMode == "when_required",
			AccessKeyID:          key.AccessKeyID, SecretAccessKey: key.SecretAccessKey,
			Lock: lock, Verified: verified,
		})
	case "gcs":
		if key.CredentialsFile == "" {
			return nil, errors.New("gcs needs credentials_file")
		}
		return gcs.New(ctx, gcs.Options{Bucket: container, CredentialsFile: key.CredentialsFile, Endpoint: c.Endpoint, Lock: lock, Verified: verified})
	case "azure":
		return azure.New(azure.Options{ServiceURL: c.Endpoint, AccountName: key.AccountName, AccountKey: key.AccountKey, Container: container, Lock: lock, Verified: verified})
	}
	return nil, fmt.Errorf("unknown adapter %q", c.Adapter)
}

// LockResult is what a lock probe learned about one prefix.
type LockResult struct {
	Prefix string `json:"prefix"`
	// State is enforced, missing or unproven.
	State string `json:"state"`
	Note  string `json:"note,omitempty"`
}

// ProbeLock checks that a store really refuses to overwrite an object under
// each locked prefix. It writes an object's own bytes back over it, so a
// store without the lock ends up unchanged. A prefix with no object yet is
// unproven, because an extra object under audit/ would break the chain.
func ProbeLock(ctx context.Context, store storage.Store, prefixes []string) ([]LockResult, error) {
	var out []LockResult
	for _, p := range prefixes {
		page, err := store.List(ctx, p, "", 1)
		if err != nil {
			return nil, err
		}
		if len(page.Keys) == 0 {
			out = append(out, LockResult{Prefix: p, State: "unproven", Note: "nothing is stored there yet. Run the check again after the hub has started"})
			continue
		}
		obj, err := store.Read(ctx, page.Keys[0])
		if err != nil {
			return nil, err
		}
		_, err = store.Write(ctx, page.Keys[0], obj.Data, storage.Always())
		switch {
		case errors.Is(err, storage.ErrLocked):
			out = append(out, LockResult{Prefix: p, State: "enforced"})
		case err == nil:
			out = append(out, LockResult{Prefix: p, State: "missing", Note: "the store let an object there be overwritten"})
		default:
			return nil, fmt.Errorf("probe %s: %w", strings.TrimSuffix(p, "/"), err)
		}
	}
	return out, nil
}
