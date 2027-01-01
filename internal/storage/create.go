package storage

import (
	"bytes"
	"context"
	"errors"
	"time"
)

// Create writes a key that must not exist yet, and tries again when the
// store fails. A failed write may still have landed, so when the key turns
// out to exist, Create compares it: the same bytes mean that an earlier try
// landed. It returns ErrPrecondition when the key holds something else.
func Create(ctx context.Context, s Store, key string, data []byte) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return err
			case <-time.After(time.Duration(attempt) * 50 * time.Millisecond):
			}
		}
		if _, err = s.Write(ctx, key, data, IfAbsent()); err == nil {
			return nil
		}
		if errors.Is(err, ErrPrecondition) {
			obj, rerr := s.Read(ctx, key)
			switch {
			case rerr != nil:
				return rerr
			case bytes.Equal(obj.Data, data):
				return nil
			}
			return ErrPrecondition
		}
	}
	return err
}
