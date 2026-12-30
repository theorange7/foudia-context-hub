package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"strings"

	"github.com/theorange7/foudia-context-hub/internal/storage"
)

// A store's cursor can be the key of a file the caller may not read, and a
// store can take any key as a cursor. So the hub hands out its own: the
// store's cursor, encrypted, and good only for the listing it came from. The
// key lives in memory, so a cursor does not outlast a restart.

// cursorBlock is the step a cursor's length grows in, so that it does not
// give the length of the key inside.
const cursorBlock = 128

func newCursorCipher() (cipher.AEAD, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// cursorScope is what a cursor is bound to. None of the three parts can
// hold a zero byte.
func cursorScope(credentialID, space, prefix string) []byte {
	return []byte(credentialID + "\x00" + space + "\x00" + prefix)
}

// sealCursor wraps a store's cursor. An empty one marks the last page and
// stays empty.
func (h *Hub) sealCursor(next string, scope []byte) string {
	if next == "" {
		return ""
	}
	pad := strings.Repeat("\x00", cursorBlock-len(next)%cursorBlock)
	return base64.RawURLEncoding.EncodeToString(h.cursors.Seal(nil, nil, []byte(next+pad), scope))
}

// openCursor returns the store's cursor inside one that sealCursor made for
// the same scope.
func (h *Hub) openCursor(cursor string, scope []byte) (string, error) {
	if cursor == "" {
		return "", nil
	}
	sealed, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", storage.ErrCursor
	}
	next, err := h.cursors.Open(nil, nil, sealed, scope)
	if err != nil {
		return "", storage.ErrCursor
	}
	return strings.TrimRight(string(next), "\x00"), nil
}
