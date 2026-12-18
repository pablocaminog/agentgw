package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"errors"
)

type VaultStore interface {
	Put(context.Context, string, string, []byte) error
	Get(context.Context, string, string) ([]byte, error)
}

// Vault encrypts every value with its own data key. Both the wrapped key and
// the value are bound to their owner and server to prevent row substitution.
type Vault struct {
	db     *sql.DB
	master cipher.AEAD
}

func NewVault(db *sql.DB, key []byte) (*Vault, error) {
	if len(key) != 32 {
		return nil, errors.New("vault requires a 32-byte master key")
	}
	master, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return &Vault{db, master}, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func rowID(subject, server string) []byte {
	id := binary.BigEndian.AppendUint64(nil, uint64(len(subject)))
	id = append(id, subject...)
	return append(id, server...)
}

func (v *Vault) Put(ctx context.Context, subject, server string, secret []byte) error {
	var key [32]byte
	rand.Read(key[:])
	defer clear(key[:])
	dek, err := gcm(key[:])
	if err != nil {
		return err
	}
	id := rowID(subject, server)
	_, err = v.db.ExecContext(ctx, `INSERT INTO vault_secrets(subject,server_id,wrapped_key,ciphertext) VALUES (?,?,?,?)
 ON CONFLICT(subject,server_id) DO UPDATE SET wrapped_key=excluded.wrapped_key,ciphertext=excluded.ciphertext`, subject, server, v.master.Seal(nil, nil, key[:], id), dek.Seal(nil, nil, secret, id))
	return err
}

func (v *Vault) Get(ctx context.Context, subject, server string) ([]byte, error) {
	var wrapped, encrypted []byte
	if err := v.db.QueryRowContext(ctx, `SELECT wrapped_key,ciphertext FROM vault_secrets WHERE subject=? AND server_id=?`, subject, server).Scan(&wrapped, &encrypted); err != nil {
		return nil, err
	}
	id := rowID(subject, server)
	key, err := v.master.Open(nil, nil, wrapped, id)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	dek, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return dek.Open(nil, nil, encrypted, id)
}
