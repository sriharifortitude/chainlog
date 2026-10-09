package chainlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"
)

const checkpointDomain = "chainlog/v1\x00checkpoint\x00"

// PrivateKey is the signing key file. Keep it away from whatever writes the log:
// a writer that can sign can sign a rewritten history.
type PrivateKey struct {
	Version int    `json:"version"`
	KeyID   string `json:"key_id"`
	// Seed is the base64 Ed25519 seed.
	Seed string `json:"seed"`
}

// PublicKey is the verifying key file, safe to publish.
type PublicKey struct {
	Version int    `json:"version"`
	KeyID   string `json:"key_id"`
	// Public is the base64 Ed25519 public key.
	Public string `json:"public"`
}

// Checkpoint is a signed statement that, at Time, the log's newest entry was
// number Seq with hash Hash.
type Checkpoint struct {
	Version int    `json:"version"`
	Seq     uint64 `json:"seq"`
	Hash    string `json:"hash"`
	Time    string `json:"time"`
	KeyID   string `json:"key_id"`
	// Sig is the base64 Ed25519 signature.
	Sig string `json:"sig"`
}

// KeyID names a public key: the first eight bytes of its SHA-256, in hex.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// GenerateKey makes a key pair from the given source of randomness (crypto/rand.Reader in production).
func GenerateKey(random io.Reader) (PrivateKey, PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(random)
	if err != nil {
		return PrivateKey{}, PublicKey{}, err
	}
	id := KeyID(pub)
	return PrivateKey{Version: 1, KeyID: id, Seed: base64.StdEncoding.EncodeToString(priv.Seed())},
		PublicKey{Version: 1, KeyID: id, Public: base64.StdEncoding.EncodeToString(pub)}, nil
}

func (k PrivateKey) signer() (ed25519.PrivateKey, error) {
	if k.Version != 1 {
		return nil, fmt.Errorf("unsupported key file version %d", k.Version)
	}
	seed, err := base64.StdEncoding.DecodeString(k.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("the key file's seed is not a base64 Ed25519 seed")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if got := KeyID(priv.Public().(ed25519.PublicKey)); got != k.KeyID {
		return nil, fmt.Errorf("the key file says it is %s but its seed is %s", k.KeyID, got)
	}
	return priv, nil
}

// Verifier returns the public key, checking its stated ID against its bytes.
func (k PublicKey) Verifier() (ed25519.PublicKey, error) {
	if k.Version != 1 {
		return nil, fmt.Errorf("unsupported key file version %d", k.Version)
	}
	pub, err := base64.StdEncoding.DecodeString(k.Public)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("the key file's public key is not a base64 Ed25519 key")
	}
	if got := KeyID(pub); got != k.KeyID {
		return nil, fmt.Errorf("the key file says it is %s but its key is %s", k.KeyID, got)
	}
	return pub, nil
}

func checkpointMessage(seq uint64, hash [HashSize]byte, ts, keyID string) []byte {
	var b bytes.Buffer
	b.WriteString(checkpointDomain)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], seq)
	b.Write(n[:])
	b.Write(hash[:])
	writeField(&b, ts)
	writeField(&b, keyID)
	return b.Bytes()
}

// Sign makes a checkpoint for an entry.
func (k PrivateKey) Sign(e Entry, at time.Time) (Checkpoint, error) {
	priv, err := k.signer()
	if err != nil {
		return Checkpoint{}, err
	}
	hash, err := HashBytes(e.Hash)
	if err != nil {
		return Checkpoint{}, err
	}
	ts := at.UTC().Format(time.RFC3339Nano)
	sig := ed25519.Sign(priv, checkpointMessage(e.Seq, hash, ts, k.KeyID))
	return Checkpoint{Version: 1, Seq: e.Seq, Hash: e.Hash, Time: ts, KeyID: k.KeyID, Sig: base64.StdEncoding.EncodeToString(sig)}, nil
}

// Verify checks the signature against pub. It does not look at any log.
func (c Checkpoint) Verify(pub ed25519.PublicKey) error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported checkpoint version %d", c.Version)
	}
	if c.KeyID != KeyID(pub) {
		return fmt.Errorf("the checkpoint was signed by key %s, not %s", c.KeyID, KeyID(pub))
	}
	hash, err := HashBytes(c.Hash)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(c.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("the checkpoint's signature is malformed")
	}
	if !ed25519.Verify(pub, checkpointMessage(c.Seq, hash, c.Time, c.KeyID), sig) {
		return errors.New("the checkpoint's signature does not verify")
	}
	return nil
}

// WriteJSON writes v to path as indented JSON, refusing to replace an existing
// file: overwriting a key or a checkpoint by accident is not a recoverable mistake.
func WriteJSON(path string, v any, perm fs.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists; remove it first if you mean to replace it", path)
		}
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// ReadJSON reads a small JSON file strictly: unknown fields are an error.
func ReadJSON(path string, v any) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Size() > 64*1024 {
		return fmt.Errorf("%s is %d bytes; a key or checkpoint file is far smaller", path, info.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if dec.More() {
		return fmt.Errorf("%s: data after the JSON object", path)
	}
	return nil
}
