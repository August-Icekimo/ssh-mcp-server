package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/pbkdf2"
)

const (
	saltSize   = 16
	keySize    = 32 // AES-256
	iterations = 100000
)

type KeyData struct {
	Name    string `json:"name"`
	PEMData []byte `json:"pem_data"`
}

type Keystore struct {
	Keys map[string][]byte
}

type encryptedFile struct {
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

func New() *Keystore {
	return &Keystore{
		Keys: make(map[string][]byte),
	}
}

func deriveKey(passphrase string, salt []byte) []byte {
	return pbkdf2.Key([]byte(passphrase), salt, iterations, keySize, sha256.New)
}

func (ks *Keystore) Load(path string, passphrase string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	var ef encryptedFile
	if err := json.Unmarshal(data, &ef); err != nil {
		return fmt.Errorf("failed to unmarshal keystore: %w", err)
	}

	key := deriveKey(passphrase, ef.Salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	plaintext, err := aesgcm.Open(nil, ef.Nonce, ef.Ciphertext, nil)
	if err != nil {
		return errors.New("invalid passphrase or corrupted keystore")
	}

	var keys []KeyData
	if err := json.Unmarshal(plaintext, &keys); err != nil {
		return fmt.Errorf("failed to unmarshal decrypted keys: %w", err)
	}

	ks.Keys = make(map[string][]byte)
	for _, k := range keys {
		ks.Keys[k.Name] = k.PEMData
	}

	return nil
}

func (ks *Keystore) Save(path string, passphrase string) error {
	var keys []KeyData
	for name, data := range ks.Keys {
		keys = append(keys, KeyData{Name: name, PEMData: data})
	}

	plaintext, err := json.Marshal(keys)
	if err != nil {
		return err
	}

	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}

	key := deriveKey(passphrase, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	ciphertext := aesgcm.Seal(nil, nonce, plaintext, nil)

	ef := encryptedFile{
		Salt:       salt,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}

	data, err := json.Marshal(ef)
	if err != nil {
		return err
	}

	return os.WriteFile(path, data, 0600)
}

func (ks *Keystore) AddKey(name string, pemData []byte) {
	ks.Keys[name] = pemData
}

func (ks *Keystore) GetKey(name string) ([]byte, bool) {
	data, ok := ks.Keys[name]
	return data, ok
}

func (ks *Keystore) ListKeys() []string {
	names := make([]string, 0, len(ks.Keys))
	for name := range ks.Keys {
		names = append(names, name)
	}
	return names
}
