package keystore

import (
	"os"
	"testing"
)

func TestKeystore(t *testing.T) {
	ks := New()
	ks.AddKey("test-key", []byte("fake-pem-data"))

	tmpFile := "test_keystore.enc"
	defer os.Remove(tmpFile)

	passphrase := "secret-passphrase"

	// Test Saving
	err := ks.Save(tmpFile, passphrase)
	if err != nil {
		t.Fatalf("Failed to save keystore: %v", err)
	}

	// Test Loading
	ks2 := New()
	err = ks2.Load(tmpFile, passphrase)
	if err != nil {
		t.Fatalf("Failed to load keystore: %v", err)
	}

	data, ok := ks2.GetKey("test-key")
	if !ok {
		t.Fatal("Key not found in loaded keystore")
	}

	if string(data) != "fake-pem-data" {
		t.Errorf("Expected fake-pem-data, got %s", string(data))
	}

	// Test Invalid Passphrase
	ks3 := New()
	err = ks3.Load(tmpFile, "wrong-passphrase")
	if err == nil {
		t.Fatal("Expected error with wrong passphrase, but got none")
	}
}
