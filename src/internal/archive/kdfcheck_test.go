package archive

import (
	"errors"
	"os"
	"testing"

	"github.com/philmalin/eictar/src/internal/crypt"
)

// TestChangePassphraseRefusesKDFBeforeAnyPrompt: a new KDF setting that is
// not usable with the archive's own values, or that this machine cannot
// afford, is a *KDFError. It is found before the old passphrase is asked,
// and the archive does not change.
func TestChangePassphraseRefusesKDFBeforeAnyPrompt(t *testing.T) {
	path := mkArchive(t, mutTree(t), true, "t")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	saved := kdfMemory
	t.Cleanup(func() { kdfMemory = saved })
	// The archive's own 8 MiB fits. Four times as much does not.
	kdfMemory = func() int64 { return int64(testKDF.Memory) << 12 }

	for _, tc := range []struct {
		name   string
		params crypt.KDFParams
	}{
		{"memory too small for the threads of the archive", crypt.KDFParams{Memory: 4}},
		{"memory this machine cannot afford", crypt.KDFParams{Memory: testKDF.Memory * 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asked := 0
			ask := func() ([]byte, error) { asked++; return []byte("correct horse"), nil }
			_, err := CompactArchive(CompactConfig{
				Archive: path,
				Open:    OpenOptions{Passphrase: ask},
				Rewrap:  &RewrapConfig{Passphrase: ask, Params: tc.params},
			})
			var kdf *KDFError
			if !errors.As(err, &kdf) || asked != 0 {
				t.Errorf("CompactArchive = %v after %d questions; want a *KDFError and no question", err, asked)
			}
		})
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Error("the archive changed")
	}
}

// TestCheckKDFUnaffordable: the memory check of a new key is a *KDFError.
func TestCheckKDFUnaffordable(t *testing.T) {
	saved := kdfMemory
	t.Cleanup(func() { kdfMemory = saved })
	kdfMemory = func() int64 { return int64(testKDF.Memory) << 10 }
	var kdf *KDFError
	if err := CheckKDF(testKDF); !errors.As(err, &kdf) {
		t.Errorf("CheckKDF = %v, want a *KDFError", err)
	}
}
