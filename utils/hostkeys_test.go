package utils

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/spf13/viper"
	"golang.org/x/crypto/ssh"
)

func setHostKeyOptions(t *testing.T, dir string, passphrase string) {
	t.Helper()

	for key, value := range map[string]string{
		"private-keys-directory": dir,
		"private-key-passphrase": passphrase,
	} {
		old := viper.Get(key)
		viper.Set(key, value)
		t.Cleanup(func() { viper.Set(key, old) })
	}
}

func hostKeyTypes(keys HostKeys) []string {
	types := []string{}
	for _, k := range keys {
		types = append(types, k.PublicKey().Type())
	}
	slices.Sort(types)
	return types
}

func samePublicKey(a ssh.Signer, b ssh.Signer) bool {
	return bytes.Equal(a.PublicKey().Marshal(), b.PublicKey().Marshal())
}

func TestHostKeysPersist(t *testing.T) {
	both := []string{ssh.KeyAlgoED25519, ssh.KeyAlgoMLDSA44Ed25519}

	for name, passphrase := range map[string]string{"plain": "", "encrypted": "secret"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			setHostKeyOptions(t, dir, passphrase)

			first := GetSSHConfig().HostKeys
			if types := hostKeyTypes(first); !slices.Equal(types, both) {
				t.Fatalf("host keys = %q, want %q", types, both)
			}

			for _, file := range []string{"ssh_key", compositeKeyFile} {
				data, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil {
					t.Fatal(err)
				}
				_, err = ssh.ParsePrivateKey(data)
				if _, encrypted := err.(*ssh.PassphraseMissingError); encrypted != (passphrase != "") {
					t.Errorf("%s: encrypted = %v, err = %v", file, encrypted, err)
				}
			}

			if second := GetSSHConfig().HostKeys; !slices.EqualFunc(first, second, samePublicKey) {
				t.Error("host keys changed after a restart")
			}
		})
	}
}

// TestCompositeHostKeyAddedToExistingInstall verifies an install that already
// has a host key keeps it and gains a post-quantum one.
func TestCompositeHostKeyAddedToExistingInstall(t *testing.T) {
	setHostKeyOptions(t, t.TempDir(), "")

	existing, err := ssh.ParsePrivateKey(generatePrivateKey(""))
	if err != nil {
		t.Fatal(err)
	}

	keys := GetSSHConfig().HostKeys
	if len(keys) != 2 || !samePublicKey(keys[0], existing) {
		t.Fatalf("host keys = %q, want the existing key and a new one", hostKeyTypes(keys))
	}
}

func TestCompositeHostKeyNotUsedUnlessSaved(t *testing.T) {
	t.Run("missing directory", func(t *testing.T) {
		setHostKeyOptions(t, filepath.Join(t.TempDir(), "missing"), "")

		if types := hostKeyTypes(GetSSHConfig().HostKeys); !slices.Equal(types, []string{ssh.KeyAlgoED25519}) {
			t.Errorf("host keys = %q", types)
		}
	})

	t.Run("existing key with another passphrase", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, compositeKeyFile)
		setHostKeyOptions(t, dir, "wrong")

		if _, err := createCompositeKey(path, "secret"); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		if types := hostKeyTypes(GetSSHConfig().HostKeys); !slices.Equal(types, []string{ssh.KeyAlgoED25519}) {
			t.Errorf("host keys = %q", types)
		}

		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Error("existing key was overwritten")
		}
	})
}

func TestKeyExchanges(t *testing.T) {
	setHostKeyOptions(t, t.TempDir(), "")

	kexs := GetSSHConfig().KeyExchanges
	if len(kexs) == 0 || kexs[0] != ssh.KeyExchangeMLKEM768X25519 {
		t.Errorf("key exchanges = %q, want ML-KEM first", kexs)
	}
	if !slices.Contains(kexs, ssh.KeyExchangeCurve25519) || slices.Contains(kexs, ssh.InsecureKeyExchangeDH14SHA1) {
		t.Errorf("key exchanges = %q", kexs)
	}
}
