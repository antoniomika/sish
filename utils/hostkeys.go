package utils

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/spf13/viper"
	"golang.org/x/crypto/ssh"
)

const (
	// HostKeysProveRequest is the request a client sends to have the server
	// prove it holds the host keys it announced.
	HostKeysProveRequest = "hostkeys-prove-00@openssh.com"

	hostKeysRequest = "hostkeys-00@openssh.com"

	// compositeKeyFile is the name of the generated post-quantum host key.
	compositeKeyFile = "ssh_key_mldsa44"
)

// SSHConfig is the SSH server config along with its host keys, which
// ssh.ServerConfig doesn't expose.
type SSHConfig struct {
	*ssh.ServerConfig
	HostKeys HostKeys
}

// AddHostKey adds a host key, replacing one of the same type.
func (c *SSHConfig) AddHostKey(key ssh.Signer) {
	c.ServerConfig.AddHostKey(key)

	c.HostKeys = slices.DeleteFunc(c.HostKeys, func(k ssh.Signer) bool {
		return k.PublicKey().Type() == key.PublicKey().Type()
	})
	c.HostKeys = append(c.HostKeys, key)
}

// HostKeys are the host keys a server announces to its clients.
type HostKeys []ssh.Signer

type hostKeyBlob struct {
	Blob []byte
	Rest []byte `ssh:"rest"`
}

// Announce sends every host key to the client, so it can learn a new one before
// an older one is retired.
func (h HostKeys) Announce(conn *ssh.ServerConn) error {
	var payload []byte
	for _, k := range h {
		payload = append(payload, ssh.Marshal(hostKeyBlob{Blob: k.PublicKey().Marshal()})...)
	}

	_, _, err := conn.SendRequest(hostKeysRequest, false, payload)
	return err
}

// Prove signs the session with each host key named in the payload of a
// HostKeysProveRequest and returns the payload of the reply.
func (h HostKeys) Prove(conn *ssh.ServerConn, payload []byte) ([]byte, error) {
	if len(payload) == 0 {
		return nil, errors.New("no host keys requested")
	}

	var reply []byte
	for n := 0; len(payload) > 0; n++ {
		if n == len(h) {
			return nil, errors.New("too many host keys requested")
		}

		var next hostKeyBlob
		if err := ssh.Unmarshal(payload, &next); err != nil {
			return nil, err
		}
		payload = next.Rest

		i := slices.IndexFunc(h, func(k ssh.Signer) bool {
			return bytes.Equal(k.PublicKey().Marshal(), next.Blob)
		})
		if i == -1 {
			return nil, errors.New("unknown host key requested")
		}

		sig, err := signHostKeyProof(h[i], conn)
		if err != nil {
			return nil, err
		}
		reply = append(reply, ssh.Marshal(hostKeyBlob{Blob: ssh.Marshal(sig)})...)
	}

	return reply, nil
}

func signHostKeyProof(key ssh.Signer, conn *ssh.ServerConn) (*ssh.Signature, error) {
	data := ssh.Marshal(struct {
		Request   string
		SessionID []byte
		HostKey   []byte
	}{HostKeysProveRequest, conn.SessionID(), key.PublicKey().Marshal()})

	// Sign uses SHA-1 for RSA keys. OpenSSH expects the algorithm from the key
	// exchange if that was RSA.
	if signer, ok := key.(ssh.AlgorithmSigner); ok && key.PublicKey().Type() == ssh.KeyAlgoRSA {
		algo := NegotiatedAlgorithms(conn).HostKey
		if algo != ssh.KeyAlgoRSASHA256 {
			algo = ssh.KeyAlgoRSASHA512
		}

		return signer.SignWithAlgorithm(rand.Reader, data, algo)
	}

	return key.Sign(rand.Reader, data)
}

// NegotiatedAlgorithms returns the algorithms negotiated for a connection.
func NegotiatedAlgorithms(conn *ssh.ServerConn) ssh.NegotiatedAlgorithms {
	if c, ok := conn.Conn.(ssh.AlgorithmsConnMetadata); ok {
		return c.Algorithms()
	}

	return ssh.NegotiatedAlgorithms{}
}

// addCompositeHostKey generates a post-quantum host key if none was loaded. A
// key that can't be saved isn't used, since clients would see a different one
// after every restart.
func addCompositeHostKey(config *SSHConfig) {
	if slices.ContainsFunc(config.HostKeys, func(k ssh.Signer) bool {
		return k.PublicKey().Type() == ssh.KeyAlgoMLDSA44Ed25519
	}) {
		return
	}

	path := filepath.Join(viper.GetString("private-keys-directory"), compositeKeyFile)

	key, err := createCompositeKey(path, viper.GetString("private-key-passphrase"))
	if err != nil {
		slog.Warn(
			"unable to create post-quantum host key, continuing without one",
			"path", path,
			"err", err,
		)
		return
	}

	slog.Info(
		"generated post-quantum host key",
		"path", path,
		"type", key.PublicKey().Type(),
	)

	config.AddHostKey(key)
}

func createCompositeKey(path string, passphrase string) (ssh.Signer, error) {
	key, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		return nil, err
	}

	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}

	pemData, err := marshalPrivateKey(key, passphrase)
	if err != nil {
		return nil, err
	}

	// An existing file is a key that failed to load, so leave it alone.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}

	_, err = f.Write(pemData)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, errors.Join(err, os.Remove(path))
	}

	return signer, nil
}

// marshalPrivateKey encodes a key so that OpenSSH can load it, encrypted if
// there is a passphrase.
func marshalPrivateKey(key crypto.PrivateKey, passphrase string) ([]byte, error) {
	var (
		block *pem.Block
		err   error
	)

	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(key, "")
	}
	if err != nil {
		return nil, err
	}

	return pem.EncodeToMemory(block), nil
}
