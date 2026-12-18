package sshmuxer

import (
	"crypto/rand"
	"crypto/rsa"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/antoniomika/sish/utils"
	"golang.org/x/crypto/ssh"
)

type blobList struct {
	Blob []byte
	Rest []byte `ssh:"rest"`
}

func splitBlobs(t *testing.T, data []byte) [][]byte {
	t.Helper()

	var blobs [][]byte
	for len(data) > 0 {
		var next blobList
		if err := ssh.Unmarshal(data, &next); err != nil {
			t.Fatal(err)
		}
		blobs = append(blobs, next.Blob)
		data = next.Rest
	}
	return blobs
}

func joinBlobs(blobs ...[]byte) []byte {
	var data []byte
	for _, b := range blobs {
		data = append(data, ssh.Marshal(blobList{Blob: b})...)
	}
	return data
}

// connectHostKeys returns a connection to a server using sshConfig and the host
// keys the server announced on it.
func connectHostKeys(t *testing.T, sshConfig *utils.SSHConfig, hostKeyAlgorithm string) (ssh.Conn, [][]byte) {
	t.Helper()

	listener, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	go func() {
		if conn, err := listener.Accept(); err == nil {
			handleConn(conn, utils.NewState(), sshConfig)
		}
	}()

	netConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netConn.Close() })

	conn, chans, reqs, err := ssh.NewClientConn(netConn, "", &ssh.ClientConfig{
		User:              "tester",
		HostKeyAlgorithms: []string{hostKeyAlgorithm},
		HostKeyCallback:   ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for nc := range chans {
			_ = nc.Reject(ssh.Prohibited, "no channels")
		}
	}()

	select {
	case req := <-reqs:
		if req == nil || req.Type != "hostkeys-00@openssh.com" || req.WantReply {
			t.Fatalf("first request = %+v", req)
		}
		go ssh.DiscardRequests(reqs)
		return conn, splitBlobs(t, req.Payload)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the host keys")
		return nil, nil
	}
}

func proveHostKeys(t *testing.T, conn ssh.Conn, keys ...[]byte) (bool, [][]byte) {
	t.Helper()

	ok, payload, err := conn.SendRequest(utils.HostKeysProveRequest, true, joinBlobs(keys...))
	if err != nil {
		t.Fatal(err)
	}
	return ok, splitBlobs(t, payload)
}

// TestHostKeysAnnouncedAndProved verifies a client learns every host key, gets
// a valid proof for each, and is refused anything else. RSA proofs must not
// fall back to SHA-1.
func TestHostKeysAnnouncedAndProved(t *testing.T) {
	logBuf := captureLog(t)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}

	sshConfig := utils.GetSSHConfig()
	sshConfig.AddHostKey(rsaSigner)

	for algo, rsaFormat := range map[string]string{
		ssh.KeyAlgoED25519:        ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoMLDSA44Ed25519: ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSASHA512:      ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSASHA256:      ssh.KeyAlgoRSASHA256,
	} {
		t.Run(algo, func(t *testing.T) {
			conn, announced := connectHostKeys(t, sshConfig, algo)

			ok, sigs := proveHostKeys(t, conn, announced...)
			if !ok || len(announced) != 3 || len(sigs) != 3 {
				t.Fatalf("proof = %v with %d signatures for %d keys", ok, len(sigs), len(announced))
			}

			for i, blob := range announced {
				key, err := ssh.ParsePublicKey(blob)
				if err != nil {
					t.Fatal(err)
				}

				var sig ssh.Signature
				if err := ssh.Unmarshal(sigs[i], &sig); err != nil {
					t.Fatal(err)
				}
				if err := key.Verify(joinBlobs([]byte(utils.HostKeysProveRequest), conn.SessionID(), blob), &sig); err != nil {
					t.Errorf("%s proof: %v", key.Type(), err)
				}
				if key.Type() == ssh.KeyAlgoRSA && sig.Format != rsaFormat {
					t.Errorf("RSA proof signed with %s, want %s", sig.Format, rsaFormat)
				}
			}

			unknownKey, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			unknown, err := ssh.NewPublicKey(&unknownKey.PublicKey)
			if err != nil {
				t.Fatal(err)
			}

			for name, keys := range map[string][][]byte{
				"none":     nil,
				"unknown":  {announced[0], unknown.Marshal()},
				"too many": {announced[0], announced[0], announced[0], announced[0]},
			} {
				if ok, sigs := proveHostKeys(t, conn, keys...); ok || len(sigs) > 0 {
					t.Errorf("%s: proof = %v with %d signatures", name, ok, len(sigs))
				}
			}

			if want := "kex=" + ssh.KeyExchangeMLKEM768X25519 + " hostKey=" + algo; !strings.Contains(logBuf.String(), want) {
				t.Errorf("log is missing %q", want)
			}
		})
	}
}
