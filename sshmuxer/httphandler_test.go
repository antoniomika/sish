package sshmuxer

import (
	"net"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/antoniomika/sish/utils"
	"github.com/antoniomika/syncmap"
	"github.com/vulcand/oxy/v2/roundrobin"
	"golang.org/x/crypto/ssh"
)

func newTestHTTPHolder(t *testing.T, raw string) *utils.HTTPHolder {
	t.Helper()

	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}

	lb, err := roundrobin.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	return &utils.HTTPHolder{HTTPUrl: u, SSHConnections: syncmap.New[string, *utils.SSHConnection](), Balancer: lb}
}

func newTestListenerHolder(t *testing.T) *utils.ListenerHolder {
	t.Helper()

	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "l.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })

	return &utils.ListenerHolder{Listener: l}
}

func TestRegisterHTTPBackend(t *testing.T) {
	state := utils.NewState()
	bound := newTestHTTPHolder(t, "http://app.example.com")
	state.HTTPListeners.Store(bound.HTTPUrl.String(), bound)

	// A new holder for a host that was bound meanwhile.
	if _, _, err := registerHTTPBackend(state, newTestHTTPHolder(t, "http://app.example.com"), true, newTestListenerHolder(t), &utils.SSHConnection{}); err == nil {
		t.Error("a second holder was registered for a bound host")
	}

	// Joining a holder that was removed meanwhile.
	removed := newTestHTTPHolder(t, "http://gone.example.com")
	if _, _, err := registerHTTPBackend(state, removed, false, newTestListenerHolder(t), &utils.SSHConnection{}); err == nil {
		t.Error("a backend joined a removed holder")
	}

	if _, _, err := registerHTTPBackend(state, bound, false, newTestListenerHolder(t), &utils.SSHConnection{}); err != nil {
		t.Fatal(err)
	}
	if len(bound.Balancer.Servers()) != 1 {
		t.Error("the backend wasn't added to the balancer")
	}

	fresh := newTestHTTPHolder(t, "http://new.example.com")
	if _, _, err := registerHTTPBackend(state, fresh, true, newTestListenerHolder(t), &utils.SSHConnection{}); err != nil {
		t.Fatal(err)
	}
	if registered, _ := state.HTTPListeners.Load(fresh.HTTPUrl.String()); registered != fresh {
		t.Error("the new holder wasn't registered")
	}
}

// testSSHConn is the part of an SSH connection that its logger reads.
type testSSHConn struct {
	ssh.Conn
}

func (testSSHConn) User() string         { return "tester" }
func (testSSHConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

// With force-requested-subdomains, a free subdomain is bound along with its
// credentials and path, and an unavailable one fails instead of being replaced.
func TestHandleHTTPListenerForcedSubdomain(t *testing.T) {
	for _, c := range []struct {
		requested string
		bound     string
		want      string
	}{
		{requested: "test", want: "http://:@test.localhost"},
		{requested: "foo:bar@test", want: "http://foo:bar@test.localhost"},
		{requested: "test/path", want: "http://:@test.localhost/path"},
		{requested: "foo:bar@test/path", want: "http://foo:bar@test.localhost/path"},
		{requested: "foo:bar@test", bound: "http://other.localhost", want: "http://foo:bar@test.localhost"},
		{requested: "test", bound: "http://test.localhost"},
		{requested: "foo:bar@test", bound: "http://test.localhost"},
		{requested: "test/path", bound: "http://test.localhost"},
		{requested: "foo:bar@*.test"},
		{requested: "foo:bar@te st"},
	} {
		state := utils.NewState()
		if c.bound != "" {
			state.HTTPListeners.Store(c.bound, newTestHTTPHolder(t, c.bound))
		}

		sshConn := &utils.SSHConnection{
			SSHConn:  &ssh.ServerConn{Conn: testSSHConn{}},
			Messages: make(chan string, 10),
			Close:    make(chan bool),
		}

		pH, _, _, err := handleHTTPListener(&channelForwardMsg{Addr: c.requested, Rport: 80}, "80", "", newTestListenerHolder(t), state, sshConn, "http")
		if c.want == "" {
			if err == nil {
				t.Errorf("%q with %q bound was given %s", c.requested, c.bound, pH.HTTPUrl)
			}
			continue
		}

		if err != nil {
			t.Errorf("%q with %q bound was refused: %v", c.requested, c.bound, err)
		} else if got := pH.HTTPUrl.String(); got != c.want {
			t.Errorf("%q was bound as %s, want %s", c.requested, got, c.want)
		}
	}
}
