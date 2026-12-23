package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"reflect"
	"sync"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// authRecord collects what the server side saw, so the test goroutine can
// check it after the session is done.
type authRecord struct {
	mu   sync.Mutex
	seen map[string]interface{}
}

func newAuthRecord() *authRecord {
	return &authRecord{seen: make(map[string]interface{})}
}

func (r *authRecord) set(name string, v interface{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen[name] = v
}

func (r *authRecord) get(name string) interface{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen[name]
}

func copyMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// recordSession stores the session's user, permissions and key.
func recordSession(r *authRecord) Handler {
	return func(s Session) {
		perms := s.Permissions()
		r.set("session.user", s.User())
		r.set("session.ext", copyMap(perms.Extensions))
		r.set("session.crit", copyMap(perms.CriticalOptions))
		r.set("session.key", s.PublicKey())
	}
}

func newTestSigner(t *testing.T) gossh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// unprovenSigner offers a key the server accepts when queried, then sends a
// signature whose format doesn't match the key. The server refuses that
// attempt without closing the connection, so the client never proves it
// owns the key and moves on to its next method.
type unprovenSigner struct {
	gossh.Signer
}

func (u unprovenSigner) Sign(rand io.Reader, data []byte) (*gossh.Signature, error) {
	sig, err := u.Signer.Sign(rand, data)
	if err != nil {
		return nil, err
	}
	sig.Format = gossh.KeyAlgoRSASHA256
	return sig, nil
}

func runAuthSession(t *testing.T, srv *Server, user string, auth ...gossh.AuthMethod) {
	t.Helper()
	session, _, cleanup := newTestSession(t, srv, &gossh.ClientConfig{
		User: user,
		Auth: auth,
	})
	defer cleanup()
	if err := session.Run(""); err != nil {
		t.Fatal(err)
	}
}

func wantExt(t *testing.T, r *authRecord, name string, want map[string]string) {
	t.Helper()
	got, _ := r.get(name).(map[string]string)
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %#v; want %#v", name, got, want)
	}
}

type mockConnMetadata struct {
	user string
}

func (m mockConnMetadata) User() string          { return m.user }
func (m mockConnMetadata) SessionID() []byte     { return []byte("session") }
func (m mockConnMetadata) ClientVersion() []byte { return []byte("SSH-2.0-client") }
func (m mockConnMetadata) ServerVersion() []byte { return []byte("SSH-2.0-server") }
func (m mockConnMetadata) RemoteAddr() net.Addr  { return &net.TCPAddr{} }
func (m mockConnMetadata) LocalAddr() net.Addr   { return &net.TCPAddr{} }

// The x/crypto client sends one username per connection, so this calls the
// server callbacks directly with a different username on each attempt.
func TestAuthUserPerAttempt(t *testing.T) {
	t.Parallel()
	var seen []string
	signer := newTestSigner(t)
	srv := &Server{
		PasswordHandler: func(ctx Context, password string) bool {
			seen = append(seen, "password:"+ctx.User())
			return false
		},
		PublicKeyHandler: func(ctx Context, key PublicKey) bool {
			seen = append(seen, "publickey:"+ctx.User())
			return false
		},
		KeyboardInteractiveHandler: func(ctx Context, challenger gossh.KeyboardInteractiveChallenge) bool {
			seen = append(seen, "keyboard:"+ctx.User())
			return true
		},
	}
	ctx, cancel := newContext(srv)
	defer cancel()
	config := srv.config(ctx)

	if _, err := config.PasswordCallback(mockConnMetadata{user: "alice"}, []byte("x")); err == nil {
		t.Fatal("password attempt should be refused")
	}
	if _, err := config.PublicKeyCallback(mockConnMetadata{user: "bob"}, signer.PublicKey()); err == nil {
		t.Fatal("public key attempt should be refused")
	}
	if _, err := config.KeyboardInteractiveCallback(mockConnMetadata{user: "carol"}, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"password:alice", "publickey:bob", "keyboard:carol"}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("handlers saw %v; want %v", seen, want)
	}
	if got := ctx.User(); got != "carol" {
		t.Fatalf("ctx.User() = %q; want %q", got, "carol")
	}
}

func TestAuthPermissionsDoNotLeak(t *testing.T) {
	t.Parallel()
	refuseKey := func(ctx Context, key PublicKey) bool {
		ctx.Permissions().Extensions = map[string]string{"refused": "1"}
		ctx.Permissions().CriticalOptions = map[string]string{"refused": "1"}
		return false
	}
	t.Run("password", func(t *testing.T) {
		t.Parallel()
		r := newAuthRecord()
		srv := &Server{
			Handler:          recordSession(r),
			PublicKeyHandler: refuseKey,
			PasswordHandler: func(ctx Context, password string) bool {
				r.set("attempt.ext", copyMap(ctx.Permissions().Extensions))
				r.set("attempt.crit", copyMap(ctx.Permissions().CriticalOptions))
				return true
			},
		}
		runAuthSession(t, srv, "user", gossh.PublicKeys(newTestSigner(t)), gossh.Password("pass"))
		wantExt(t, r, "attempt.ext", nil)
		wantExt(t, r, "attempt.crit", nil)
		wantExt(t, r, "session.ext", nil)
		wantExt(t, r, "session.crit", nil)
	})
	t.Run("keyboard-interactive", func(t *testing.T) {
		t.Parallel()
		r := newAuthRecord()
		srv := &Server{
			Handler:          recordSession(r),
			PublicKeyHandler: refuseKey,
			KeyboardInteractiveHandler: func(ctx Context, challenger gossh.KeyboardInteractiveChallenge) bool {
				r.set("attempt.ext", copyMap(ctx.Permissions().Extensions))
				r.set("attempt.crit", copyMap(ctx.Permissions().CriticalOptions))
				return true
			},
		}
		runAuthSession(t, srv, "user", gossh.PublicKeys(newTestSigner(t)),
			gossh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) { return nil, nil }))
		wantExt(t, r, "attempt.ext", nil)
		wantExt(t, r, "attempt.crit", nil)
		wantExt(t, r, "session.ext", nil)
		wantExt(t, r, "session.crit", nil)
	})
}

func TestAuthSessionPermissions(t *testing.T) {
	t.Parallel()
	good := map[string]string{"good": "1"}
	setRefused := func(ctx Context) {
		ctx.Permissions().Extensions = map[string]string{"refused": "1"}
		ctx.Permissions().CriticalOptions = map[string]string{"refused": "1"}
	}
	// Add to the maps the attempt starts with, so anything left over from
	// a refused attempt shows up in the session.
	setGood := func(ctx Context) {
		perms := ctx.Permissions()
		if perms.Extensions == nil {
			perms.Extensions = map[string]string{}
		}
		if perms.CriticalOptions == nil {
			perms.CriticalOptions = map[string]string{}
		}
		perms.Extensions["good"] = "1"
		perms.CriticalOptions["good"] = "1"
	}
	signer := newTestSigner(t)

	t.Run("password", func(t *testing.T) {
		t.Parallel()
		r := newAuthRecord()
		srv := &Server{
			Handler: recordSession(r),
			PublicKeyHandler: func(ctx Context, key PublicKey) bool {
				setRefused(ctx)
				return false
			},
			PasswordHandler: func(ctx Context, password string) bool {
				setGood(ctx)
				return true
			},
		}
		runAuthSession(t, srv, "user", gossh.PublicKeys(signer), gossh.Password("pass"))
		wantExt(t, r, "session.ext", good)
		wantExt(t, r, "session.crit", good)
	})
	t.Run("public key", func(t *testing.T) {
		t.Parallel()
		r := newAuthRecord()
		srv := &Server{
			Handler: recordSession(r),
			PasswordHandler: func(ctx Context, password string) bool {
				setRefused(ctx)
				return false
			},
			PublicKeyHandler: func(ctx Context, key PublicKey) bool {
				setGood(ctx)
				return KeysEqual(key, signer.PublicKey())
			},
		}
		runAuthSession(t, srv, "user", gossh.Password("wrong"), gossh.PublicKeys(signer))
		wantExt(t, r, "session.ext", good)
		wantExt(t, r, "session.crit", good)
	})
	t.Run("keyboard-interactive", func(t *testing.T) {
		t.Parallel()
		r := newAuthRecord()
		srv := &Server{
			Handler: recordSession(r),
			PasswordHandler: func(ctx Context, password string) bool {
				setRefused(ctx)
				return false
			},
			KeyboardInteractiveHandler: func(ctx Context, challenger gossh.KeyboardInteractiveChallenge) bool {
				answers, err := challenger("", "", []string{"code? "}, []bool{false})
				if err != nil || len(answers) != 1 || answers[0] != "42" {
					return false
				}
				setGood(ctx)
				return true
			},
		}
		runAuthSession(t, srv, "user", gossh.Password("wrong"),
			gossh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) {
				return []string{"42"}, nil
			}))
		wantExt(t, r, "session.ext", good)
		wantExt(t, r, "session.crit", good)
	})
}

func TestAuthHandlerReplacesPermissions(t *testing.T) {
	t.Parallel()
	signer := newTestSigner(t)
	r := newAuthRecord()
	srv := &Server{
		Handler: recordSession(r),
		PublicKeyHandler: func(ctx Context, key PublicKey) bool {
			ctx.Permissions().Permissions = &gossh.Permissions{Extensions: map[string]string{"new": "1"}}
			return true
		},
	}
	runAuthSession(t, srv, "user", gossh.PublicKeys(signer))
	wantExt(t, r, "session.ext", map[string]string{"new": "1"})
	key, _ := r.get("session.key").(PublicKey)
	if key == nil || !KeysEqual(key, signer.PublicKey()) {
		t.Fatalf("Session.PublicKey() = %v; want the signing key", key)
	}
}

func TestAuthSessionPublicKey(t *testing.T) {
	t.Parallel()
	t.Run("signed key", func(t *testing.T) {
		t.Parallel()
		signer := newTestSigner(t)
		r := newAuthRecord()
		srv := &Server{
			Handler: recordSession(r),
			PublicKeyHandler: func(ctx Context, key PublicKey) bool {
				return KeysEqual(key, signer.PublicKey())
			},
		}
		runAuthSession(t, srv, "user", gossh.PublicKeys(signer))
		key, _ := r.get("session.key").(PublicKey)
		if key == nil || !KeysEqual(key, signer.PublicKey()) {
			t.Fatalf("Session.PublicKey() = %v; want the signing key", key)
		}
	})
	t.Run("unproven key then password", func(t *testing.T) {
		t.Parallel()
		offered := newTestSigner(t)
		r := newAuthRecord()
		srv := &Server{
			Handler: recordSession(r),
			PublicKeyHandler: func(ctx Context, key PublicKey) bool {
				r.set("queried", true)
				return KeysEqual(key, offered.PublicKey())
			},
			PasswordHandler: func(ctx Context, password string) bool {
				return password == "pass"
			},
		}
		bad := unprovenSigner{offered}
		runAuthSession(t, srv, "user", gossh.PublicKeys(bad), gossh.Password("pass"))
		if r.get("queried") != true {
			t.Fatal("public key handler was not called")
		}
		if key := r.get("session.key"); key != nil {
			t.Fatalf("Session.PublicKey() = %v; want nil after a password login", key)
		}
	})
	t.Run("unproven key then keyboard-interactive", func(t *testing.T) {
		t.Parallel()
		offered := newTestSigner(t)
		r := newAuthRecord()
		srv := &Server{
			Handler: recordSession(r),
			PublicKeyHandler: func(ctx Context, key PublicKey) bool {
				return KeysEqual(key, offered.PublicKey())
			},
			KeyboardInteractiveHandler: func(ctx Context, challenger gossh.KeyboardInteractiveChallenge) bool {
				return true
			},
		}
		bad := unprovenSigner{offered}
		runAuthSession(t, srv, "user", gossh.PublicKeys(bad),
			gossh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) { return nil, nil }))
		if key := r.get("session.key"); key != nil {
			t.Fatalf("Session.PublicKey() = %v; want nil after a keyboard-interactive login", key)
		}
	})
}

func TestAuthNoClientAuth(t *testing.T) {
	t.Parallel()
	r := newAuthRecord()
	srv := &Server{
		Handler: recordSession(r),
		ConnCallback: func(ctx Context, conn net.Conn) net.Conn {
			ctx.Permissions().Extensions = map[string]string{"conn": "1"}
			return conn
		},
	}
	runAuthSession(t, srv, "user")
	wantExt(t, r, "session.ext", map[string]string{"conn": "1"})
	if key := r.get("session.key"); key != nil {
		t.Fatalf("Session.PublicKey() = %v; want nil", key)
	}
}

func TestAuthNoClientAuthEmptyPermissions(t *testing.T) {
	t.Parallel()
	r := newAuthRecord()
	runAuthSession(t, &Server{Handler: recordSession(r)}, "user")
	wantExt(t, r, "session.ext", nil)
}

func TestAuthPublicKeyNoExtensions(t *testing.T) {
	t.Parallel()
	signer := newTestSigner(t)
	r := newAuthRecord()
	srv := &Server{
		Handler: recordSession(r),
		PublicKeyHandler: func(ctx Context, key PublicKey) bool {
			return true
		},
	}
	runAuthSession(t, srv, "user", gossh.PublicKeys(signer))
	wantExt(t, r, "session.ext", nil)
	key, _ := r.get("session.key").(PublicKey)
	if key == nil || !KeysEqual(key, signer.PublicKey()) {
		t.Fatalf("Session.PublicKey() = %v; want the signing key", key)
	}
}

func TestAuthPermissionsBeforeFirstAttempt(t *testing.T) {
	t.Parallel()
	connExt := map[string]string{"conn": "1"}
	r := newAuthRecord()
	srv := &Server{
		Handler: recordSession(r),
		ConnCallback: func(ctx Context, conn net.Conn) net.Conn {
			ctx.Permissions().Extensions = connExt
			return conn
		},
		PublicKeyHandler: func(ctx Context, key PublicKey) bool {
			// Write into the map the attempt starts with, not a new one.
			ctx.Permissions().Extensions["refused"] = "1"
			return false
		},
		PasswordHandler: func(ctx Context, password string) bool {
			r.set("attempt.ext", copyMap(ctx.Permissions().Extensions))
			ctx.Permissions().Extensions["pass"] = "1"
			return true
		},
	}
	runAuthSession(t, srv, "user", gossh.PublicKeys(newTestSigner(t)), gossh.Password("pass"))
	wantExt(t, r, "attempt.ext", map[string]string{"conn": "1"})
	wantExt(t, r, "session.ext", map[string]string{"conn": "1", "pass": "1"})
	if !reflect.DeepEqual(connExt, map[string]string{"conn": "1"}) {
		t.Fatalf("ConnCallback map changed to %#v", connExt)
	}
}

func TestCopyPermissions(t *testing.T) {
	t.Parallel()
	if got := copyPermissions(nil); got == nil || got.Extensions != nil || got.CriticalOptions != nil {
		t.Fatalf("copyPermissions(nil) = %#v; want empty permissions", got)
	}
	empty := copyPermissions(&gossh.Permissions{})
	if empty.Extensions != nil || empty.CriticalOptions != nil {
		t.Fatalf("nil maps should stay nil, got %#v", empty)
	}
	src := &gossh.Permissions{
		Extensions:      map[string]string{"e": "1"},
		CriticalOptions: map[string]string{"c": "1"},
	}
	dst := copyPermissions(src)
	dst.Extensions["e"] = "2"
	dst.CriticalOptions["x"] = "1"
	if src.Extensions["e"] != "1" || len(src.CriticalOptions) != 1 {
		t.Fatalf("copy shares maps with the source: %#v", src)
	}
}
