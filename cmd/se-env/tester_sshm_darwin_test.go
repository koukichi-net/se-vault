package main

// End to end with the real sshm (https://github.com/Gu1llaum-3/sshm), driven
// only through its non-TUI paths and only through `se-env sshm`. Runs when
// SE_ENV_TESTER_SSHM names an sshm binary (built from source, CGO_ENABLED=0);
// sshm gets temporary HOME and XDG_CONFIG_HOME, and a -c config of its own.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestTesterRealSSHM(t *testing.T) {
	sshmBin := os.Getenv("SE_ENV_TESTER_SSHM")
	if sshmBin == "" {
		t.Skip("set SE_ENV_TESTER_SSHM to an sshm binary")
	}
	pw := newTestServer(t, "alice")
	pw.pass = "sshm-pw-1"
	pw.start()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	kb := newTestServer(t, "bob")
	kb.pubKey = sshPub
	kb.start()
	jump := newTestServer(t, "jumper")
	jump.pass, jump.forward = "jump-pw", true
	jump.start()
	inner := newTestServer(t, "carol")
	inner.pass = "inner-pw"
	inner.start()
	a, cfg := sshTestEnv(t, pw, kb, jump, inner)

	add := func(stdin string, args ...string) {
		t.Helper()
		if _, e, code := seRun(t, a, nil, stdin, append([]string{"host", "add", "lab"}, args...)...); code != 0 {
			t.Fatalf("host add %v: %s", args, e)
		}
	}
	add(pw.pass, "web", "--host", "127.0.0.1", "--port", pw.port, "--user", "alice", "--ask-pass", "--tags", "prod,www")
	block, _ := ssh.MarshalPrivateKey(priv, "")
	keyFile := filepath.Join(a.home, "sshtest", "id_box")
	os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600)
	add("", "box", "--host", "127.0.0.1", "--port", kb.port, "--user", "bob", "--key-file", keyFile)
	add(jump.pass, "bastion", "--host", "127.0.0.1", "--port", jump.port, "--user", "jumper", "--ask-pass")
	add(inner.pass, "inner", "--host", "127.0.0.1", "--port", inner.port, "--user", "carol", "--ask-pass", "--jump", "bastion")

	// sshm's own config: the generated fragment first, then the test settings.
	sshmCfg := filepath.Join(a.home, "sshtest", "sshm-config")
	base, _ := os.ReadFile(cfg)
	os.WriteFile(sshmCfg, append([]byte("Include "+a.sshFragment()+"\n\n"), base...), 0o600)
	fake := filepath.Join(a.home, "fakehome")
	os.MkdirAll(filepath.Join(fake, ".config"), 0o700)
	bin := filepath.Join(a.home, "sshm-bin")
	os.MkdirAll(bin, 0o700)
	if err := os.Symlink(sshmBin, filepath.Join(bin, "sshm")); err != nil {
		t.Fatal(err)
	}
	env := []string{"HOME=" + fake, "XDG_CONFIG_HOME=" + filepath.Join(fake, ".config"), "PATH=" + bin + ":/usr/bin:/bin"}
	sshm := func(args ...string) (string, string, int) {
		t.Helper()
		return seRun(t, a, env, "", append([]string{"sshm", "-c", sshmCfg}, args...)...)
	}

	// sshm reads the fragment: hosts, tags, HostName and Port.
	out, e, code := sshm("search", "--format", "json", "")
	if code != 0 {
		t.Fatalf("sshm search: %d %q %q", code, out, e)
	}
	for _, want := range []string{`"web"`, `"box"`, `"bastion"`, `"inner"`, `"prod"`, `"www"`, `"se-env"`, `"lab"`} {
		if !strings.Contains(out, want) {
			t.Errorf("sshm search lacks %s: %s", want, out)
		}
	}
	out, e, code = sshm("info", "web")
	var info struct {
		OK     bool `json:"ok"`
		Result struct {
			Target struct {
				Hostname *string `json:"hostname"`
				User     *string `json:"user"`
				Port     *int    `json:"port"`
			} `json:"target"`
			ProxyJump *string  `json:"proxy_jump"`
			Tags      []string `json:"tags"`
		} `json:"result"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &info) != nil || !info.OK || info.Result.Target.Hostname == nil ||
		*info.Result.Target.Hostname != "127.0.0.1" || info.Result.Target.Port == nil || fmt.Sprint(*info.Result.Target.Port) != pw.port ||
		strings.Join(info.Result.Tags, ",") != "se-env,lab,prod,www" {
		t.Errorf("sshm info web: %d %q %q", code, out, e)
	}
	if out, _, _ := sshm("info", "inner"); !strings.Contains(out, `"proxy_jump":"bastion"`) {
		t.Errorf("sshm info inner: %q", out)
	}

	// sshm <host> <command> logs in through se-env: password, key, jump host.
	for _, c := range []struct{ host, want string }{{"web", "via-sshm-pw"}, {"box", "via-sshm-key"}, {"inner", "via-sshm-jump"}} {
		out, e, code := sshm(c.host, "echo", c.want)
		if code != 0 || out != c.want+"\n" {
			t.Errorf("sshm %s: %d %q %q", c.host, code, out, e)
		}
	}
	if fmt.Sprint(pw.passwords) != "[sshm-pw-1]" || fmt.Sprint(jump.passwords) != "[jump-pw]" || fmt.Sprint(inner.passwords) != "[inner-pw]" {
		t.Errorf("passwords: web %d jump %d inner %d tries", len(pw.passwords), len(jump.passwords), len(inner.passwords))
	}
	if m := runFiles(a); len(m) != 0 {
		t.Errorf("left in run/: %v", m)
	}

	// sshm's external ping for a host with ProxyJump, as sshm runs it (the
	// shim is "ssh" on its PATH): never a decryption.
	breakMainKey(a)
	argv := []string{a.shimPath(), "-q", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=5",
		"-F", sshmCfg, "inner", "exit"}
	_, e, _ = runIn(t, a, []string{"PATH=" + a.shimDir() + ":/usr/bin:/bin"}, "", argv)
	if strings.Contains(e, "malformed secret key") || strings.Contains(e, "se-env:") {
		t.Errorf("sshm's ping made se-env decrypt or speak: %q", e)
	}
	// And the same login now fails at decryption: the check above can fail.
	if _, e, code := sshm("web", "echo", "x"); code == 0 || !strings.Contains(e, "malformed secret key") {
		t.Errorf("probe: %d %q", code, e)
	}
	// sshm never saw a secret: nothing of them in its history or config dir.
	filepath.Walk(fake, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			b, _ := os.ReadFile(p)
			for _, s := range []string{pw.pass, jump.pass, inner.pass} {
				if strings.Contains(string(b), s) {
					t.Errorf("a password is in %s", p)
				}
			}
		}
		return nil
	})
}
