package main

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// nftFailing returns what exec.Cmd.Output gives for an nft that exits 1 with
// the given stderr: a real *exec.ExitError carrying it, made by a real failing
// child so the test reads the same type the driver does.
func nftFailing(t *testing.T, stderr string) error {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	_, err := exec.Command("sh", "-c", `printf '%s\n' "$1" >&2; exit 1`, "sh", stderr).Output()
	if err == nil {
		t.Fatal("the stand-in nft did not fail")
	}
	return err
}

// The posture read on a box whose nft cannot read the pubwall chain: the
// field says it could not look, rather than that there is no wall.
func TestAnUnreadablePubwallChainIsUnknownNotAbsent(t *testing.T) {
	if !observeHostSupported {
		t.Skip("linux drivers only")
	}
	cases := []struct {
		name    string
		have    bool
		nftErr  string // "" = nft lists the chain
		want    string
		wantWhy string
	}{
		{"no privilege", true, "Operation not permitted (you must be root)\nnetlink: Error: cache initialization failed: Operation not permitted", "unknown", "Operation not permitted"},
		{"nft not installed", false, "", "unknown", "nft is not installed"},
		{"no such chain", true, "Error: No such file or directory\nlist chain inet pubwall input\n                ^^^^^^^", "absent", ""},
		{"chain read", true, "", "drop+tdrop", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var nftErr error
			if c.nftErr != "" {
				nftErr = nftFailing(t, c.nftErr)
			}
			origExec, origHave := observeExec, observeHave
			t.Cleanup(func() { observeExec, observeHave = origExec, origHave })
			observeExec = func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "nft" {
					if nftErr != nil {
						return nil, nftErr
					}
					return []byte(fxPubwallDropTdrop), nil
				}
				return nil, nil
			}
			observeHave = func(name string) bool { return name != "nft" || c.have }
			p := readHostPosture()
			if p.Pubwall != c.want {
				t.Fatalf("pubwall = %q, want %q", p.Pubwall, c.want)
			}
			if !strings.Contains(p.PubwallWhy, c.wantWhy) || (c.wantWhy == "" && p.PubwallWhy != "") {
				t.Fatalf("pubwall_why = %q, want it to say %q", p.PubwallWhy, c.wantWhy)
			}
		})
	}
}

// What a person reads at the terminal names why the chain was not read.
func TestPostureLinesSayWhyThePubwallWasNotRead(t *testing.T) {
	lines := strings.Join(postureLines(hostPosture{Ufw: "absent", Pubwall: "unknown",
		PubwallWhy: "netlink: Error: cache initialization failed: Operation not permitted",
		Ssh22:      "unknown", F2b: "absent", Input: "absent"}, true), "\n")
	if !strings.Contains(lines, "pubwall (nftables): could not be read (unknown: netlink: Error: cache initialization failed: Operation not permitted)") {
		t.Fatalf("the reason is missing:\n%s", lines)
	}
}
