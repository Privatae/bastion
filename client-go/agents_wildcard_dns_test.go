package main

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// A resolver that answers every name with one address (a captive portal, a
// sinkhole, a lab gateway) must not turn that address into a model provider.

func everyNameIs(addr string) func(string) ([]net.IP, error) {
	return func(string) ([]net.IP, error) { return []net.IP{net.ParseIP(addr)}, nil }
}

func TestAResolverThatAnswersEveryNameLabelsNoAddress(t *testing.T) {
	m := buildLLMIPMap(llmEndpoints, everyNameIs("192.0.2.1"), []string{"no-such-name-1.com", "no-such-name-2.net"})
	if len(m) != 0 {
		t.Fatalf("every endpoint resolved to the gateway and the map still labels it: %v", m)
	}
}

// The resolver's catch-all address is dropped; real answers for real names
// stay, so a network whose resolver only hijacks missing names keeps its signal.
func TestOnlyTheCatchAllAddressIsDropped(t *testing.T) {
	lookup := func(name string) ([]net.IP, error) {
		switch name {
		case "api.anthropic.com":
			return []net.IP{net.ParseIP("203.0.113.10")}, nil
		case "api.openai.com":
			return []net.IP{net.ParseIP("203.0.113.20"), net.ParseIP("198.51.100.9")}, nil
		default:
			return []net.IP{net.ParseIP("198.51.100.9")}, nil
		}
	}
	m := buildLLMIPMap([]string{"api.anthropic.com", "api.openai.com"}, lookup, []string{"no-such-name.com"})
	if m["203.0.113.10"] != "api.anthropic.com" || m["203.0.113.20"] != "api.openai.com" {
		t.Fatalf("real answers were lost: %v", m)
	}
	if _, ok := m["198.51.100.9"]; ok {
		t.Fatalf("the address a missing name resolves to was kept: %v", m)
	}
}

// Two unrelated providers on one address say nothing about which is being
// talked to; two names of one provider on one address are normal.
func TestAnAddressSharedByUnrelatedProvidersIsDropped(t *testing.T) {
	lookup := func(name string) ([]net.IP, error) {
		switch name {
		case "api.moonshot.cn", "api.moonshot.ai":
			return []net.IP{net.ParseIP("203.0.113.30")}, nil
		case "openrouter.ai", "api.together.xyz":
			return []net.IP{net.ParseIP("203.0.113.40")}, nil
		}
		return nil, errors.New("no such host")
	}
	m := buildLLMIPMap([]string{"api.moonshot.cn", "api.moonshot.ai", "openrouter.ai", "api.together.xyz"}, lookup, nil)
	if got := llmProvider(m["203.0.113.30"]); got != "moonshot" {
		t.Fatalf("one provider's two names on one address must stay labelled, got %v", m)
	}
	if _, ok := m["203.0.113.40"]; ok {
		t.Fatalf("an address two unrelated providers share was kept: %v", m)
	}
}

// The cache path asks the same check: with a resolver that answers every
// name, resolveLLMIPs returns nothing to label by.
func TestResolveLLMIPsAsksTheWildcardProbe(t *testing.T) {
	oldLookup := llmLookupIP
	llmIPMu.Lock()
	oldCache, oldAt := llmIPCache, llmIPCacheAt
	llmIPCache, llmIPCacheAt = nil, time.Time{}
	llmIPMu.Unlock()
	llmLookupIP = everyNameIs("192.0.2.1")
	t.Cleanup(func() {
		llmLookupIP = oldLookup
		llmIPMu.Lock()
		llmIPCache, llmIPCacheAt = oldCache, oldAt
		llmIPMu.Unlock()
	})
	if m := resolveLLMIPs(); len(m) != 0 {
		t.Fatalf("resolveLLMIPs labelled the catch-all address: %v", m)
	}
}

// The lab case end to end: the endpoint map already holds the gateway (an
// older map, or a resolver the probe missed), and a log shipper sends syslog
// to it on 514. It is not a model client; a real client on 443 still is.
func TestALogShipperToAnEndpointAddressIsNotAModelClient(t *testing.T) {
	cloud := map[string]string{"192.0.2.1": "api.z.ai"}
	strong, weak := map[int]string{}, map[int]string{}
	byPid := map[int]agentObs{}
	info := func(pid int) procDetail { return procDetail{User: "syslog", Cmdline: "/usr/sbin/rsyslogd -n"} }
	noParent := func(int) int { return 1 }
	mergeConnections(byPid, []connObs{{PID: 4242, RemoteIP: "192.0.2.1", RemotePort: 514}}, cloud, strong, weak, info, noParent)
	if a, ok := byPid[4242]; ok {
		t.Fatalf("syslog to the gateway was labelled a model client: %+v", a)
	}
	if label, _ := classifyConn(connObs{RemoteIP: "192.0.2.1", RemotePort: 22}, cloud, strong, weak); label != "" {
		t.Fatalf("ssh to an endpoint address was labelled %q", label)
	}
	mergeConnections(byPid, []connObs{{PID: 2000, RemoteIP: "192.0.2.1", RemotePort: 443}}, cloud, strong, weak, info, noParent)
	if a, ok := byPid[2000]; !ok || a.Signature != "llm-client" {
		t.Fatalf("a real HTTPS call to the endpoint must still be seen, got %+v", byPid[2000])
	}
}

// The probe names go to this network's resolver and the public TLD servers;
// nothing in them may say which program asked, and each refresh asks fresh
// names.
func TestTheWildcardProbeNamesDoNotNameThisProgram(t *testing.T) {
	a, b := llmProbeNames(), llmProbeNames()
	if len(a) != 2 || len(b) != 2 {
		t.Fatalf("want two probe names per refresh, got %v and %v", a, b)
	}
	for _, n := range append(append([]string{}, a...), b...) {
		if strings.Contains(strings.ToLower(n), "privatae") || strings.Contains(strings.ToLower(n), "bastion") {
			t.Fatalf("a probe name says what asked: %q", n)
		}
	}
	if a[0] == b[0] || a[1] == b[1] {
		t.Fatalf("a refresh reused a probe name: %v then %v", a, b)
	}
}
