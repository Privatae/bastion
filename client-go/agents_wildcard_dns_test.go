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

// The whole path from the resolver to the label, four networks. Behind a
// resolver that answers every name with the gateway, or only missing names
// (the probe's case), neither syslog to the gateway on 514 nor an HTTPS call
// to it makes a model client. Behind a normal resolver, a real call to a
// provider on 443 still does. Behind a filter that points one provider's name
// at the gateway (the port rule's case), syslog to the gateway still does not.
// Each of the two wildcard-DNS rules is the only thing holding one of these cases.
func TestResolverToLabelEndToEnd(t *testing.T) {
	const gateway, provider = "192.0.2.1", "203.0.113.10"
	normal := func(name string) ([]net.IP, error) {
		if name == "api.anthropic.com" {
			return []net.IP{net.ParseIP(provider)}, nil
		}
		return nil, errors.New("no such host")
	}
	info := func(int) procDetail { return procDetail{User: "u", Cmdline: "/usr/bin/some-program"} }
	noParent := func(int) int { return 1 }
	conns := []connObs{
		{PID: 1350, RemoteIP: gateway, RemotePort: 514},  // log shipping
		{PID: 1351, RemoteIP: gateway, RemotePort: 443},  // anything HTTPS to the gateway
		{PID: 2000, RemoteIP: provider, RemotePort: 443}, // a real model call
	}
	probes := []string{"no-such-name-1.com", "no-such-name-2.net"}

	byPid := map[int]agentObs{}
	mergeConnections(byPid, conns, buildLLMIPMap(llmEndpoints, everyNameIs(gateway), probes),
		map[int]string{}, map[int]string{}, info, noParent)
	if len(byPid) != 0 {
		t.Fatalf("behind a catch-all resolver something was labelled a model client: %+v", byPid)
	}

	// The realistic catch-all: real names resolve to their own addresses, and
	// only names with no real answer (here one provider's, and the probes) land
	// on the gateway. One provider on the gateway is not a shared address, so
	// only the probe keeps an HTTPS call to the gateway from being labelled.
	hijacksMissing := func(name string) ([]net.IP, error) {
		if name == "api.moonshot.cn" || name == "api.moonshot.ai" || containsStr(probes, name) {
			return []net.IP{net.ParseIP(gateway)}, nil
		}
		for i, e := range llmEndpoints {
			if e == name {
				if name == "api.anthropic.com" {
					return []net.IP{net.ParseIP(provider)}, nil
				}
				return []net.IP{net.IPv4(198, 51, 100, byte(i+1))}, nil
			}
		}
		return []net.IP{net.ParseIP(gateway)}, nil
	}
	byPid = map[int]agentObs{}
	mergeConnections(byPid, conns, buildLLMIPMap(llmEndpoints, hijacksMissing, probes),
		map[int]string{}, map[int]string{}, info, noParent)
	if a, ok := byPid[1351]; ok {
		t.Fatalf("behind a resolver that answers missing names with the gateway, HTTPS to it was labelled: %+v", a)
	}
	if _, ok := byPid[2000]; !ok {
		t.Fatalf("behind a resolver that answers missing names with the gateway, a real call was not labelled")
	}

	byPid = map[int]agentObs{}
	mergeConnections(byPid, conns, buildLLMIPMap(llmEndpoints, normal, probes),
		map[int]string{}, map[int]string{}, info, noParent)
	if _, ok := byPid[1350]; ok {
		t.Fatalf("syslog to the gateway was labelled a model client: %+v", byPid[1350])
	}
	if a, ok := byPid[2000]; !ok || a.Signature != "llm-client" || !containsStr(a.LLMEndpoints, "api.anthropic.com") {
		t.Fatalf("a real call to a provider on 443 was not labelled, got %+v", byPid[2000])
	}

	// Behind a resolver that answers one provider's name with the gateway but
	// not the probe names (a filter pointing that API at a block page), the
	// gateway IS in the map, and only the port rule keeps syslog to it from
	// being labelled a model client. (One provider: several unrelated ones on
	// the gateway would be dropped as a shared address before the port rule.)
	filtering := func(name string) ([]net.IP, error) {
		if name == "api.anthropic.com" {
			return []net.IP{net.ParseIP(gateway)}, nil
		}
		return nil, errors.New("no such host")
	}
	cloud := buildLLMIPMap(llmEndpoints, filtering, probes)
	if _, ok := cloud[gateway]; !ok {
		t.Fatalf("the filtering resolver's gateway should be in the map for this case to test the port rule: %v", cloud)
	}
	byPid = map[int]agentObs{}
	mergeConnections(byPid, conns[:1], cloud, map[int]string{}, map[int]string{}, info, noParent)
	if a, ok := byPid[1350]; ok {
		t.Fatalf("behind a filtering resolver, syslog to the gateway was labelled a model client: %+v", a)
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
