// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"fmt"
	"strings"
	"testing"
)

func validLimits() HALimits { return HALimits{MaxActionsPerHour: 6} }

func validPolicy(id string) HAPolicy {
	return HAPolicy{ID: id, Name: "Policy " + id, Return: HAReturn{Mode: HAReturnStay}, Limits: validLimits()}
}

func netTrigger(kind, target, action string) HATrigger {
	return HATrigger{ID: "t1", Kind: kind, Target: target, IntervalSeconds: 30, TimeoutSeconds: 5, Failures: 3, Action: HAAction{Kind: action}}
}

func check(t *testing.T, name string, err error, ok bool) {
	t.Helper()
	if (err == nil) != ok {
		t.Errorf("%s: Valid() = %v, want ok=%v", name, err, ok)
	}
}

func TestClusterHAValid(t *testing.T) {
	policies := func(n int) []HAPolicy {
		out := make([]HAPolicy, n)
		for i := range out {
			out[i] = validPolicy(fmt.Sprintf("p%d", i))
		}
		return out
	}
	withVMs := func(id string, vms ...string) HAPolicy { p := validPolicy(id); p.VMIDs = vms; return p }
	for name, tc := range map[string]struct {
		ha ClusterHA
		ok bool
	}{
		"off":                       {ClusterHA{}, true},
		"on without policies":       {ClusterHA{Enabled: true}, true},
		"one policy":                {ClusterHA{Enabled: true, Policies: policies(1)}, true},
		"64 policies":               {ClusterHA{Policies: policies(64)}, true},
		"65 policies":               {ClusterHA{Policies: policies(65)}, false},
		"duplicate policy IDs":      {ClusterHA{Policies: []HAPolicy{validPolicy("a"), validPolicy("a")}}, false},
		"VM in two policies":        {ClusterHA{Policies: []HAPolicy{withVMs("a", "vm-1"), withVMs("b", "vm-1")}}, false},
		"VMs in different policies": {ClusterHA{Policies: []HAPolicy{withVMs("a", "vm-1"), withVMs("b", "vm-2")}}, true},
		"default policy exists":     {ClusterHA{Policies: policies(2), DefaultPolicyID: "p1"}, true},
		"default policy missing":    {ClusterHA{Policies: policies(2), DefaultPolicyID: "nope"}, false},
		"default without policies":  {ClusterHA{DefaultPolicyID: "p0"}, false},
		"invalid policy":            {ClusterHA{Policies: []HAPolicy{{ID: "BAD"}}}, false},
		"balancing off":             {ClusterHA{Balancing: &HABalancing{Mode: HABalanceOff, Metric: HAMetricCPU, ThresholdPercent: 80, SustainMinutes: 10}}, true},
		"balancing invalid":         {ClusterHA{Balancing: &HABalancing{Mode: "x", Metric: HAMetricCPU, ThresholdPercent: 80, SustainMinutes: 10}}, false},
	} {
		check(t, name, tc.ha.Valid(), tc.ok)
	}
}

func TestHABalancingValid(t *testing.T) {
	for name, tc := range map[string]struct {
		b  HABalancing
		ok bool
	}{
		"suggest cpu":       {HABalancing{HABalanceSuggest, HAMetricCPU, 80, 10}, true},
		"auto memory":       {HABalancing{HABalanceAuto, HAMetricMemory, 80, 10}, true},
		"off network":       {HABalancing{HABalanceOff, HAMetricNetwork, 80, 10}, true},
		"lowest threshold":  {HABalancing{HABalanceAuto, HAMetricCPU, 50, 10}, true},
		"highest threshold": {HABalancing{HABalanceAuto, HAMetricCPU, 100, 10}, true},
		"threshold low":     {HABalancing{HABalanceAuto, HAMetricCPU, 49, 10}, false},
		"threshold high":    {HABalancing{HABalanceAuto, HAMetricCPU, 101, 10}, false},
		"shortest sustain":  {HABalancing{HABalanceAuto, HAMetricCPU, 80, 1}, true},
		"longest sustain":   {HABalancing{HABalanceAuto, HAMetricCPU, 80, 1440}, true},
		"sustain zero":      {HABalancing{HABalanceAuto, HAMetricCPU, 80, 0}, false},
		"sustain too long":  {HABalancing{HABalanceAuto, HAMetricCPU, 80, 1441}, false},
		"unknown mode":      {HABalancing{"manual", HAMetricCPU, 80, 10}, false},
		"empty mode":        {HABalancing{"", HAMetricCPU, 80, 10}, false},
		"unknown metric":    {HABalancing{HABalanceAuto, "disk", 80, 10}, false},
	} {
		check(t, name, tc.b.Valid(), tc.ok)
	}
}

func hostDowns(n int) []HATrigger {
	out := make([]HATrigger, n)
	for i := range out {
		out[i] = HATrigger{ID: fmt.Sprintf("down-%d", i), Kind: HATriggerHostDown, Action: HAAction{Kind: HAActionNotify}}
	}
	return out
}

func TestHAPolicyValid(t *testing.T) {
	many := func(n int, format string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf(format, i)
		}
		return out
	}
	with := func(edit func(*HAPolicy)) HAPolicy { p := validPolicy("p1"); edit(&p); return p }
	for name, tc := range map[string]struct {
		p  HAPolicy
		ok bool
	}{
		"minimal":            {validPolicy("p1"), true},
		"digit first ID":     {with(func(p *HAPolicy) { p.ID = "1-a" }), true},
		"longest ID":         {with(func(p *HAPolicy) { p.ID = strings.Repeat("a", 63) }), true},
		"ID too long":        {with(func(p *HAPolicy) { p.ID = strings.Repeat("a", 64) }), false},
		"empty ID":           {with(func(p *HAPolicy) { p.ID = "" }), false},
		"uppercase ID":       {with(func(p *HAPolicy) { p.ID = "P1" }), false},
		"hyphen first ID":    {with(func(p *HAPolicy) { p.ID = "-a" }), false},
		"underscore ID":      {with(func(p *HAPolicy) { p.ID = "a_b" }), false},
		"blank name":         {with(func(p *HAPolicy) { p.Name = "  " }), false},
		"slash in name":      {with(func(p *HAPolicy) { p.Name = "a/b" }), false},
		"long name":          {with(func(p *HAPolicy) { p.Name = strings.Repeat("a", 201) }), false},
		"sorted VMs":         {with(func(p *HAPolicy) { p.VMIDs = []string{"vm-1", "vm-2"} }), true},
		"unsorted VMs":       {with(func(p *HAPolicy) { p.VMIDs = []string{"vm-2", "vm-1"} }), false},
		"duplicate VMs":      {with(func(p *HAPolicy) { p.VMIDs = []string{"vm-1", "vm-1"} }), false},
		"blank VM":           {with(func(p *HAPolicy) { p.VMIDs = []string{""} }), false},
		"longest VM ID":      {with(func(p *HAPolicy) { p.VMIDs = []string{strings.Repeat("a", 128)} }), true},
		"VM ID too long":     {with(func(p *HAPolicy) { p.VMIDs = []string{strings.Repeat("a", 129)} }), false},
		"4096 VMs":           {with(func(p *HAPolicy) { p.VMIDs = many(4096, "vm-%05d") }), true},
		"4097 VMs":           {with(func(p *HAPolicy) { p.VMIDs = many(4097, "vm-%05d") }), false},
		"sorted tags":        {with(func(p *HAPolicy) { p.Tags = []string{"db", "web"} }), true},
		"unsorted tags":      {with(func(p *HAPolicy) { p.Tags = []string{"web", "db"} }), false},
		"duplicate tags":     {with(func(p *HAPolicy) { p.Tags = []string{"db", "db"} }), false},
		"invalid tag":        {with(func(p *HAPolicy) { p.Tags = []string{"has space"} }), false},
		"16 tags":            {with(func(p *HAPolicy) { p.Tags = many(16, "t%02d") }), true},
		"17 tags":            {with(func(p *HAPolicy) { p.Tags = many(17, "t%02d") }), false},
		"16 triggers":        {with(func(p *HAPolicy) { p.Triggers = triggers(16, false) }), true},
		"17 triggers":        {with(func(p *HAPolicy) { p.Triggers = triggers(17, false) }), false},
		"duplicate triggers": {with(func(p *HAPolicy) { p.Triggers = triggers(2, true) }), false},
		"one host-down":      {with(func(p *HAPolicy) { p.Triggers = hostDowns(1) }), true},
		"two host-downs":     {with(func(p *HAPolicy) { p.Triggers = hostDowns(2) }), false}, // only the first would be evaluated
		"invalid trigger":    {with(func(p *HAPolicy) { p.Triggers = []HATrigger{{ID: "x"}} }), false},
		"invalid return":     {with(func(p *HAPolicy) { p.Return.Mode = "" }), false},
		"invalid placement":  {with(func(p *HAPolicy) { p.Placement.PreferredHostIDs = []string{"b", "a"} }), false},
		"invalid limits":     {with(func(p *HAPolicy) { p.Limits.MaxActionsPerHour = 0 }), false},
	} {
		check(t, name, tc.p.Valid(), tc.ok)
	}
}

func triggers(n int, sameID bool) []HATrigger {
	out := make([]HATrigger, n)
	for i := range out {
		out[i] = netTrigger(HATriggerPing, "192.0.2.10", HAActionNotify)
		out[i].ID = fmt.Sprintf("t%d", i)
		if sameID {
			out[i].ID = "t"
		}
	}
	return out
}

func TestHATriggerActions(t *testing.T) {
	// Every kind accepts exactly the actions HAAllowedActions lists, and nothing else.
	kinds := []string{HATriggerHostDown, HATriggerVMStopped, HATriggerGuestAgent, HATriggerPing, HATriggerTCP, HATriggerHTTP, HATriggerDNS}
	targets := map[string]string{HATriggerPing: "192.0.2.10", HATriggerTCP: "192.0.2.10:22", HATriggerHTTP: "https://app.example.com/", HATriggerDNS: "app.example.com"}
	if len(HAAllowedActions) != len(kinds) {
		t.Fatalf("HAAllowedActions has %d kinds, test covers %d", len(HAAllowedActions), len(kinds))
	}
	for _, kind := range kinds {
		for _, action := range []string{HAActionNotify, HAActionRestart, HAActionRestartElsewhere, HAActionMove, "reboot", ""} {
			tr := HATrigger{ID: "t1", Kind: kind, Action: HAAction{Kind: action}}
			if kind != HATriggerHostDown {
				tr.IntervalSeconds, tr.TimeoutSeconds, tr.Failures, tr.Target = 30, 5, 3, targets[kind]
			}
			want := false
			for _, a := range HAAllowedActions[kind] {
				want = want || a == action
			}
			check(t, kind+" "+action, tr.Valid(), want)
		}
	}
	if got := HAAllowedActions[HATriggerHostDown]; len(got) != 2 || got[1] != HAActionRestartElsewhere {
		t.Errorf("host-down actions = %v", got)
	}
	for kind, actions := range HAAllowedActions {
		for _, a := range actions {
			if a == HAActionRestartElsewhere && kind != HATriggerHostDown {
				t.Errorf("%s allows restart-elsewhere", kind)
			}
		}
	}
	check(t, "ask flag", HATrigger{ID: "t1", Kind: HATriggerHostDown, Action: HAAction{Kind: HAActionRestartElsewhere, Ask: true}}.Valid(), true)
	check(t, "unknown kind", HATrigger{ID: "t1", Kind: "smoke", Action: HAAction{Kind: HAActionNotify}}.Valid(), false)
	check(t, "bad ID", HATrigger{ID: "T 1", Kind: HATriggerHostDown, Action: HAAction{Kind: HAActionNotify}}.Valid(), false)
}

func TestHATriggerHostDownTakesNoParameters(t *testing.T) {
	for name, edit := range map[string]func(*HATrigger){
		"target":   func(t *HATrigger) { t.Target = "192.0.2.10" },
		"host":     func(t *HATrigger) { t.FromHostID = "h1" },
		"interval": func(t *HATrigger) { t.IntervalSeconds = 30 },
		"timeout":  func(t *HATrigger) { t.TimeoutSeconds = 5 },
		"failures": func(t *HATrigger) { t.Failures = 3 },
		"status":   func(t *HATrigger) { t.ExpectStatus = 200 },
		"skip tls": func(t *HATrigger) { t.SkipTLSVerify = true },
	} {
		tr := HATrigger{ID: "t1", Kind: HATriggerHostDown, Action: HAAction{Kind: HAActionNotify}}
		edit(&tr)
		check(t, name, tr.Valid(), false)
	}
}

func TestHATriggerTiming(t *testing.T) {
	for name, tc := range map[string]struct {
		interval, timeout, failures int
		ok                          bool
	}{
		"typical":                {30, 5, 3, true},
		"shortest interval":      {10, 5, 1, true},
		"longest interval":       {3600, 60, 10, true},
		"interval too short":     {9, 5, 3, false},
		"interval too long":      {3601, 5, 3, false},
		"interval zero":          {0, 5, 3, false},
		"timeout zero":           {30, 0, 3, false},
		"timeout too long":       {3600, 61, 3, false},
		"timeout equals":         {10, 10, 3, false},
		"timeout just under":     {10, 9, 3, true},
		"failures zero":          {30, 5, 0, false},
		"failures too many":      {30, 5, 11, false},
		"failures negative":      {30, 5, -1, false},
		"timeout negative":       {30, -1, 3, false},
		"interval, timeout both": {0, 0, 0, false},
	} {
		tr := netTrigger(HATriggerPing, "192.0.2.10", HAActionNotify)
		tr.IntervalSeconds, tr.TimeoutSeconds, tr.Failures = tc.interval, tc.timeout, tc.failures
		check(t, name, tr.Valid(), tc.ok)
	}
	// Non-network checks time the same way.
	check(t, "vm-stopped without timing", HATrigger{ID: "t1", Kind: HATriggerVMStopped, Action: HAAction{Kind: HAActionRestart}}.Valid(), false)
}

func TestHATriggerTargets(t *testing.T) {
	long := strings.Repeat("a", 254)
	for name, tc := range map[string]struct {
		kind, target string
		ok           bool
	}{
		"ping IPv4":           {HATriggerPing, "192.0.2.10", true},
		"ping name":           {HATriggerPing, "nas.example.com", true},
		"ping IPv6":           {HATriggerPing, "2001:db8::1", false}, // ping is IPv4 only
		"ping bracketed IPv6": {HATriggerPing, "[2001:db8::1]", false},
		"dns IPv6":            {HATriggerDNS, "2001:db8::1", true},
		"ping empty":          {HATriggerPing, "", false},
		"ping space":          {HATriggerPing, "a b", false},
		"ping slash":          {HATriggerPing, "a/b", false},
		"ping port":           {HATriggerPing, "nas:22", false},
		"ping at":             {HATriggerPing, "u@nas", false},
		"ping dots only":      {HATriggerPing, "...", false},
		"ping too long":       {HATriggerPing, long, false},
		"dns name":            {HATriggerDNS, "app.example.com", true},
		"dns empty":           {HATriggerDNS, "", false},
		"dns query":           {HATriggerDNS, "a?b", false},
		"tcp host:port":       {HATriggerTCP, "app.example.com:443", true},
		"tcp IPv4":            {HATriggerTCP, "192.0.2.10:22", true},
		"tcp IPv6":            {HATriggerTCP, "[2001:db8::1]:22", true},
		"tcp lowest port":     {HATriggerTCP, "a:1", true},
		"tcp highest port":    {HATriggerTCP, "a:65535", true},
		"tcp port zero":       {HATriggerTCP, "a:0", false},
		"tcp port too high":   {HATriggerTCP, "a:65536", false},
		"tcp no port":         {HATriggerTCP, "a", false},
		"tcp text port":       {HATriggerTCP, "a:ssh", false},
		"tcp empty host":      {HATriggerTCP, ":22", false},
		"tcp empty":           {HATriggerTCP, "", false},
		"tcp unbracketed v6":  {HATriggerTCP, "2001:db8::1:22", false},
		"http URL":            {HATriggerHTTP, "http://app.example.com/health", true},
		"https URL":           {HATriggerHTTP, "https://app.example.com:8443/", true},
		"http empty":          {HATriggerHTTP, "", false},
		"http other scheme":   {HATriggerHTTP, "ftp://app.example.com/", false},
		"http no scheme":      {HATriggerHTTP, "app.example.com", false},
		"http no host":        {HATriggerHTTP, "https:///x", false},
		"http URL too long":   {HATriggerHTTP, "https://a.example.com/" + strings.Repeat("a", 2048), false},
	} {
		check(t, name, netTrigger(tc.kind, tc.target, HAActionNotify).Valid(), tc.ok)
	}
}

func TestHATriggerOptions(t *testing.T) {
	http := func(edit func(*HATrigger)) HATrigger {
		tr := netTrigger(HATriggerHTTP, "https://app.example.com/", HAActionNotify)
		edit(&tr)
		return tr
	}
	for name, tc := range map[string]struct {
		tr HATrigger
		ok bool
	}{
		"status 200":        {http(func(t *HATrigger) { t.ExpectStatus = 200 }), true},
		"status 100":        {http(func(t *HATrigger) { t.ExpectStatus = 100 }), true},
		"status 599":        {http(func(t *HATrigger) { t.ExpectStatus = 599 }), true},
		"status 99":         {http(func(t *HATrigger) { t.ExpectStatus = 99 }), false},
		"status 600":        {http(func(t *HATrigger) { t.ExpectStatus = 600 }), false},
		"status negative":   {http(func(t *HATrigger) { t.ExpectStatus = -1 }), false},
		"text":              {http(func(t *HATrigger) { t.ExpectText = "ok" }), true},
		"longest text":      {http(func(t *HATrigger) { t.ExpectText = strings.Repeat("a", 256) }), true},
		"text too long":     {http(func(t *HATrigger) { t.ExpectText = strings.Repeat("a", 257) }), false},
		"fastest limit":     {http(func(t *HATrigger) { t.MaxResponseMS = 100 }), true},
		"slowest limit":     {http(func(t *HATrigger) { t.MaxResponseMS = 60000 }), true},
		"limit too fast":    {http(func(t *HATrigger) { t.MaxResponseMS = 99 }), false},
		"limit too slow":    {http(func(t *HATrigger) { t.MaxResponseMS = 60001 }), false},
		"limit negative":    {http(func(t *HATrigger) { t.MaxResponseMS = -1 }), false},
		"skip TLS":          {http(func(t *HATrigger) { t.SkipTLSVerify = true }), true},
		"from a host":       {http(func(t *HATrigger) { t.FromHostID = "host-1" }), true},
		"host with slash":   {http(func(t *HATrigger) { t.FromHostID = "a/b" }), false},
		"host with space":   {http(func(t *HATrigger) { t.FromHostID = "a b" }), false},
		"host too long":     {http(func(t *HATrigger) { t.FromHostID = strings.Repeat("a", 129) }), false},
		"ping with status":  {func() HATrigger { t := netTrigger(HATriggerPing, "a", HAActionNotify); t.ExpectStatus = 200; return t }(), false},
		"tcp with text":     {func() HATrigger { t := netTrigger(HATriggerTCP, "a:1", HAActionNotify); t.ExpectText = "x"; return t }(), false},
		"dns with limit":    {func() HATrigger { t := netTrigger(HATriggerDNS, "a", HAActionNotify); t.MaxResponseMS = 100; return t }(), false},
		"dns with TLS":      {func() HATrigger { t := netTrigger(HATriggerDNS, "a", HAActionNotify); t.SkipTLSVerify = true; return t }(), false},
		"tcp from a host":   {netTriggerFrom(HATriggerTCP, "a:1", "host-1"), true},
		"ping from a host":  {netTriggerFrom(HATriggerPing, "a", "host-1"), true},
		"dns from a host":   {netTriggerFrom(HATriggerDNS, "a", "host-1"), true},
		"vm-stopped target": {HATrigger{ID: "t1", Kind: HATriggerVMStopped, Target: "a", IntervalSeconds: 30, TimeoutSeconds: 5, Failures: 3, Action: HAAction{Kind: HAActionRestart}}, false},
		"guest-agent host":  {HATrigger{ID: "t1", Kind: HATriggerGuestAgent, FromHostID: "h", IntervalSeconds: 30, TimeoutSeconds: 5, Failures: 3, Action: HAAction{Kind: HAActionRestart}}, false},
		"guest-agent":       {HATrigger{ID: "t1", Kind: HATriggerGuestAgent, IntervalSeconds: 30, TimeoutSeconds: 5, Failures: 3, Action: HAAction{Kind: HAActionMove}}, true},
		"vm-stopped":        {HATrigger{ID: "t1", Kind: HATriggerVMStopped, IntervalSeconds: 30, TimeoutSeconds: 5, Failures: 1, Action: HAAction{Kind: HAActionRestart}}, true},
	} {
		check(t, name, tc.tr.Valid(), tc.ok)
	}
}

func netTriggerFrom(kind, target, host string) HATrigger {
	t := netTrigger(kind, target, HAActionNotify)
	t.FromHostID = host
	return t
}

func TestHAReturnValid(t *testing.T) {
	for name, tc := range map[string]struct {
		r  HAReturn
		ok bool
	}{
		"stay":                {HAReturn{Mode: HAReturnStay}, true},
		"stay with delay":     {HAReturn{Mode: HAReturnStay, AfterMinutes: 5}, false},
		"move back":           {HAReturn{Mode: HAReturnMoveBack, AfterMinutes: 10}, true},
		"ask":                 {HAReturn{Mode: HAReturnAsk, AfterMinutes: 10}, true},
		"shortest delay":      {HAReturn{Mode: HAReturnMoveBack, AfterMinutes: 1}, true},
		"longest delay":       {HAReturn{Mode: HAReturnAsk, AfterMinutes: 1440}, true},
		"move back, no delay": {HAReturn{Mode: HAReturnMoveBack}, false},
		"ask, no delay":       {HAReturn{Mode: HAReturnAsk}, false},
		"delay too long":      {HAReturn{Mode: HAReturnMoveBack, AfterMinutes: 1441}, false},
		"negative delay":      {HAReturn{Mode: HAReturnMoveBack, AfterMinutes: -1}, false},
		"empty mode":          {HAReturn{}, false},
		"unknown mode":        {HAReturn{Mode: "migrate", AfterMinutes: 5}, false},
	} {
		check(t, name, tc.r.Valid(), tc.ok)
	}
}

func TestHAPlacementValid(t *testing.T) {
	hosts := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("h%02d", i)
		}
		return out
	}
	for name, tc := range map[string]struct {
		p  HAPlacement
		ok bool
	}{
		"empty":                 {HAPlacement{}, true},
		"spread":                {HAPlacement{Spread: true}, true},
		"preferred and avoided": {HAPlacement{PreferredHostIDs: []string{"a", "b"}, AvoidHostIDs: []string{"c"}}, true},
		"overlap":               {HAPlacement{PreferredHostIDs: []string{"a", "b"}, AvoidHostIDs: []string{"b", "c"}}, false},
		"preferred unsorted":    {HAPlacement{PreferredHostIDs: []string{"b", "a"}}, false},
		"avoided duplicate":     {HAPlacement{AvoidHostIDs: []string{"a", "a"}}, false},
		"blank host":            {HAPlacement{PreferredHostIDs: []string{""}}, false},
		"host with slash":       {HAPlacement{AvoidHostIDs: []string{"a/b"}}, false},
		"host with space":       {HAPlacement{AvoidHostIDs: []string{"a b"}}, false},
		"host too long":         {HAPlacement{PreferredHostIDs: []string{strings.Repeat("a", 129)}}, false},
		"64 preferred":          {HAPlacement{PreferredHostIDs: hosts(64)}, true},
		"65 preferred":          {HAPlacement{PreferredHostIDs: hosts(65)}, false},
		"65 avoided":            {HAPlacement{AvoidHostIDs: hosts(65)}, false},
	} {
		check(t, name, tc.p.Valid(), tc.ok)
	}
}

func TestHALimitsValid(t *testing.T) {
	quiet := func(start, end, zone string) HALimits {
		l := validLimits()
		l.QuietHours = &HAQuietHours{Start: start, End: end, TimeZone: zone}
		return l
	}
	for name, tc := range map[string]struct {
		l  HALimits
		ok bool
	}{
		"minimal":             {validLimits(), true},
		"full":                {HALimits{Priority: 100, MaxActionsPerHour: 60, CooldownMinutes: 1440}, true},
		"priority negative":   {HALimits{Priority: -1, MaxActionsPerHour: 6}, false},
		"priority too high":   {HALimits{Priority: 101, MaxActionsPerHour: 6}, false},
		"no actions allowed":  {HALimits{}, false},
		"too many actions":    {HALimits{MaxActionsPerHour: 61}, false},
		"cooldown negative":   {HALimits{MaxActionsPerHour: 6, CooldownMinutes: -1}, false},
		"cooldown too long":   {HALimits{MaxActionsPerHour: 6, CooldownMinutes: 1441}, false},
		"quiet hours":         {quiet("22:00", "06:00", "Australia/Sydney"), true},
		"quiet same day":      {quiet("01:00", "05:30", "UTC"), true},
		"quiet 23:59":         {quiet("00:00", "23:59", "UTC"), true},
		"same start and end":  {quiet("22:00", "22:00", "UTC"), false},
		"hour 24":             {quiet("24:00", "06:00", "UTC"), false},
		"minute 60":           {quiet("22:60", "06:00", "UTC"), false},
		"single digit hour":   {quiet("2:00", "06:00", "UTC"), false},
		"seconds":             {quiet("22:00:00", "06:00", "UTC"), false},
		"empty start":         {quiet("", "06:00", "UTC"), false},
		"empty end":           {quiet("22:00", "", "UTC"), false},
		"no zone":             {quiet("22:00", "06:00", ""), false},
		"zone with space":     {quiet("22:00", "06:00", "New York"), false},
		"zone with backslash": {quiet("22:00", "06:00", `a\b`), false},
		"zone too long":       {quiet("22:00", "06:00", strings.Repeat("a", 65)), false},
	} {
		check(t, name, tc.l.Valid(), tc.ok)
	}
}

func TestClusterHARequestValid(t *testing.T) {
	check(t, "valid", ClusterHARequest{ClusterID: "cluster-1", HA: ClusterHA{Enabled: true}}.Valid(), true)
	check(t, "no cluster", ClusterHARequest{HA: ClusterHA{Enabled: true}}.Valid(), false)
	check(t, "invalid setting", ClusterHARequest{ClusterID: "cluster-1", HA: ClusterHA{DefaultPolicyID: "nope"}}.Valid(), false)
}

func TestClusterHAApprovalRequestValid(t *testing.T) {
	for name, tc := range map[string]struct {
		r  ClusterHAApprovalRequest
		ok bool
	}{
		"approve":           {ClusterHAApprovalRequest{ClusterID: "c", ApprovalID: "a1", Approve: true}, true},
		"dismiss":           {ClusterHAApprovalRequest{ClusterID: "c", ApprovalID: "a1"}, true},
		"no cluster":        {ClusterHAApprovalRequest{ApprovalID: "a1"}, false},
		"no approval":       {ClusterHAApprovalRequest{ClusterID: "c"}, false},
		"longest approval":  {ClusterHAApprovalRequest{ClusterID: "c", ApprovalID: strings.Repeat("a", 128)}, true},
		"approval too long": {ClusterHAApprovalRequest{ClusterID: "c", ApprovalID: strings.Repeat("a", 129)}, false},
	} {
		check(t, name, tc.r.Valid(), tc.ok)
	}
}

// A membership carrying an invalid HA setting is not accepted from a peer or a stored record.
func TestClusterMembershipValidatesHA(t *testing.T) {
	membership := ClusterMembership{ClusterID: "c", MasterHostID: "m", Generation: 1, Members: []ClusterMember{{HostID: "m", Status: "ready", Generation: 1, CertificateSHA256: "0000000000000000000000000000000000000000000000000000000000000000"}}}
	check(t, "no HA", membership.Valid(), true)
	membership.HA = &ClusterHA{Enabled: true, Policies: []HAPolicy{validPolicy("p1")}, DefaultPolicyID: "p1"}
	check(t, "valid HA", membership.Valid(), true)
	membership.HA = &ClusterHA{Enabled: true, DefaultPolicyID: "missing"}
	check(t, "invalid HA", membership.Valid(), false)
}
