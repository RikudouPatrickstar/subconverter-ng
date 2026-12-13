package extconfig

import "testing"

const sample = `[custom]
; a comment
# another comment
ruleset=🎯 全球直连,[]GEOIP,CN
ruleset=🐟 漏网之鱼,[]FINAL
ruleset=🚀 节点选择,https://example.com/PROXY.list
ruleset=bad-no-comma
custom_proxy_group=🚀 节点选择` + "`select`" + `[]♻️ 自动选择` + "`" + `[]DIRECT
custom_proxy_group=♻️ 自动选择` + "`url-test`" + `.*` + "`" + `http://www.gstatic.com/generate_204` + "`" + `300,5,50
custom_proxy_group=too-few-fields
exclude_remarks=(到期|过期)
exclude_remarks=[invalid(regex
include_remarks=(HK|US)
exclude_protocol=hy2,tuic
exclude_protocols=wireguard
exclude_type=vless
filter_protocol=trojan
filter_type=socks5
enable_rule_generator=true
overwrite_original_rules=true
clash_rule_base=https://example.com/base.yml
rename=美国@US
rename=\[(.+?)\]@\1
unknown_key=ignored
`

func TestParse(t *testing.T) {
	cfg := Parse([]byte(sample))

	if len(cfg.Rulesets) != 3 {
		t.Fatalf("rulesets = %d, want 3 (bad-no-comma dropped)", len(cfg.Rulesets))
	}
	if cfg.Rulesets[0].Inline != "GEOIP,CN" || cfg.Rulesets[0].URL != "" {
		t.Errorf("inline GEOIP parsed wrong: %+v", cfg.Rulesets[0])
	}
	if cfg.Rulesets[1].Inline != "FINAL" {
		t.Errorf("FINAL inline parsed wrong: %+v", cfg.Rulesets[1])
	}
	if cfg.Rulesets[2].URL != "https://example.com/PROXY.list" || cfg.Rulesets[2].Inline != "" {
		t.Errorf("remote ruleset parsed wrong: %+v", cfg.Rulesets[2])
	}

	if len(cfg.ProxyGroups) != 2 {
		t.Fatalf("proxy groups = %d, want 2 (too-few-fields dropped)", len(cfg.ProxyGroups))
	}
	sel := cfg.ProxyGroups[0]
	if sel.Type != "select" || len(sel.Selectors) != 2 {
		t.Errorf("select group wrong: %+v", sel)
	}
	ut := cfg.ProxyGroups[1]
	if ut.Type != "url-test" || ut.TestURL == "" || ut.Interval != 300 || ut.Timeout != 5 || ut.Tolerance != 50 {
		t.Errorf("url-test group interval spec wrong: %+v", ut)
	}
	if len(ut.Selectors) != 1 || ut.Selectors[0] != ".*" {
		t.Errorf("url-test selectors wrong: %+v", ut.Selectors)
	}

	if len(cfg.ExcludeRemarks) != 1 { // invalid regex skipped
		t.Errorf("exclude remarks = %d, want 1 (invalid regex dropped)", len(cfg.ExcludeRemarks))
	}
	if len(cfg.IncludeRemarks) != 1 {
		t.Errorf("include remarks = %d, want 1", len(cfg.IncludeRemarks))
	}
	if !cfg.EnableRuleGenerator || !cfg.OverwriteRules {
		t.Error("bool flags not set")
	}
	if cfg.ClashRuleBase != "https://example.com/base.yml" {
		t.Errorf("clash_rule_base = %q", cfg.ClashRuleBase)
	}
	if len(cfg.RenameRules) != 2 || cfg.RenameRules[0] != "美国@US" || cfg.RenameRules[1] != `\[(.+?)\]@\1` {
		t.Errorf("rename rules parsed wrong: %v", cfg.RenameRules)
	}
	if len(cfg.ExcludeProtocols) != 5 || cfg.ExcludeProtocols[0] != "hy2,tuic" || cfg.ExcludeProtocols[1] != "wireguard" ||
		cfg.ExcludeProtocols[2] != "vless" || cfg.ExcludeProtocols[3] != "trojan" || cfg.ExcludeProtocols[4] != "socks5" {
		t.Errorf("exclude protocols parsed wrong: %v", cfg.ExcludeProtocols)
	}
}

func TestParseRulesetTypeAndInterval(t *testing.T) {
	cfg := Parse([]byte(`[custom]
ruleset=DIRECT,https://example.com/rules.list,120
ruleset=AI,clash-classic:https://example.com/ai.yaml,3600
ruleset=DOM,CLASH-DOMAIN:https://example.com/domains.yaml
ruleset=USER,https://user:pass@example.com/list
ruleset=TAIL,https://example.com/list,abc
`))
	if len(cfg.Rulesets) != 5 {
		t.Fatalf("rulesets = %d, want 5: %+v", len(cfg.Rulesets), cfg.Rulesets)
	}
	if rs := cfg.Rulesets[0]; rs.URL != "https://example.com/rules.list" || rs.Interval != 120 || rs.Type != "" {
		t.Errorf("interval suffix parsed wrong: %+v", rs)
	}
	if rs := cfg.Rulesets[1]; rs.Type != "clash-classic" || rs.URL != "https://example.com/ai.yaml" || rs.Interval != 3600 {
		t.Errorf("clash-classic prefix/interval parsed wrong: %+v", rs)
	}
	if rs := cfg.Rulesets[2]; rs.Type != "clash-domain" || rs.URL != "https://example.com/domains.yaml" || rs.Interval != 0 {
		t.Errorf("clash-domain prefix parsed wrong: %+v", rs)
	}
	// "https:" is not a ruleset type, so a URL with userinfo stays intact.
	if rs := cfg.Rulesets[3]; rs.Type != "" || rs.URL != "https://user:pass@example.com/list" {
		t.Errorf("userinfo URL mangled: %+v", rs)
	}
	// A non-numeric tail is part of the URL, not an interval.
	if rs := cfg.Rulesets[4]; rs.Interval != 0 || rs.URL != "https://example.com/list,abc" {
		t.Errorf("non-numeric tail parsed as interval: %+v", rs)
	}
}

func TestParseDefaultsRuleGeneratorOn(t *testing.T) {
	cfg := Parse([]byte(""))
	if !cfg.EnableRuleGenerator {
		t.Error("EnableRuleGenerator should default to true")
	}
}

func TestLiteral(t *testing.T) {
	if name, ok := Literal("[]DIRECT"); !ok || name != "DIRECT" {
		t.Errorf("Literal([]DIRECT) = %q,%v", name, ok)
	}
	if _, ok := Literal("(港|HK)"); ok {
		t.Error("regex selector should not be a literal")
	}
}

func TestParseIntervalPartial(t *testing.T) {
	i, to, tol := parseInterval("300")
	if i != 300 || to != 0 || tol != 0 {
		t.Errorf("parseInterval(300) = %d,%d,%d", i, to, tol)
	}
	i, to, tol = parseInterval("300,,50")
	if i != 300 || to != 0 || tol != 50 {
		t.Errorf("parseInterval(300,,50) = %d,%d,%d", i, to, tol)
	}
}

func TestBoolVal(t *testing.T) {
	for _, on := range []string{"true", "1", "yes", "ON"} {
		if !boolVal(on) {
			t.Errorf("boolVal(%q) should be true", on)
		}
	}
	for _, off := range []string{"false", "0", "no", ""} {
		if boolVal(off) {
			t.Errorf("boolVal(%q) should be false", off)
		}
	}
}

func TestInvalidRegexEntries(t *testing.T) {
	cfg := Parse([]byte("[custom]\n" +
		"exclude_remarks=([\n" +
		"rename=([@x\n" +
		"rename=no-separator\n" +
		"emoji=([,🇦\n" +
		"emoji=no-comma\n" +
		"emoji=valid,\n"))
	if len(cfg.Invalid) != 6 {
		t.Fatalf("Invalid = %v, want 6 entries", cfg.Invalid)
	}

	ok := Parse([]byte("[custom]\n" +
		"exclude_remarks=(?<=a)b\n" +
		"rename=(?<=a)b@c\n" +
		"emoji=\\d{1,3},X\n"))
	if len(ok.Invalid) != 0 {
		t.Fatalf("Invalid = %v, want none", ok.Invalid)
	}
	if len(ok.ExcludeRemarks) != 1 || len(ok.RenameRules) != 1 || len(ok.EmojiRules) != 1 {
		t.Fatalf("entries dropped: remarks=%d rename=%d emoji=%d",
			len(ok.ExcludeRemarks), len(ok.RenameRules), len(ok.EmojiRules))
	}
}
