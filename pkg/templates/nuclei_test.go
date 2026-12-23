package templates

import (
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type tmplDoc struct {
	ID       string `yaml:"id"`
	Headless []struct {
		Steps []struct {
			Action string `yaml:"action"`
			Args   struct {
				Code string `yaml:"code"`
			} `yaml:"args"`
		} `yaml:"steps"`
	} `yaml:"headless"`
	HTTP []struct {
		Matchers []struct {
			Type  string   `yaml:"type"`
			Name  string   `yaml:"name"`
			Part  string   `yaml:"part"`
			Words []string `yaml:"words"`
			Regex []string `yaml:"regex"`
		} `yaml:"matchers"`
	} `yaml:"http"`
}

func parse(t *testing.T, src string) tmplDoc {
	t.Helper()
	var d tmplDoc
	if err := yaml.Unmarshal([]byte(src), &d); err != nil {
		t.Fatalf("template is not valid YAML: %v\n%s", err, src)
	}
	if len(d.HTTP) != 1 || len(d.Headless) != 1 {
		t.Fatalf("want one http and one headless block: %+v", d)
	}
	return d
}

// matches reports whether any regex/word matcher with the given part fires.
func matches(t *testing.T, d tmplDoc, part, text string) []string {
	t.Helper()
	var hit []string
	for _, m := range d.HTTP[0].Matchers {
		if m.Part != part {
			continue
		}
		for _, w := range m.Words {
			if strings.Contains(text, w) {
				hit = append(hit, m.Name)
			}
		}
		for _, r := range m.Regex {
			if regexp.MustCompile(r).MatchString(text) {
				hit = append(hit, m.Name)
			}
		}
	}
	return hit
}

func TestSplitValues(t *testing.T) {
	p, host := SplitValues([]string{`<b/mark1`, `https://Redir.Example/x`, `"mark1"`, `https://other.example`})
	if strings.Join(p, " ") != `<b/mark1 "mark1"` || host != "redir.example" {
		t.Errorf("SplitValues = %q, %q", p, host)
	}
}

func TestInjectionTemplateFollowsValues(t *testing.T) {
	payloads := []string{`<b/zqmark`, `"zqmark"`, `'zqmark'`}
	src, err := InjectionTemplate(payloads)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(src, "admiralinjected") {
		t.Error("template still hardcodes admiralinjected")
	}
	d := parse(t, src)
	if !strings.Contains(d.Headless[0].Steps[3].Args.Code, `const markers = ["zqmark"];`) {
		t.Errorf("DOM script markers:\n%s", d.Headless[0].Steps[3].Args.Code)
	}

	hits := map[string]string{
		`<p><b/zqmark</p>`:                      "html-tag",
		`<script>var q = 'a'zqmark'';</script>`: "javascript-string",
		`<input value="a"zqmark"">`:             "html-attribute",
	}
	for body, want := range hits {
		if got := matches(t, d, "body", body); !contains(got, want) {
			t.Errorf("%s: matchers %v, want %s", body, got, want)
		}
	}
	// Encoded or inert reflections must not match (the old JSON matcher
	// fired on any "...marker..." string).
	for _, body := range []string{
		`<p>&lt;b/zqmark</p>`,
		`<input value="a&quot;zqmark&quot;">`,
		`{"q":"\"zqmark\""}`,
		`<p>"zqmark"</p>`,
	} {
		if got := matches(t, d, "body", body); len(got) > 0 {
			t.Errorf("%s: matched %v", body, got)
		}
	}

	if _, err := InjectionTemplate([]string{"<b"}); err == nil {
		t.Error("payload without a marker word accepted")
	}
}

func TestOpenRedirectTemplate(t *testing.T) {
	src, err := OpenRedirectTemplate("Redir.Example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(src, "admiral.com") {
		t.Error("template still hardcodes admiral.com")
	}
	d := parse(t, src)

	for _, h := range []string{
		"HTTP/1.1 302 Found\r\nLocation: https://redir.example/\r\n",
		"HTTP/1.1 302 Found\r\nlocation: //sub.redir.example\r\n",
	} {
		if len(matches(t, d, "header", h)) == 0 {
			t.Errorf("no match for %q", h)
		}
	}
	for _, h := range []string{
		"HTTP/1.1 302 Found\r\nLocation: https://redir.example.attacker.test/\r\n",
		"HTTP/1.1 302 Found\r\nLocation: /login?next=https://redir.example/\r\n",
	} {
		if got := matches(t, d, "header", h); len(got) > 0 {
			t.Errorf("%q matched %v", h, got)
		}
	}
	if len(matches(t, d, "body", `<script>window.location = "https://redir.example/";</script>`)) == 0 {
		t.Error("JS redirect not matched")
	}
	if got := matches(t, d, "body", `<a href="/?next=https://redir.example">x</a>`); len(got) > 0 {
		t.Errorf("echoed URL matched %v", got)
	}

	for _, bad := range []string{"", "a b", "x'y", "evil.test/path"} {
		if _, err := OpenRedirectTemplate(bad); err == nil {
			t.Errorf("host %q accepted", bad)
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Regression: the description listed the -v values unquoted, so ": " in one
// made the template invalid and " #" cut the text off.
func TestInjectionTemplateQuotesValues(t *testing.T) {
	src, err := InjectionTemplate([]string{"x: zqmark", "'zqmark' #1"})
	if err != nil {
		t.Fatal(err)
	}
	parse(t, src)
	var d struct{ Info struct{ Description string } }
	if err := yaml.Unmarshal([]byte(src), &d); err != nil {
		t.Fatal(err)
	}
	if want := "(x: zqmark 'zqmark' #1) reflected"; !strings.Contains(d.Info.Description, want) {
		t.Errorf("description = %q, want it to contain %q", d.Info.Description, want)
	}
}
