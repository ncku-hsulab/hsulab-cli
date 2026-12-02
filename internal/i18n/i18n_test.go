package i18n

import (
	"strings"
	"testing"
)

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestDetect(t *testing.T) {
	cases := []struct {
		name   string
		env    map[string]string
		system string
		want   Lang
	}{
		{"nothing set", nil, "", English},
		{"LANG zh_TW", map[string]string{"LANG": "zh_TW.UTF-8"}, "", Chinese},
		{"LANG zh_CN", map[string]string{"LANG": "zh_CN.UTF-8"}, "", Chinese},
		{"LANG en_US", map[string]string{"LANG": "en_US.UTF-8"}, "zh", English},
		{"LANG C", map[string]string{"LANG": "C"}, "", English},
		{"LC_ALL beats LANG", map[string]string{"LC_ALL": "en_US.UTF-8", "LANG": "zh_TW.UTF-8"}, "", English},
		{"LC_MESSAGES beats LANG", map[string]string{"LC_MESSAGES": "zh_TW.UTF-8", "LANG": "en_US.UTF-8"}, "", Chinese},
		{"HSULAB_LANG beats all", map[string]string{"HSULAB_LANG": "en", "LC_ALL": "zh_TW.UTF-8"}, "zh", English},
		{"HSULAB_LANG zh-Hant", map[string]string{"HSULAB_LANG": "zh-Hant", "LANG": "en_US.UTF-8"}, "", Chinese},
		{"Windows display language", nil, "zh", Chinese},
		{"Windows English", nil, "en", English},
		{"BCP 47 tag", map[string]string{"LANG": "ZH-hant-TW"}, "", Chinese},
	}
	for _, c := range cases {
		if got := Detect(env(c.env), func() string { return c.system }); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCatalogFormatsInTheCurrentLanguage(t *testing.T) {
	c := Catalog{"hello": {En: "hello %s", Zh: "你好 %s"}}
	restore := Set(English)
	if got := c.T("hello", "Ada"); got != "hello Ada" {
		t.Fatalf("en: %q", got)
	}
	restore()
	defer Set(Chinese)()
	if got := c.T("hello", "Ada"); got != "你好 Ada" {
		t.Fatalf("zh: %q", got)
	}
	if got := c.T("missing"); got != "missing" {
		t.Fatalf("missing key: %q", got)
	}
}

func TestTestsDefaultToChinese(t *testing.T) {
	if Current() != Chinese {
		t.Fatal("test binaries must not depend on the runner's locale")
	}
}

func TestVerbs(t *testing.T) {
	if got := strings.Join(verbs("%s has %d%% of %-5v and %[1]q"), " "); got != "%s %d %-5v %[1]q" {
		t.Fatalf("verbs: %q", got)
	}
}
