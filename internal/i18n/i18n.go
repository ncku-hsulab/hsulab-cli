// Package i18n picks the language of the CLI's own messages and holds them in two languages:
// Traditional Chinese (zh-Hant) and English. The system locale decides; HSULAB_LANG overrides it.
//
// Only text for people is translated. Command names, flags, error codes, exit statuses and
// JSON/YAML output stay English and stable. Messages from the Portal and the website are shown
// as the server wrote them.
//
// Each package keeps its messages in one Catalog registered at init, so a test can check every
// message for both languages and matching format verbs (see All).
package i18n

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
)

// Lang is a supported message language.
type Lang int

const (
	English Lang = iota
	Chinese
)

func (l Lang) String() string {
	if l == Chinese {
		return "zh-Hant"
	}
	return "en"
}

// Text is one message in both languages. Both are fmt formats with the same verbs.
type Text struct {
	En string
	Zh string
}

// In returns the message in lang.
func (t Text) In(lang Lang) string {
	if lang == Chinese && t.Zh != "" {
		return t.Zh
	}
	return t.En
}

// Catalog maps message keys to texts.
type Catalog map[string]Text

var (
	registryMu sync.Mutex
	registry   = map[string]Catalog{}
)

// Register records a package's catalog under name and returns it. Names are unique.
func Register(name string, c Catalog) Catalog {
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, dup := registry[name]; dup {
		panic("i18n: catalog " + name + " registered twice")
	}
	registry[name] = c
	return c
}

// Entry is one registered message, for tests.
type Entry struct {
	Catalog, Key string
	Text         Text
}

// All lists every registered message, sorted.
func All() []Entry {
	registryMu.Lock()
	defer registryMu.Unlock()
	var out []Entry
	for name, c := range registry {
		for key, text := range c {
			out = append(out, Entry{Catalog: name, Key: key, Text: text})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Catalog != out[j].Catalog {
			return out[i].Catalog < out[j].Catalog
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// T formats the message key in the current language. An unknown key is returned as is, so a
// missing entry shows up in output rather than crashing.
func (c Catalog) T(key string, args ...any) string {
	text, ok := c[key]
	if !ok {
		return key
	}
	format := text.In(Current())
	if len(args) == 0 {
		return format
	}
	return fmt.Sprintf(format, args...)
}

var (
	langOnce sync.Once
	lang     Lang
	override *Lang
	langMu   sync.RWMutex
)

// Current is the language of this process: HSULAB_LANG, then LC_ALL, LC_MESSAGES and LANG,
// then (on Windows) the user's display language. Anything starting with "zh" is Chinese;
// everything else, and no locale at all, is English.
//
// Test binaries ignore the environment and use Chinese unless a test calls Set, so test
// expectations do not depend on the runner's locale.
func Current() Lang {
	langMu.RLock()
	if override != nil {
		l := *override
		langMu.RUnlock()
		return l
	}
	langMu.RUnlock()
	langOnce.Do(func() {
		if testing.Testing() {
			lang = Chinese
			return
		}
		lang = Detect(os.Getenv, systemLanguage)
	})
	return lang
}

// Set forces the language and returns a function that restores the previous choice. Tests use it.
func Set(l Lang) (restore func()) {
	langMu.Lock()
	defer langMu.Unlock()
	previous := override
	override = &l
	return func() {
		langMu.Lock()
		defer langMu.Unlock()
		override = previous
	}
}

// Detect chooses the language from environment variables (getenv) and, when none names a
// locale, the operating system's display language (system, "" when unknown).
func Detect(getenv func(string) string, system func() string) Lang {
	for _, key := range []string{"HSULAB_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if value := strings.TrimSpace(getenv(key)); value != "" {
			return fromLocale(value)
		}
	}
	if system != nil {
		if value := system(); value != "" {
			return fromLocale(value)
		}
	}
	return English
}

// fromLocale maps a POSIX locale (zh_TW.UTF-8), a BCP 47 tag (zh-Hant-TW) or a bare language.
func fromLocale(value string) Lang {
	if strings.HasPrefix(strings.ToLower(value), "zh") {
		return Chinese
	}
	return English
}

// Problems lists registered messages that miss a language or whose two formats use different
// verbs. A test of a binary that links every command calls it.
func Problems() []string {
	var out []string
	for _, e := range All() {
		name := e.Catalog + "." + e.Key
		switch {
		case strings.TrimSpace(e.Text.En) == "":
			out = append(out, name+": no English text")
		case strings.TrimSpace(e.Text.Zh) == "":
			out = append(out, name+": no Chinese text")
		case strings.Join(verbs(e.Text.En), " ") != strings.Join(verbs(e.Text.Zh), " "):
			out = append(out, fmt.Sprintf("%s: verbs differ: en %v, zh %v", name, verbs(e.Text.En), verbs(e.Text.Zh)))
		}
	}
	return out
}

// verbs lists the fmt verbs of format in order ("%%" excluded).
func verbs(format string) []string {
	var out []string
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		j := i + 1
		for j < len(format) && strings.ContainsRune("+-# 0123456789.[]*", rune(format[j])) {
			j++
		}
		if j < len(format) {
			if format[j] != '%' {
				out = append(out, format[i:j+1])
			}
			i = j
		}
	}
	return out
}
