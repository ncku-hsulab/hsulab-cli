//go:build !windows

package i18n

// systemLanguage has nothing beyond the environment variables on Unix.
func systemLanguage() string { return "" }

// PrepareConsole does nothing: Unix terminals take UTF-8 as written.
func PrepareConsole() (restore func()) { return func() {} }
