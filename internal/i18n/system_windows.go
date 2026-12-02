//go:build windows

package i18n

import (
	"os"

	"golang.org/x/sys/windows"
)

var (
	kernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	procGetUserDefaultUILanguage = kernel32.NewProc("GetUserDefaultUILanguage")
	procSetConsoleOutputCP       = kernel32.NewProc("SetConsoleOutputCP")
	procSetConsoleCP             = kernel32.NewProc("SetConsoleCP")
)

// langChinese is the primary language ID of every Chinese LANGID (zh-TW, zh-CN, zh-HK, ...).
const langChinese = 0x04

// systemLanguage is the user's Windows display language: "zh" or "en".
func systemLanguage() string {
	if procGetUserDefaultUILanguage.Find() != nil {
		return ""
	}
	id, _, _ := procGetUserDefaultUILanguage.Call()
	if id&0x3ff == langChinese {
		return "zh"
	}
	return "en"
}

// codePageUTF8 is CP_UTF8.
const codePageUTF8 = 65001

// PrepareConsole switches the attached console to UTF-8 for this process's lifetime, so
// Chinese text and symbols such as → and ✓ render instead of question marks on consoles that
// still use a legacy code page (950 on Traditional Chinese Windows, 437 on English Windows).
// Output that goes to a file or a pipe is UTF-8 already and needs nothing. The previous code
// page is restored by the returned function.
func PrepareConsole() (restore func()) {
	if !isConsole(os.Stdout) && !isConsole(os.Stderr) {
		return func() {}
	}
	previousOut, errOut := windows.GetConsoleOutputCP()
	previousIn, errIn := windows.GetConsoleCP()
	if procSetConsoleOutputCP.Find() != nil {
		return func() {}
	}
	_, _, _ = procSetConsoleOutputCP.Call(codePageUTF8)
	_, _, _ = procSetConsoleCP.Call(codePageUTF8)
	return func() {
		if errOut == nil {
			_, _, _ = procSetConsoleOutputCP.Call(uintptr(previousOut))
		}
		if errIn == nil {
			_, _, _ = procSetConsoleCP.Call(uintptr(previousIn))
		}
	}
}

func isConsole(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}
