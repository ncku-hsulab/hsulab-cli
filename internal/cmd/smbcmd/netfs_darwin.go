package smbcmd

import (
	"bytes"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/ebitengine/purego"
)

// netFS is the part of NetFS and CoreFoundation that one mount needs, loaded without cgo (releases build without it).
type netFS struct {
	str       func(alloc uintptr, s string, encoding uint32) uintptr
	url       func(alloc, s, base uintptr) uintptr
	dict      func(alloc uintptr, capacity int, keys, values uintptr) uintptr
	set       func(dict, key, value uintptr)
	count     func(array uintptr) int
	at        func(array uintptr, i int) uintptr
	cstr      func(s uintptr, buffer *byte, size int, encoding uint32) bool
	release   func(ref uintptr)
	mount     func(url, path, user, password, open, options uintptr, points *uintptr) int32
	keys      uintptr
	values    uintptr
	boolTrue  uintptr
	available bool
}

const utf8Encoding = 0x08000100

var loadNetFS = sync.OnceValue(func() (n netFS) {
	const frameworks = "/System/Library/Frameworks/"
	cf, err := purego.Dlopen(frameworks+"CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return n
	}
	fs, err := purego.Dlopen(frameworks+"NetFS.framework/NetFS", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return n
	}
	purego.RegisterLibFunc(&n.str, cf, "CFStringCreateWithCString")
	purego.RegisterLibFunc(&n.url, cf, "CFURLCreateWithString")
	purego.RegisterLibFunc(&n.dict, cf, "CFDictionaryCreateMutable")
	purego.RegisterLibFunc(&n.set, cf, "CFDictionarySetValue")
	purego.RegisterLibFunc(&n.count, cf, "CFArrayGetCount")
	purego.RegisterLibFunc(&n.at, cf, "CFArrayGetValueAtIndex")
	purego.RegisterLibFunc(&n.cstr, cf, "CFStringGetCString")
	purego.RegisterLibFunc(&n.release, cf, "CFRelease")
	purego.RegisterLibFunc(&n.mount, fs, "NetFSMountURLSync")
	var errKeys, errValues, errTrue error
	n.keys, errKeys = purego.Dlsym(cf, "kCFTypeDictionaryKeyCallBacks")
	n.values, errValues = purego.Dlsym(cf, "kCFTypeDictionaryValueCallBacks")
	symbol, errTrue := purego.Dlsym(cf, "kCFBooleanTrue")
	if errKeys != nil || errValues != nil || errTrue != nil {
		return n
	}
	n.boolTrue = **(**uintptr)(unsafe.Pointer(&symbol)) //nolint:gosec // the symbol is a pointer variable in CoreFoundation
	n.available = true
	return n
})

// mountNetFS mounts url under /Volumes as Finder does, without any dialog. The mount is soft: when the machine goes
// away, programs get an error instead of waiting forever.
func mountNetFS(url, account, password string) (string, int) {
	n := loadNetFS()
	if !n.available {
		return "", int(syscall.ENOTSUP)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var refs []uintptr
	keep := func(ref uintptr) uintptr {
		if ref != 0 {
			refs = append(refs, ref)
		}
		return ref
	}
	defer func() {
		for _, ref := range refs {
			n.release(ref)
		}
	}()
	str := func(s string) uintptr { return keep(n.str(0, s, utf8Encoding)) }
	address, user, secret := str(url), str(account), str(password)
	if address == 0 || user == 0 || secret == 0 {
		return "", int(syscall.EINVAL)
	}
	target := keep(n.url(0, address, 0))
	if target == 0 {
		return "", int(syscall.EINVAL)
	}
	open := keep(n.dict(0, 0, n.keys, n.values))
	n.set(open, str("UIOption"), str("NoUI"))
	options := keep(n.dict(0, 0, n.keys, n.values))
	n.set(options, str("SoftMount"), n.boolTrue)
	var points uintptr
	code := n.mount(target, 0, user, secret, open, options, &points)
	keep(points)
	if points == 0 || n.count(points) == 0 {
		return "", int(code)
	}
	buffer := make([]byte, 1024)
	if !n.cstr(n.at(points, 0), &buffer[0], len(buffer), utf8Encoding) {
		return "", int(syscall.EINVAL)
	}
	path, _, _ := bytes.Cut(buffer, []byte{0})
	return string(path), int(code)
}
