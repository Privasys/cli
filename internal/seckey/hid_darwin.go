// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

//go:build darwin

package seckey

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
)

// FIDO security keys on macOS, through IOKit's HID manager, called without
// cgo (the release is built with CGO_ENABLED=0). macOS asks for no
// permission to open a FIDO HID device. Input reports arrive through a
// callback on the run loop of the thread that opened the device, so a device
// is used only from the goroutine that opened it, locked to its thread.

// New returns access to the security keys plugged in, over CTAP2.
func New() (Key, error) {
	if err := loadIOKit(); err != nil {
		return nil, err
	}
	return ctapKey{devices: darwinDevices, askPIN: askPINOnTerminal, notify: notifyOnTerminal}, nil
}

const (
	kCFNumberSInt32Type    = 3
	kCFStringEncodingUTF8  = 0x08000100
	kIOHIDReportTypeOutput = 1
	kIOReturnSuccess       = 0
	kIOHIDOptionsTypeNone  = 0
	fidoUsagePage          = 0xF1D0
	fidoUsage              = 0x01
	runLoopHandledSource   = 4 // kCFRunLoopRunHandledSource
	runLoopFinished        = 1 // kCFRunLoopRunFinished
	runLoopMaxSliceSeconds = 0.25
)

var (
	iokitOnce sync.Once
	iokitErr  error

	cfRelease                  func(cf uintptr)
	cfStringCreateWithCString  func(alloc uintptr, s string, enc uint32) uintptr
	cfNumberCreate             func(alloc uintptr, typ int, value unsafe.Pointer) uintptr
	cfDictionaryCreateMutable  func(alloc uintptr, capacity int, keyCB, valueCB uintptr) uintptr
	cfDictionarySetValue       func(dict, key, value uintptr)
	cfSetGetCount              func(set uintptr) int
	cfSetGetValues             func(set uintptr, values unsafe.Pointer)
	cfRunLoopGetCurrent        func() uintptr
	cfRunLoopRunInMode         func(mode uintptr, seconds float64, returnAfterSourceHandled bool) int32
	ioHIDManagerCreate         func(alloc uintptr, options uint32) uintptr
	ioHIDManagerSetDeviceMatch func(manager, matching uintptr)
	ioHIDManagerCopyDevices    func(manager uintptr) uintptr
	ioHIDDeviceOpen            func(dev uintptr, options uint32) int32
	ioHIDDeviceClose           func(dev uintptr, options uint32) int32
	ioHIDDeviceSetReport       func(dev uintptr, typ int32, reportID int, report unsafe.Pointer, length int) int32
	ioHIDDeviceRegisterInput   func(dev uintptr, report unsafe.Pointer, length int, callback, context uintptr)
	ioHIDDeviceSchedule        func(dev, runLoop, mode uintptr)
	ioHIDDeviceUnschedule      func(dev, runLoop, mode uintptr)

	kCFRunLoopDefaultMode uintptr
	keyCallBacks          uintptr // &kCFTypeDictionaryKeyCallBacks
	valueCallBacks        uintptr // &kCFTypeDictionaryValueCallBacks
	inputCallback         uintptr

	openDevices   = map[uintptr]*macHID{}
	openDevicesMu sync.Mutex
	nextContext   uintptr
)

func loadIOKit() error {
	iokitOnce.Do(func() {
		defer func() {
			if r := recover(); r != nil {
				iokitErr = fmt.Errorf("load IOKit: %v", r)
			}
		}()
		cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			iokitErr = fmt.Errorf("load CoreFoundation: %w", err)
			return
		}
		io, err := purego.Dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			iokitErr = fmt.Errorf("load IOKit: %w", err)
			return
		}
		purego.RegisterLibFunc(&cfRelease, cf, "CFRelease")
		purego.RegisterLibFunc(&cfStringCreateWithCString, cf, "CFStringCreateWithCString")
		purego.RegisterLibFunc(&cfNumberCreate, cf, "CFNumberCreate")
		purego.RegisterLibFunc(&cfDictionaryCreateMutable, cf, "CFDictionaryCreateMutable")
		purego.RegisterLibFunc(&cfDictionarySetValue, cf, "CFDictionarySetValue")
		purego.RegisterLibFunc(&cfSetGetCount, cf, "CFSetGetCount")
		purego.RegisterLibFunc(&cfSetGetValues, cf, "CFSetGetValues")
		purego.RegisterLibFunc(&cfRunLoopGetCurrent, cf, "CFRunLoopGetCurrent")
		purego.RegisterLibFunc(&cfRunLoopRunInMode, cf, "CFRunLoopRunInMode")
		purego.RegisterLibFunc(&ioHIDManagerCreate, io, "IOHIDManagerCreate")
		purego.RegisterLibFunc(&ioHIDManagerSetDeviceMatch, io, "IOHIDManagerSetDeviceMatching")
		purego.RegisterLibFunc(&ioHIDManagerCopyDevices, io, "IOHIDManagerCopyDevices")
		purego.RegisterLibFunc(&ioHIDDeviceOpen, io, "IOHIDDeviceOpen")
		purego.RegisterLibFunc(&ioHIDDeviceClose, io, "IOHIDDeviceClose")
		purego.RegisterLibFunc(&ioHIDDeviceSetReport, io, "IOHIDDeviceSetReport")
		purego.RegisterLibFunc(&ioHIDDeviceRegisterInput, io, "IOHIDDeviceRegisterInputReportCallback")
		purego.RegisterLibFunc(&ioHIDDeviceSchedule, io, "IOHIDDeviceScheduleWithRunLoop")
		purego.RegisterLibFunc(&ioHIDDeviceUnschedule, io, "IOHIDDeviceUnscheduleFromRunLoop")
		mode, err := purego.Dlsym(cf, "kCFRunLoopDefaultMode")
		if err != nil {
			iokitErr = err
			return
		}
		kCFRunLoopDefaultMode = *(*uintptr)(ptr(mode))
		if keyCallBacks, err = purego.Dlsym(cf, "kCFTypeDictionaryKeyCallBacks"); err != nil {
			iokitErr = err
			return
		}
		if valueCallBacks, err = purego.Dlsym(cf, "kCFTypeDictionaryValueCallBacks"); err != nil {
			iokitErr = err
			return
		}
		inputCallback = purego.NewCallback(onInputReport)
	})
	return iokitErr
}

// onInputReport is IOKit's IOHIDReportCallback: (context, result, sender,
// type, reportID, report, reportLength).
func onInputReport(context, result, sender, typ, reportID, report, length uintptr) {
	openDevicesMu.Lock()
	d := openDevices[context]
	openDevicesMu.Unlock()
	if d == nil || int32(result) != kIOReturnSuccess || report == 0 || length == 0 {
		return
	}
	b := make([]byte, int(length))
	copy(b, unsafe.Slice((*byte)(ptr(report)), int(length)))
	select {
	case d.in <- b:
	default: // a full queue: the oldest unread report is enough to resync
	}
}

// ptr turns an address IOKit or CoreFoundation gave us into a pointer: memory
// outside Go's heap, which the garbage collector never moves or frees.
func ptr(addr uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&addr)) }

func cfNumber(v int32) uintptr {
	return cfNumberCreate(0, kCFNumberSInt32Type, unsafe.Pointer(&v))
}

func darwinDevices() ([]hidDevice, error) {
	mgr := ioHIDManagerCreate(0, kIOHIDOptionsTypeNone)
	if mgr == 0 {
		return nil, errors.New("IOKit: no HID manager")
	}
	defer cfRelease(mgr)
	match := cfDictionaryCreateMutable(0, 2, keyCallBacks, valueCallBacks)
	kPage := cfStringCreateWithCString(0, "PrimaryUsagePage", kCFStringEncodingUTF8)
	kUsage := cfStringCreateWithCString(0, "PrimaryUsage", kCFStringEncodingUTF8)
	vPage, vUsage := cfNumber(fidoUsagePage), cfNumber(fidoUsage)
	cfDictionarySetValue(match, kPage, vPage)
	cfDictionarySetValue(match, kUsage, vUsage)
	for _, r := range []uintptr{kPage, kUsage, vPage, vUsage} {
		cfRelease(r)
	}
	ioHIDManagerSetDeviceMatch(mgr, match)
	cfRelease(match)
	set := ioHIDManagerCopyDevices(mgr)
	if set == 0 {
		return nil, nil
	}
	defer cfRelease(set)
	n := cfSetGetCount(set)
	if n <= 0 {
		return nil, nil
	}
	refs := make([]uintptr, n)
	cfSetGetValues(set, unsafe.Pointer(&refs[0]))
	var devs []hidDevice
	for _, ref := range refs {
		if d, err := openMacHID(ref); err == nil {
			devs = append(devs, d)
		}
	}
	return devs, nil
}

type macHID struct {
	ref     uintptr
	ctx     uintptr
	loop    uintptr
	buf     []byte // IOKit writes each input report here; kept alive
	in      chan []byte
	writeTo []byte
}

func openMacHID(ref uintptr) (*macHID, error) {
	if r := ioHIDDeviceOpen(ref, kIOHIDOptionsTypeNone); r != kIOReturnSuccess {
		return nil, fmt.Errorf("open the security key: IOReturn 0x%x", uint32(r))
	}
	runtime.LockOSThread()
	d := &macHID{ref: ref, buf: make([]byte, reportSize), in: make(chan []byte, 64), loop: cfRunLoopGetCurrent()}
	openDevicesMu.Lock()
	nextContext++
	d.ctx = nextContext
	openDevices[d.ctx] = d
	openDevicesMu.Unlock()
	ioHIDDeviceRegisterInput(ref, unsafe.Pointer(&d.buf[0]), len(d.buf), inputCallback, d.ctx)
	ioHIDDeviceSchedule(ref, d.loop, kCFRunLoopDefaultMode)
	return d, nil
}

func (d *macHID) Write(report []byte) error {
	d.writeTo = append(d.writeTo[:0], report...)
	if r := ioHIDDeviceSetReport(d.ref, kIOHIDReportTypeOutput, 0, unsafe.Pointer(&d.writeTo[0]), len(d.writeTo)); r != kIOReturnSuccess {
		return fmt.Errorf("write to the security key: IOReturn 0x%x", uint32(r))
	}
	return nil
}

func (d *macHID) Read(timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		select {
		case b := <-d.in:
			return b, nil
		default:
		}
		left := time.Until(deadline)
		if left <= 0 {
			return nil, errTimeout
		}
		slice := min(left.Seconds(), runLoopMaxSliceSeconds)
		if r := cfRunLoopRunInMode(kCFRunLoopDefaultMode, slice, true); r == runLoopFinished {
			// Nothing is scheduled on this thread's run loop any more.
			return nil, errors.New("read from the security key: it was unplugged")
		}
	}
}

func (d *macHID) Close() error {
	ioHIDDeviceUnschedule(d.ref, d.loop, kCFRunLoopDefaultMode)
	ioHIDDeviceRegisterInput(d.ref, unsafe.Pointer(&d.buf[0]), len(d.buf), 0, 0)
	ioHIDDeviceClose(d.ref, kIOHIDOptionsTypeNone)
	openDevicesMu.Lock()
	delete(openDevices, d.ctx)
	openDevicesMu.Unlock()
	runtime.UnlockOSThread()
	runtime.KeepAlive(d.buf)
	return nil
}
