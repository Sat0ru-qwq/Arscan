package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ntdll             = syscall.NewLazyDLL("ntdll.dll")
	rtlGetVersion     = ntdll.NewProc("RtlGetVersion")
	kernel32Sys       = syscall.NewLazyDLL("kernel32.dll")
	procGetComputerNameW = kernel32Sys.NewProc("GetComputerNameW")
	advapi32          = syscall.NewLazyDLL("advapi32.dll")
	procGetUserNameW  = advapi32.NewProc("GetUserNameW")
)

const windowsMAX_PATH = 260

type OSVERSIONINFOEXW struct {
	dwOSVersionInfoSize uint32
	dwMajorVersion      uint32
	dwMinorVersion      uint32
	dwBuildNumber       uint32
	dwPlatformId        uint32
	szCSDVersion        [128]uint16
	wServicePackMajor   uint16
	wServicePackMinor   uint16
	wSuiteMask          uint16
	wProductType        byte
	wReserved           byte
}

func runSystem(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}

	switch sub {
	case "":
		fmt.Println("=== System Information ==================")
		printOSVersion()
		printComputerName()
		printCurrentUser()
		printEnv()
		printWhoami()
	case "os":
		printOSVersion()
	case "hostname":
		printComputerName()
	case "user":
		printCurrentUser()
	case "env":
		printEnv()
	case "whoami":
		printWhoami()
	default:
		fmt.Printf("Unknown system subcommand: %s\n", sub)
	}
}

func printOSVersion() {
	var vi OSVERSIONINFOEXW
	vi.dwOSVersionInfoSize = uint32(unsafe.Sizeof(vi))
	ret, _, _ := rtlGetVersion.Call(uintptr(unsafe.Pointer(&vi)))
	if ret == 0 {
		edition := "Unknown"
		switch vi.wProductType {
		case 1:
			edition = "Workstation"
		case 2:
			edition = "Domain Controller"
		case 3:
			edition = "Server"
		}
		fmt.Printf("OS Version: Windows %d.%d (Build %d) [%s]\n",
			vi.dwMajorVersion, vi.dwMinorVersion, vi.dwBuildNumber, edition)
	}
}

func printComputerName() {
	name, err := getComputerName()
	if err == nil {
		fmt.Printf("Computer Name: %s\n", name)
	} else {
		if h, e := os.Hostname(); e == nil {
			fmt.Printf("Computer Name: %s (os.Hostname)\n", h)
		}
	}
}

func printCurrentUser() {
	username, err := getUserName()
	if err == nil {
		fmt.Printf("Current User: %s\n", username)
	}
}

func printEnv() {
	fmt.Printf("COMPUTERNAME : %s\n", os.Getenv("COMPUTERNAME"))
	fmt.Printf("USERNAME     : %s\n", os.Getenv("USERNAME"))
	fmt.Printf("USERDOMAIN   : %s\n", os.Getenv("USERDOMAIN"))
	fmt.Printf("LOGONSERVER  : %s\n", os.Getenv("LOGONSERVER"))
	fmt.Printf("USERPROFILE  : %s\n", os.Getenv("USERPROFILE"))
	fmt.Printf("HOMEDRIVE    : %s\n", os.Getenv("HOMEDRIVE"))
	fmt.Printf("SYSTEMROOT   : %s\n", os.Getenv("SYSTEMROOT"))
}

func printWhoami() {
	fmt.Println("--- whoami /all (Win32 API) ---")

	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		fmt.Printf("  [err] OpenProcessToken: %v\n", err)
		return
	}
	defer token.Close()

	printTokenUser(token)
	printTokenGroups(token)
	printTokenPrivs(token)
}

func printTokenUser(token windows.Token) {
	tu, err := token.GetTokenUser()
	if err != nil {
		fmt.Printf("  [err] GetTokenUser: %v\n", err)
		return
	}
	sid := tu.User.Sid
	account, domain, _, err := sid.LookupAccount("")
	if err == nil {
		fmt.Printf("  User Name : %s\\%s\n", domain, account)
	}
	fmt.Printf("  User SID  : %s\n", sid.String())
}

func printTokenGroups(token windows.Token) {
	tg, err := token.GetTokenGroups()
	if err != nil {
		fmt.Printf("  [err] GetTokenGroups: %v\n", err)
		return
	}
	groups := tg.AllGroups()
	fmt.Printf("  Groups    : %d\n", len(groups))
	for i, g := range groups {
		if i >= 20 {
			fmt.Printf("    ... and %d more\n", len(groups)-20)
			break
		}
		sid := g.Sid
		sidStr := sid.String()
		account, _, _, _ := sid.LookupAccount("")
		if account != "" {
			fmt.Printf("    %s (%s)\n", account, sidStr)
		} else {
			fmt.Printf("    %s\n", sidStr)
		}
	}
}

func printTokenPrivs(token windows.Token) {
	var size uint32
	windows.GetTokenInformation(token, windows.TokenPrivileges, nil, 0, &size)
	if size == 0 {
		return
	}
	buf := make([]byte, size)
	if err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buf[0], size, &size); err != nil {
		fmt.Printf("  [err] GetTokenInformation: %v\n", err)
		return
	}

	tp := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
	fmt.Printf("  Privileges: %d\n", tp.PrivilegeCount)
	for _, priv := range tp.AllPrivileges() {
		var nameLen uint32
		procLookupPrivilegeNameW.Call(0, uintptr(unsafe.Pointer(&priv.Luid)), 0, uintptr(unsafe.Pointer(&nameLen)))
		if nameLen == 0 {
			continue
		}
		nameBuf := make([]uint16, nameLen+1)
		procLookupPrivilegeNameW.Call(0, uintptr(unsafe.Pointer(&priv.Luid)),
			uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen)))
		name := syscall.UTF16ToString(nameBuf)
		state := "Disabled"
		if priv.Attributes&windows.SE_PRIVILEGE_ENABLED != 0 {
			state = "Enabled"
		} else if priv.Attributes&windows.SE_PRIVILEGE_ENABLED_BY_DEFAULT != 0 {
			state = "Enabled (Default)"
		}
		fmt.Printf("    %-45s %s\n", name, state)
	}
}

func getComputerName() (string, error) {
	buf := make([]uint16, windowsMAX_PATH)
	n := uint32(len(buf))
	ret, _, err := procGetComputerNameW.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&n)),
	)
	if ret == 0 {
		return "", err
	}
	return syscall.UTF16ToString(buf[:n]), nil
}

func getUserName() (string, error) {
	buf := make([]uint16, 256)
	n := uint32(len(buf))
	ret, _, err := procGetUserNameW.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&n)),
	)
	if ret == 0 {
		return "", err
	}
	if n > 0 {
		n--
	}
	return syscall.UTF16ToString(buf[:n]), nil
}

func indent(text, prefix string) string {
	lines := strings.Split(text, "\n")
	for i := range lines {
		if lines[i] != "" {
			lines[i] = prefix + lines[i]
		}
	}
	return strings.Join(lines, "\n")
}
