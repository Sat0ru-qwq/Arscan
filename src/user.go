package main

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// netapi32
var (
	netapi32 = syscall.NewLazyDLL("netapi32.dll")

	procNetUserEnum                 = netapi32.NewProc("NetUserEnum")
	procNetLocalGroupGetMembers     = netapi32.NewProc("NetLocalGroupGetMembers")
	procNetApiBufferFree            = netapi32.NewProc("NetApiBufferFree")
	procNetUserModalsGet            = netapi32.NewProc("NetUserModalsGet")
)

// advapi32 (privilege lookup)
var (
	modAdvapi32             = syscall.NewLazyDLL("advapi32.dll")
	procOpenProcessToken    = modAdvapi32.NewProc("OpenProcessToken")
	procGetTokenInformation = modAdvapi32.NewProc("GetTokenInformation")
	procLookupPrivilegeNameW = modAdvapi32.NewProc("LookupPrivilegeNameW")
)

// wtsapi32
var (
	modWtsapi32                    = syscall.NewLazyDLL("wtsapi32.dll")
	procWTSOpenServerW             = modWtsapi32.NewProc("WTSOpenServerW")
	procWTSCloseServer             = modWtsapi32.NewProc("WTSCloseServer")
	procWTSEnumerateSessionsW      = modWtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSQuerySessionInformationW = modWtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory              = modWtsapi32.NewProc("WTSFreeMemory")
)

const (
	MAX_PREFERRED_LENGTH    = 0xFFFFFFFF
	FILTER_NORMAL_ACCOUNT   = 0x00000002

	TOKEN_QUERY = 0x0008

	TokenPrivilegesInfoClass = 3

	SE_PRIVILEGE_ENABLED            = 0x00000002
	SE_PRIVILEGE_ENABLED_BY_DEFAULT = 0x00000001

	WTS_CURRENT_SERVER_HANDLE = 0

	WTSUserName       = 5
	WTSClientAddress  = 14
	WTSConnectState   = 7
)

type LUID struct {
	LowPart  uint32
	HighPart int32
}

type LUIDAndAttributes struct {
	Luid       LUID
	Attributes uint32
}

type TokenPrivileges struct {
	PrivilegeCount uint32
	Privileges     [1]LUIDAndAttributes
}

type WTS_SESSION_INFO struct {
	SessionId      uint32
	WinStationName *uint16
	State          uint32
}

const (
	WTSActive        = 0
	WTSConnected     = 1
	WTSDisconnected  = 4
	WTSIdle          = 6
	WTSListen        = 7
)

var sessionStateNames = map[uint32]string{
	0: "Active", 1: "Connected", 4: "Disconnected",
	6: "Idle", 7: "Listen",
}

// ---- Dispatcher ----

func runUser(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}

	switch sub {
	case "":
		fmt.Println("=== User & Privilege Information ========")
		printLocalUsers()
		printAdminGroup()
		printPrivileges()
		printLoggedUsers()
		printPasswordPolicy()
	case "list":
		printLocalUsers()
	case "admins":
		printAdminGroup()
	case "privs":
		printPrivileges()
	case "sessions":
		printLoggedUsers()
	case "policy":
		printPasswordPolicy()
	default:
		fmt.Printf("Unknown user subcommand: %s\n", sub)
	}
}

// ---- NetUserEnum (existing) ----

func printLocalUsers() {
	fmt.Println("--- Local Users (NetUserEnum) ---")
	users, err := enumLocalUsers()
	if err != nil {
		fmt.Printf("[err] NetUserEnum: %v\n", err)
		return
	}
	for _, u := range users {
		fmt.Println(u)
	}
}

func printAdminGroup() {
	fmt.Println("--- Administrators Group ---")
	admins, err := enumAdminGroup()
	if err != nil {
		fmt.Printf("[err] NetLocalGroupGetMembers: %v\n", err)
		return
	}
	for _, a := range admins {
		fmt.Println(a)
	}
}

// ---- whoami /priv → OpenProcessToken + GetTokenInformation ----

func printPrivileges() {
	fmt.Println("--- Current Process Privileges (GetTokenInformation) ---")

	var hToken uintptr
	ret, _, _ := procOpenProcessToken.Call(uintptr(windows.CurrentProcess()), TOKEN_QUERY, uintptr(unsafe.Pointer(&hToken)))
	if ret == 0 {
		fmt.Printf("[err] OpenProcessToken: %d\n", ret)
		return
	}
	defer windows.CloseHandle(windows.Handle(hToken))

	// Get required buffer size
	var size uint32
	procGetTokenInformation.Call(hToken, TokenPrivilegesInfoClass, 0, 0, uintptr(unsafe.Pointer(&size)))
	if size == 0 {
		fmt.Println("  (no privilege info)")
		return
	}

	buf := make([]byte, size)
	ret, _, _ = procGetTokenInformation.Call(hToken, TokenPrivilegesInfoClass,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(size), uintptr(unsafe.Pointer(&size)))
	if ret == 0 {
		fmt.Printf("[err] GetTokenInformation: %d\n", ret)
		return
	}

	tp := (*TokenPrivileges)(unsafe.Pointer(&buf[0]))
	privileges := unsafe.Slice(&tp.Privileges[0], tp.PrivilegeCount)

	fmt.Printf("%-45s %s\n", "Privilege", "State")
	fmt.Println("------------------------------------------------------------")
	for _, priv := range privileges {
		// LookupPrivilegeNameW
		var nameLen uint32 = 0
		procLookupPrivilegeNameW.Call(0, uintptr(unsafe.Pointer(&priv.Luid)), 0, uintptr(unsafe.Pointer(&nameLen)))
		if nameLen == 0 {
			continue
		}
		nameBuf := make([]uint16, nameLen+1)
		procLookupPrivilegeNameW.Call(0, uintptr(unsafe.Pointer(&priv.Luid)),
			uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen)))

		name := syscall.UTF16ToString(nameBuf)

		state := "Disabled"
		if priv.Attributes&SE_PRIVILEGE_ENABLED != 0 {
			state = "Enabled"
		} else if priv.Attributes&SE_PRIVILEGE_ENABLED_BY_DEFAULT != 0 {
			state = "Enabled (Default)"
		}

		fmt.Printf("%-45s %s\n", name, state)
	}
}

// ---- net accounts → NetUserModalsGet ----

func printPasswordPolicy() {
	fmt.Println("--- Password Policy (NetUserModalsGet) ---")

	var buf0 uintptr
	ret, _, _ := procNetUserModalsGet.Call(0, 0, uintptr(unsafe.Pointer(&buf0))) // level 0
	if ret == 0 && buf0 != 0 {
		defer procNetApiBufferFree.Call(buf0)
		type UserModalsInfo0 struct {
			MinPasswdLen      uint32
			MaxPasswdAge      uint32 // seconds
			MinPasswdAge      uint32
			ForceLogoff       uint32
			PasswordHistLen   uint32
		}
		info := (*UserModalsInfo0)(unsafe.Pointer(buf0))
		fmt.Printf("  Minimum password length : %d\n", info.MinPasswdLen)
		fmt.Printf("  Password history length: %d\n", info.PasswordHistLen)
		if info.MaxPasswdAge == 0xFFFFFFFF {
			fmt.Printf("  Maximum password age   : (unlimited)\n")
		} else {
			days := info.MaxPasswdAge / 86400
			fmt.Printf("  Maximum password age   : %d day(s)\n", days)
		}
		if info.MinPasswdAge == 0 || info.MinPasswdAge == 0xFFFFFFFF {
			fmt.Printf("  Minimum password age   : 0 day(s)\n")
		} else {
			days := info.MinPasswdAge / 86400
			fmt.Printf("  Minimum password age   : %d day(s)\n", days)
		}
	} else {
		fmt.Printf("  (level 0 not available, error=%d)\n", ret)
	}

	// Level 3 for lockout info
	var buf3 uintptr
	ret, _, _ = procNetUserModalsGet.Call(0, 3, uintptr(unsafe.Pointer(&buf3)))
	if ret == 0 && buf3 != 0 {
		defer procNetApiBufferFree.Call(buf3)
		type UserModalsInfo3 struct {
			LockoutDuration          uint32
			LockoutObservationWindow uint32
			LockoutThreshold         uint32
			_                        uint32
		}
		info := (*UserModalsInfo3)(unsafe.Pointer(buf3))
		fmt.Printf("  Lockout threshold      : %d\n", info.LockoutThreshold)
		fmt.Printf("  Lockout duration       : %d minute(s)\n", info.LockoutDuration/60)
		fmt.Printf("  Lockout observation    : %d minute(s)\n", info.LockoutObservationWindow/60)
	}
}

// ---- query user → WTS* API ----

func querySessionString(hServer uintptr, sessionId uint32, infoClass uint32) string {
	var bufPtr uintptr
	var bytesReturned uint32
	ret, _, _ := procWTSQuerySessionInformationW.Call(hServer, uintptr(sessionId), uintptr(infoClass),
		uintptr(unsafe.Pointer(&bufPtr)), uintptr(unsafe.Pointer(&bytesReturned)))
	if ret == 0 || bufPtr == 0 {
		return ""
	}
	defer procWTSFreeMemory.Call(bufPtr)
	return ptrToString((*uint16)(unsafe.Pointer(bufPtr)))
}

func querySessionAddr(hServer uintptr, sessionId uint32) string {
	var bufPtr uintptr
	var bytesReturned uint32
	ret, _, _ := procWTSQuerySessionInformationW.Call(hServer, uintptr(sessionId), uintptr(WTSClientAddress),
		uintptr(unsafe.Pointer(&bufPtr)), uintptr(unsafe.Pointer(&bytesReturned)))
	if ret == 0 || bufPtr == 0 {
		return ""
	}
	defer procWTSFreeMemory.Call(bufPtr)

	// WTS_CLIENT_ADDRESS struct: AddressFamily (4 bytes) + Address (20 bytes)
	addrBytes := unsafe.Slice((*byte)(unsafe.Pointer(bufPtr)), bytesReturned)
	if len(addrBytes) < 8 {
		return ""
	}
	// Address starts at offset 4 (after AddressFamily)
	ip := addrBytes[4:8]
	return fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
}

// ---- Refactored logged users printer ----

func printLoggedUsers() {
	fmt.Println("--- Logged-in Users (WTS API) ---")

	var sessionInfoPtr uintptr
	var count uint32
	ret, _, _ := procWTSEnumerateSessionsW.Call(
		WTS_CURRENT_SERVER_HANDLE, 0, 1,
		uintptr(unsafe.Pointer(&sessionInfoPtr)),
		uintptr(unsafe.Pointer(&count)))
	if ret == 0 || sessionInfoPtr == 0 {
		fmt.Println("  (none / not available)")
		return
	}
	defer procWTSFreeMemory.Call(sessionInfoPtr)

	sessions := unsafe.Slice((*WTS_SESSION_INFO)(unsafe.Pointer(sessionInfoPtr)), count)

	fmt.Printf("%-15s %-15s %-25s %s\n", "SessionId", "State", "Username", "ClientAddr")
	for _, s := range sessions {
		stateName := sessionStateNames[s.State]
		if stateName == "" {
			stateName = fmt.Sprintf("State_%d", s.State)
		}

		userName := querySessionString(WTS_CURRENT_SERVER_HANDLE, s.SessionId, WTSUserName)
		clientAddr := querySessionAddr(WTS_CURRENT_SERVER_HANDLE, s.SessionId)

		if s.WinStationName != nil {
			winStation := ptrToString(s.WinStationName)
			fmt.Printf("%-15d %-15s %-25s %s (%s)\n",
				s.SessionId, stateName, userName, clientAddr, winStation)
		} else {
			fmt.Printf("%-15d %-15s %-25s %s\n",
				s.SessionId, stateName, userName, clientAddr)
		}
	}
}

// ---- Enum helpers (existing) ----

func enumLocalUsers() ([]string, error) {
	var buf uintptr
	var entriesRead, totalEntries uint32

	ret, _, _ := procNetUserEnum.Call(
		0, 0, FILTER_NORMAL_ACCOUNT,
		uintptr(unsafe.Pointer(&buf)),
		MAX_PREFERRED_LENGTH,
		uintptr(unsafe.Pointer(&entriesRead)),
		uintptr(unsafe.Pointer(&totalEntries)),
		0,
	)
	if ret != 0 {
		return nil, fmt.Errorf("error code %d", ret)
	}
	defer procNetApiBufferFree.Call(buf)

	type userInfo0 struct {
		name *uint16
	}
	sz := unsafe.Sizeof(userInfo0{})

	users := make([]string, 0, entriesRead)
	for i := uint32(0); i < entriesRead; i++ {
		entry := (*userInfo0)(unsafe.Pointer(buf + uintptr(i)*sz))
		if entry.name != nil {
			users = append(users, ptrToString(entry.name))
		}
	}
	return users, nil
}

func enumAdminGroup() ([]string, error) {
	var buf uintptr
	var entriesRead, totalEntries uint32

	groupName, _ := syscall.UTF16PtrFromString("Administrators")

	ret, _, _ := procNetLocalGroupGetMembers.Call(
		0, uintptr(unsafe.Pointer(groupName)), 0,
		uintptr(unsafe.Pointer(&buf)),
		MAX_PREFERRED_LENGTH,
		uintptr(unsafe.Pointer(&entriesRead)),
		uintptr(unsafe.Pointer(&totalEntries)),
		0,
	)
	if ret != 0 {
		groupName2, _ := syscall.UTF16PtrFromString("Administrateurs")
		ret, _, _ = procNetLocalGroupGetMembers.Call(
			0, uintptr(unsafe.Pointer(groupName2)), 0,
			uintptr(unsafe.Pointer(&buf)),
			MAX_PREFERRED_LENGTH,
			uintptr(unsafe.Pointer(&entriesRead)),
			uintptr(unsafe.Pointer(&totalEntries)),
			0,
		)
		if ret != 0 {
			return nil, fmt.Errorf("error code %d", ret)
		}
	}
	defer procNetApiBufferFree.Call(buf)

	type localGroupMembersInfo0 struct {
		sid uintptr
	}
	sz := unsafe.Sizeof(localGroupMembersInfo0{})

	names := make([]string, 0, entriesRead)
	for i := uint32(0); i < entriesRead; i++ {
		entry := (*localGroupMembersInfo0)(unsafe.Pointer(buf + uintptr(i)*sz))
		if entry.sid != 0 {
			sid := (*windows.SID)(unsafe.Pointer(entry.sid))
			account, _, _, err := sid.LookupAccount("")
			if err == nil {
				names = append(names, account)
			} else {
				names = append(names, fmt.Sprintf("SID(%s)", sid.String()))
			}
		}
	}
	return names, nil
}
