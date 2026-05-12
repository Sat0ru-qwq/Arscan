package main

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// advapi32 for SCM
var (
	modAdvapi32SCM     = syscall.NewLazyDLL("advapi32.dll")
	procOpenSCManager   = modAdvapi32SCM.NewProc("OpenSCManagerW")
	procEnumServicesStatusEx = modAdvapi32SCM.NewProc("EnumServicesStatusExW")
	procCloseServiceHandle   = modAdvapi32SCM.NewProc("CloseServiceHandle")
)

const (
	SC_MANAGER_ENUMERATE_SERVICE = 0x0004
	SERVICE_WIN32               = 0x00000030
	SERVICE_STATE_ALL           = 0x00000003
	SC_ENUM_PROCESS_INFO        = 0
)

var serviceStateNames = map[uint32]string{
	1: "STOPPED", 2: "START_PENDING", 3: "STOP_PENDING",
	4: "RUNNING", 5: "CONTINUE_PENDING", 6: "PAUSE_PENDING",
	7: "PAUSED",
}

type ServiceStatusProcess struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
	ProcessId               uint32
	ServiceFlags            uint32
}

type EnumServiceStatusProcess struct {
	ServiceName     *uint16
	DisplayName     *uint16
	ServiceStatus   ServiceStatusProcess
}

// ---- Dispatcher ----

func runProcess(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}

	switch sub {
	case "":
		fmt.Println("=== Process & Service Information =======")
		printProcessList()
		printServices()
		printTaskMap()
	case "list":
		printProcessList()
	case "services":
		printServices()
	case "taskmap":
		printTaskMap()
	default:
		fmt.Printf("Unknown process subcommand: %s\n", sub)
	}
}

// ---- process list (CreateToolhelp32Snapshot, existing) ----

func printProcessList() {
	fmt.Println("--- Processes (CreateToolhelp32Snapshot) ---")
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		fmt.Printf("[err] CreateToolhelp32Snapshot: %v\n", err)
		return
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))

	err = windows.Process32First(snap, &pe)
	if err != nil {
		fmt.Printf("[err] Process32First: %v\n", err)
		return
	}

	fmt.Printf("%-30s %-8s %-8s %-8s %s\n", "Name", "PID", "PPID", "Threads", "Pri")
	fmt.Println(strings.Repeat("-", 70))
	for err == nil {
		name := syscall.UTF16ToString(pe.ExeFile[:])
		fmt.Printf("%-30s %-8d %-8d %-8d %d\n",
			name, pe.ProcessID, pe.ParentProcessID, pe.Threads, pe.PriClassBase)
		err = windows.Process32Next(snap, &pe)
	}
}

// ---- sc query → EnumServicesStatusExW ----

func printServices() {
	fmt.Println("--- Running Services (EnumServicesStatusExW) ---")

	hSCM, _, _ := procOpenSCManager.Call(0, 0, SC_MANAGER_ENUMERATE_SERVICE)
	if hSCM == 0 {
		fmt.Println("[err] OpenSCManagerW failed")
		return
	}
	defer procCloseServiceHandle.Call(hSCM)

	// First call to get required buffer size
	var needed uint32
	var returned uint32
	procEnumServicesStatusEx.Call(hSCM, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
		SERVICE_STATE_ALL, 0, 0, uintptr(unsafe.Pointer(&needed)),
		uintptr(unsafe.Pointer(&returned)), 0, 0)

	if needed == 0 {
		fmt.Println("  (no services returned)")
		return
	}

	buf := make([]byte, needed+4096) // extra padding
	ret, _, _ := procEnumServicesStatusEx.Call(hSCM, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
		SERVICE_STATE_ALL, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)), 0, 0)
	if ret == 0 {
		fmt.Println("[err] EnumServicesStatusExW failed")
		return
	}

	// Access the array using unsafe.Slice
	entries := unsafe.Slice((*EnumServiceStatusProcess)(unsafe.Pointer(&buf[0])), returned)

	fmt.Printf("%-45s %-20s %s\n", "Service Name", "Display Name", "State")
	fmt.Println(strings.Repeat("-", 95))
	for _, e := range entries {
		name := ptrToString(e.ServiceName)
		display := ptrToString(e.DisplayName)
		state := serviceStateNames[e.ServiceStatus.CurrentState]
		if state == "" {
			state = fmt.Sprintf("STATE_%d", e.ServiceStatus.CurrentState)
		}
		fmt.Printf("%-45s %-20s %s\n", name, display, state)
	}
}

// ---- tasklist /svc → Process-Service cross-reference via PID ----

func printTaskMap() {
	fmt.Println("--- Process Service Mapping (EnumServicesStatusExW + CreateToolhelp32Snapshot) ---")

	hSCM, _, _ := procOpenSCManager.Call(0, 0, SC_MANAGER_ENUMERATE_SERVICE)
	if hSCM == 0 {
		fmt.Println("[err] OpenSCManagerW failed")
		return
	}
	defer procCloseServiceHandle.Call(hSCM)

	// Get service info
	var needed uint32
	var returned uint32
	procEnumServicesStatusEx.Call(hSCM, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
		SERVICE_STATE_ALL, 0, 0, uintptr(unsafe.Pointer(&needed)),
		uintptr(unsafe.Pointer(&returned)), 0, 0)
	if needed == 0 {
		fmt.Println("  (no data)")
		return
	}

	buf := make([]byte, needed+4096)
	ret, _, _ := procEnumServicesStatusEx.Call(hSCM, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
		SERVICE_STATE_ALL, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)), 0, 0)
	if ret == 0 {
		fmt.Println("[err] EnumServicesStatusExW failed")
		return
	}

	entries := unsafe.Slice((*EnumServiceStatusProcess)(unsafe.Pointer(&buf[0])), returned)

	fmt.Printf("%-30s %-8s %-45s %s\n", "Process Name", "PID", "Service Name", "Display Name")
	fmt.Println(strings.Repeat("-", 110))
	for _, e := range entries {
		pid := e.ServiceStatus.ProcessId
		svcName := ptrToString(e.ServiceName)
		displayName := ptrToString(e.DisplayName)

		// Try to look up the process name by PID
		procName := fmt.Sprintf("%d", pid)
		if pid != 0 {
			pn := getProcessNameByPID(pid)
			if pn != "" {
				procName = pn
			}
		}
		fmt.Printf("%-30s %-8d %-45s %s\n", procName, pid, svcName, displayName)
	}
}

func getProcessNameByPID(pid uint32) string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))

	err = windows.Process32First(snap, &pe)
	if err != nil {
		return ""
	}
	for err == nil {
		if pe.ProcessID == pid {
			return syscall.UTF16ToString(pe.ExeFile[:])
		}
		err = windows.Process32Next(snap, &pe)
	}
	return ""
}
