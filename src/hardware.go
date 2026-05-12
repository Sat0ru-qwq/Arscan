package main

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procGetSystemInfo           = kernel32.NewProc("GetSystemInfo")
	procGlobalMemoryStatusEx    = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetLogicalDriveStringsW = kernel32.NewProc("GetLogicalDriveStringsW")
	procGetDriveTypeW           = kernel32.NewProc("GetDriveTypeW")
)

const (
	PROCESSOR_ARCHITECTURE_AMD64 = 9
	PROCESSOR_ARCHITECTURE_ARM64 = 12
	PROCESSOR_ARCHITECTURE_INTEL = 0
	PROCESSOR_ARCHITECTURE_IA64  = 6

	DRIVE_UNKNOWN     = 0
	DRIVE_NO_ROOT_DIR = 1
	DRIVE_REMOVABLE   = 2
	DRIVE_FIXED       = 3
	DRIVE_REMOTE      = 4
	DRIVE_CDROM       = 5
	DRIVE_RAMDISK     = 6
)

var driveTypeNames = map[uint32]string{
	DRIVE_UNKNOWN: "Unknown", DRIVE_NO_ROOT_DIR: "No Root",
	DRIVE_REMOVABLE: "Removable", DRIVE_FIXED: "Fixed",
	DRIVE_REMOTE: "Remote", DRIVE_CDROM: "CD-ROM",
	DRIVE_RAMDISK: "RAM Disk",
}

type SYSTEM_INFO struct {
	wProcessorArchitecture      uint16
	wReserved                   uint16
	dwPageSize                  uint32
	lpMinimumApplicationAddress uintptr
	lpMaximumApplicationAddress uintptr
	dwActiveProcessorMask       uintptr
	dwNumberOfProcessors        uint32
	dwProcessorType             uint32
	dwAllocationGranularity     uint32
	wProcessorLevel             uint16
	wProcessorRevision          uint16
}

type MEMORYSTATUSEX struct {
	dwLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

func runHardware(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}

	switch sub {
	case "":
		fmt.Println("=== Hardware & Disk Information =========")
		printCPU()
		printMemory()
		printDisks()
	case "cpu":
		printCPU()
	case "memory":
		printMemory()
	case "disk":
		printDisks()
	default:
		fmt.Printf("Unknown hardware subcommand: %s\n", sub)
	}
}

func printCPU() {
	var si SYSTEM_INFO
	procGetSystemInfo.Call(uintptr(unsafe.Pointer(&si)))

	arch := map[uint16]string{
		PROCESSOR_ARCHITECTURE_AMD64: "x64 (AMD64)",
		PROCESSOR_ARCHITECTURE_ARM64: "ARM64",
		PROCESSOR_ARCHITECTURE_INTEL: "x86",
		PROCESSOR_ARCHITECTURE_IA64:  "IA64",
	}[si.wProcessorArchitecture]
	if arch == "" {
		arch = fmt.Sprintf("Arch %d", si.wProcessorArchitecture)
	}

	fmt.Printf("CPU Architecture : %s\n", arch)
	fmt.Printf("CPU Cores        : %d\n", si.dwNumberOfProcessors)
	fmt.Printf("Page Size        : %d bytes\n", si.dwPageSize)
	fmt.Printf("Min App Address  : 0x%X\n", si.lpMinimumApplicationAddress)
	fmt.Printf("Max App Address  : 0x%X\n", si.lpMaximumApplicationAddress)
	fmt.Printf("Allocation Gran. : %d bytes\n", si.dwAllocationGranularity)
}

func printMemory() {
	var mem MEMORYSTATUSEX
	mem.dwLength = uint32(unsafe.Sizeof(mem))

	ret, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&mem)))
	if ret == 0 {
		fmt.Printf("[err] GlobalMemoryStatusEx failed\n")
		return
	}

	fmt.Printf("Memory Load      : %d%%\n", mem.dwMemoryLoad)
	fmt.Printf("Physical Total   : %d MB (%d bytes)\n", mem.ullTotalPhys/1024/1024, mem.ullTotalPhys)
	fmt.Printf("Physical Avail   : %d MB\n", mem.ullAvailPhys/1024/1024)
	fmt.Printf("Physical Used    : %d MB\n", (mem.ullTotalPhys-mem.ullAvailPhys)/1024/1024)
	fmt.Printf("Page File Total  : %d MB\n", mem.ullTotalPageFile/1024/1024)
	fmt.Printf("Page File Avail  : %d MB\n", mem.ullAvailPageFile/1024/1024)
	fmt.Printf("Virtual Total    : %d MB\n", mem.ullTotalVirtual/1024/1024)
	fmt.Printf("Virtual Avail    : %d MB\n", mem.ullAvailVirtual/1024/1024)
}

func printDisks() {
	fmt.Println("--- Logical Drives ---")
	drives := enumLogicalDrives()
	for _, d := range drives {
		dt := getDriveType(d)
		typeName := driveTypeNames[dt]
		if typeName == "" {
			typeName = fmt.Sprintf("Type %d", dt)
		}

		if dt == DRIVE_UNKNOWN || dt == DRIVE_NO_ROOT_DIR || dt == DRIVE_CDROM {
			fmt.Printf("%-4s %s\n", d, typeName)
			continue
		}

		totalBytes, freeBytes := uint64(0), uint64(0)
		pathPtr, err := syscall.UTF16PtrFromString(d)
		if err == nil {
			err = windows.GetDiskFreeSpaceEx(pathPtr, &freeBytes, &totalBytes, nil)
		}
		if err == nil && totalBytes > 0 {
			fmt.Printf("%-4s %-10s Total: %8d MB  Free: %8d MB  (Used: %d%%)\n",
				d, typeName, totalBytes/1024/1024, freeBytes/1024/1024,
				(totalBytes-freeBytes)*100/totalBytes)
		} else {
			fmt.Printf("%-4s %s  [err] %v\n", d, typeName, err)
		}
	}
}

func enumLogicalDrives() []string {
	buf := make([]uint16, 260)
	ret, _, _ := procGetLogicalDriveStringsW.Call(
		uintptr(uint32(len(buf))), uintptr(unsafe.Pointer(&buf[0])),
	)
	if ret == 0 {
		return nil
	}
	var drives []string
	for i := 0; i < len(buf); {
		if buf[i] == 0 {
			break
		}
		s := syscall.UTF16ToString(buf[i:])
		drives = append(drives, s)
		i += len(s) + 1
	}
	return drives
}

func getDriveType(rootPath string) uint32 {
	ptr, err := syscall.UTF16PtrFromString(rootPath)
	if err != nil {
		return DRIVE_UNKNOWN
	}
	ret, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(ptr)))
	return uint32(ret)
}
