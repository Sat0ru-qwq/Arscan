package main

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

// advapi32 for service query
var (
	modAdvapi32Sec     = syscall.NewLazyDLL("advapi32.dll")
	procOpenSCManagerSec = modAdvapi32Sec.NewProc("OpenSCManagerW")
	procOpenServiceW      = modAdvapi32Sec.NewProc("OpenServiceW")
	procQueryServiceStatusEx = modAdvapi32Sec.NewProc("QueryServiceStatusEx")
	procCloseServiceHandleSec = modAdvapi32Sec.NewProc("CloseServiceHandle")
)

const (
	SC_MANAGER_CONNECT        = 0x0001
	SERVICE_QUERY_STATUS      = 0x0004
	SC_STATUS_PROCESS_INFO    = 0
)

type ServiceStatusProcessSec struct {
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

// ---- Dispatcher ----

func runSecurity(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}

	// Interactive mode
	if sub == "-i" || sub == "--interactive" {
		securityInteractive()
		return
	}

	switch sub {
	case "":
		fmt.Println("=== Security Information ================")
		printPatches()
		printSoftware()
		printDefender()
		printFirewall()
		printRDP()
	case "patches":
		printPatches()
	case "software":
		printSoftware()
	case "defender":
		printDefender()
	case "firewall":
		printFirewall()
	case "rdp":
		printRDP()
	default:
		fmt.Printf("Unknown security subcommand: %s\n", sub)
	}
}

func securityInteractive() {
	reader := newReader()
	options := []string{
		"Installed patches (HotFix)",
		"Installed software",
		"Windows Defender status",
		"Firewall status",
		"Remote Desktop (RDP) status",
	}
	selected := showMultiSelect(reader, "=== Security Checks ===", options, "Select checks to run")
	fmt.Println()

	for _, idx := range selected {
		switch idx {
		case 0:
			printPatches()
		case 1:
			printSoftware()
		case 2:
			printDefender()
		case 3:
			printFirewall()
		case 4:
			printRDP()
		}
		if idx < len(selected)-1 {
			fmt.Println()
		}
	}
}

// ---- wmic qfe → Registry HKLM\...\HotFix ----

func printPatches() {
	fmt.Println("--- Installed Patches (Registry HotFix) ---")

	keyPath := `SOFTWARE\Microsoft\Windows NT\CurrentVersion\HotFix`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.READ)
	if err != nil {
		fmt.Printf("[err] OpenKey HotFix: %v\n", err)
		return
	}
	defer k.Close()

	kbList, err := k.ReadSubKeyNames(0)
	if err != nil || len(kbList) == 0 {
		fmt.Println("  (no patches found)")
		return
	}

	count := 0
	for _, kb := range kbList {
		subKeyPath := keyPath + `\` + kb
		sub, err := registry.OpenKey(registry.LOCAL_MACHINE, subKeyPath, registry.READ)
		if err != nil {
			continue
		}

		installedDate, _, _ := sub.GetStringValue("InstalledDate")
		description, _, _ := sub.GetStringValue("Description")
		installedBy, _, _ := sub.GetStringValue("InstalledBy")
		sub.Close()

		if installedDate != "" {
			if description != "" && installedBy != "" {
				fmt.Printf("%-16s %-12s %-20s %s\n", kb, installedDate, installedBy, description)
			} else {
				fmt.Printf("%-16s %s\n", kb, installedDate)
			}
			count++
		}
	}
	if count == 0 {
		fmt.Println("  (no patches with install dates)")
	}
}

// ---- Installed software (registry, existing) ----

func printSoftware() {
	fmt.Println("--- Installed Software ---")
	regKeys := []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
	}
	seen := make(map[string]bool)
	for _, keyPath := range regKeys {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.READ)
		if err != nil {
			continue
		}
		subkeys, err := k.ReadSubKeyNames(0)
		k.Close()
		if err != nil {
			continue
		}
		for _, sk := range subkeys {
			sub, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath+`\`+sk, registry.READ)
			if err != nil {
				continue
			}
			displayName, _, err := sub.GetStringValue("DisplayName")
			displayVersion, _, _ := sub.GetStringValue("DisplayVersion")
			sub.Close()
			if err != nil || displayName == "" || seen[displayName] {
				continue
			}
			seen[displayName] = true
			if displayVersion != "" {
				fmt.Printf("%-45s %s\n", displayName, displayVersion)
			} else {
				fmt.Println(displayName)
			}
		}
	}
}

// ---- Defender status: registry + OpenServiceW ----

func printDefender() {
	fmt.Println("--- Windows Defender (Registry + SCM) ---")

	// Service status via SCM
	hSCM, _, _ := procOpenSCManagerSec.Call(0, 0, SC_MANAGER_CONNECT)
	if hSCM != 0 {
		svcName, _ := syscall.UTF16PtrFromString("WinDefend")
		hSvc, _, _ := procOpenServiceW.Call(hSCM, uintptr(unsafe.Pointer(svcName)), SERVICE_QUERY_STATUS)
		if hSvc != 0 {
			var needed uint32
			procQueryServiceStatusEx.Call(hSvc, SC_STATUS_PROCESS_INFO, 0, 0, uintptr(unsafe.Pointer(&needed)))
			if needed > 0 {
				buf := make([]byte, needed+64)
				ret, _, _ := procQueryServiceStatusEx.Call(hSvc, SC_STATUS_PROCESS_INFO,
					uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
					uintptr(unsafe.Pointer(&needed)))
				if ret != 0 {
					status := (*ServiceStatusProcessSec)(unsafe.Pointer(&buf[0]))
					state := "Stopped"
					if status.CurrentState == 4 {
						state = "Running"
					}
					fmt.Printf("  Service     : WinDefend - %s\n", state)
				}
			}
			procCloseServiceHandleSec.Call(hSvc)
		} else {
			fmt.Println("  Service     : WinDefend not found (not installed)")
		}
		procCloseServiceHandleSec.Call(hSCM)
	}

	// Defender status via registry
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows Defender\Status`, registry.READ)
	if err != nil {
		fmt.Println("  Registry    : not available (may be managed by policy)")
		return
	}
	defer k.Close()

	amSvc, _, _ := k.GetIntegerValue("AMServiceEnabled")
	antiSpy, _, _ := k.GetIntegerValue("AntispywareEnabled")
	antiVirus, _, _ := k.GetIntegerValue("AntivirusEnabled")
	rtp, _, _ := k.GetIntegerValue("RealTimeProtectionEnabled")

	fmt.Printf("  AMService   : %s\n", boolStr(amSvc))
	fmt.Printf("  AntiSpyware : %s\n", boolStr(antiSpy))
	fmt.Printf("  AntiVirus   : %s\n", boolStr(antiVirus))
	fmt.Printf("  RealTimeProtection : %s\n", boolStr(rtp))
}

// ---- Firewall: registry ----

func printFirewall() {
	fmt.Println("--- Firewall Status (Registry) ---")

	base := `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	profiles := []string{"DomainProfile", "StandardProfile", "PublicProfile"}
	profileNames := []string{"Domain   ", "Private  ", "Public   "}

	for i, profile := range profiles {
		keyPath := base + `\` + profile
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.READ)
		if err != nil {
			fmt.Printf("  %s: (not found)\n", profileNames[i])
			continue
		}

		enabled, _, err := k.GetIntegerValue("EnableFirewall")
		k.Close()

		status := "OFF"
		if err == nil && enabled == 1 {
			status = "ON"
		}
		fmt.Printf("  %s Firewall : %s\n", profileNames[i], status)
	}
}

// ---- RDP: registry (direct, no reg.exe) ----

func printRDP() {
	fmt.Println("--- Remote Desktop ---")

	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Terminal Server`, registry.READ)
	if err != nil {
		fmt.Printf("[err] %v\n", err)
		return
	}
	defer k.Close()

	val, _, err := k.GetIntegerValue("fDenyTSConnections")
	if err != nil {
		fmt.Printf("[err] fDenyTSConnections: %v\n", err)
		return
	}

	if val == 0 {
		fmt.Println("  RDP: Enabled (fDenyTSConnections=0)")
	} else {
		fmt.Println("  RDP: Disabled (fDenyTSConnections=1)")
	}
}

// ---- helpers ----

func boolStr(v uint64) string {
	if v == 1 {
		return "Enabled"
	}
	return "Disabled"
}
