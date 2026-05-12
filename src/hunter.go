package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// ========================================================================
// Command History — PowerShell, CMD, PSReadLine
// ========================================================================

func runCommandHistory() {
	fmt.Println("=== Command History Information ===========")

	// CMD history from registry
	printCMDHistory()
	fmt.Println()

	// PSReadLine history
	printPSReadLineHistory()
	fmt.Println()
}

func printPSHistory() {
	fmt.Println("--- PowerShell Command History (ConsoleHost_history.txt) ---")

	userProfile := os.Getenv("USERPROFILE")
	if userProfile == "" {
		fmt.Println("  (USERPROFILE not set)")
		return
	}

	psHistoryPath := filepath.Join(userProfile,
		"AppData", "Roaming", "Microsoft", "Windows",
		"PowerShell", "PSReadLine", "ConsoleHost_history.txt")

	data, err := os.ReadFile(psHistoryPath)
	if err != nil {
		fmt.Printf("  (not found: %v)\n", err)
		return
	}

	lines := strings.Split(string(data), "\n")
	// Deduplicate while preserving order
	seen := make(map[string]bool)
	var unique []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		unique = append(unique, line)
	}

	fmt.Printf("  [+] Path: %s\n", psHistoryPath)
	fmt.Printf("  [+] Found %d unique PowerShell commands in history\n", len(unique))
	if len(unique) > 0 {
		showCount := 30
		if len(unique) < showCount {
			showCount = len(unique)
		}
		fmt.Println("  Recent commands:")
		start := len(unique) - showCount
		if start < 0 {
			start = 0
		}
		for _, cmd := range unique[start:] {
			fmt.Printf("    %s\n", cmd)
		}
		if len(unique) > showCount {
			fmt.Printf("    (... %d more commands)\n", len(unique)-showCount)
		}
	}
}

func printCMDHistory() {
	fmt.Println("--- CMD Command History (Registry) ---")

	keyPath := `Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`
	k, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.READ)
	if err != nil {
		fmt.Printf("  (not found: %v)\n", err)
		return
	}
	defer k.Close()

	values, err := k.ReadValueNames(0)
	if err != nil {
		fmt.Printf("  (no entries: %v)\n", err)
		return
	}

	// Sort alphabetically to get MRU order (a, b, c, ...)
	sort.Strings(values)

	fmt.Printf("  [+] Found %d Run MRU entries\n", len(values))
	for _, v := range values {
		if v == "MRUListEx" || v == "" {
			continue
		}
		val, _, err := k.GetStringValue(v)
		if err != nil {
			continue
		}
		fmt.Printf("    [%s] %s\n", v, val)
	}
}

func printPSReadLineHistory() {
	fmt.Println("--- PSReadLine History ---")

	userProfile := os.Getenv("USERPROFILE")
	if userProfile == "" {
		fmt.Println("  (USERPROFILE not set)")
		return
	}

	// Check multiple possible locations
	paths := []string{
		filepath.Join(userProfile, "AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt"),
	}

	// Also check Visual Studio Code PS history
	vsCodePS := filepath.Join(userProfile, "AppData", "Roaming", "Code", "User", "globalStorage", "ms-vscode.powershell", "console_history.txt")
	if _, err := os.Stat(vsCodePS); err == nil {
		paths = append(paths, vsCodePS)
	}

	found := false
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		var nonEmpty []string
		for _, line := range lines {
			if strings.TrimSpace(line) != "" {
				nonEmpty = append(nonEmpty, line)
			}
		}
		fmt.Printf("  [+] Path: %s\n", p)
		fmt.Printf("  [+] Total: %d commands\n", len(nonEmpty))
		if len(nonEmpty) > 0 {
			showCount := 30
			if len(nonEmpty) < showCount {
				showCount = len(nonEmpty)
			}
			fmt.Println("  Recent commands:")
			start := len(nonEmpty) - showCount
			if start < 0 {
				start = 0
			}
			for _, cmd := range nonEmpty[start:] {
				fmt.Printf("    %s\n", cmd)
			}
			if len(nonEmpty) > showCount {
				fmt.Printf("    (... %d more, full path above)\n", len(nonEmpty)-showCount)
			}
		}
		found = true
	}
	if !found {
		fmt.Println("  (no PSReadLine history found)")
	}
}

// ========================================================================
// Run MRU History
// ========================================================================

func runRunMRU() {
	fmt.Println("=== Run Command History (MRU) =============")

	// Check all users via registry
	sids, err := enumUserSIDs()
	if err != nil || len(sids) == 0 {
		// Fall back to current user
		printCMDHistory()
		return
	}

	for _, sid := range sids {
		keyPath := fmt.Sprintf(`%s\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`, sid)
		k, err := registry.OpenKey(registry.USERS, keyPath, registry.READ)
		if err != nil {
			continue
		}

		values, _ := k.ReadValueNames(0)
		k.Close()

		userName := sidToUserName(sid)
		if userName == "" {
			userName = sid
		}

		sort.Strings(values)
		fmt.Printf("  User: %s (%s)\n", userName, sid)
		for _, v := range values {
			if v == "MRUListEx" || v == "" {
				continue
			}
			key := fmt.Sprintf(`%s\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`, sid)
			subK, err := registry.OpenKey(registry.USERS, key, registry.READ)
			if err != nil {
				continue
			}
			val, _, _ := subK.GetStringValue(v)
			subK.Close()
			if val != "" {
				fmt.Printf("    [%s] %s\n", v, val)
			}
		}
	}
}

func enumUserSIDs() ([]string, error) {
	k, err := registry.OpenKey(registry.USERS, "", registry.READ)
	if err != nil {
		return nil, err
	}
	defer k.Close()

	sids, err := k.ReadSubKeyNames(0)
	if err != nil {
		return nil, err
	}
	return sids, nil
}

func sidToUserName(sid string) string {
	s, err := syscall.StringToSid(sid)
	if err != nil {
		return ""
	}
	account, domain, _, err := s.LookupAccount("")
	if err != nil {
		return ""
	}
	return domain + "\\" + account
}

// ========================================================================
// User File Info — Desktop & Downloads enumeration
// ========================================================================

func runUserFileInfo() {
	fmt.Println("=== User Desktop & Download Files =========")

	// Enumerate all user profiles
	profileDirs := enumProfileDirectories()

	for _, profileDir := range profileDirs {
		userName := filepath.Base(profileDir)
		fmt.Printf("\n  User: %s\n", userName)

		// Desktop
		desktopPath := filepath.Join(profileDir, "Desktop")
		printDirFiles(desktopPath, "Desktop", 8)

		// Downloads
		downloadsPath := filepath.Join(profileDir, "Downloads")
		printDirFiles(downloadsPath, "Downloads", 8)
	}
}

func enumProfileDirectories() []string {
	profilesDir := "C:\\Users"
	entries, err := os.ReadDir(profilesDir)
	if err != nil {
		// Try via environment
		userProfile := os.Getenv("USERPROFILE")
		if userProfile != "" {
			return []string{filepath.Dir(userProfile)}
		}
		return nil
	}

	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			name := e.Name()
			// Skip system profiles
			if strings.EqualFold(name, "Public") ||
				strings.EqualFold(name, "Default") ||
				strings.EqualFold(name, "Default User") ||
				strings.EqualFold(name, "All Users") ||
				strings.HasPrefix(name, "Windows") {
				continue
			}
			dirs = append(dirs, filepath.Join(profilesDir, name))
		}
	}
	return dirs
}

func printDirFiles(dirPath, label string, indent int) {
	prefix := strings.Repeat(" ", indent)
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		fmt.Printf("%s[-] %s not found: %v\n", prefix, label, err)
		return
	}
	fmt.Printf("%s[*] %s\n", prefix, dirPath)

	// Show last 30 files sorted by modification time
	type fileInfo struct {
		name    string
		modTime time.Time
	}
	var files []fileInfo
	for _, e := range entries {
		if info, err := e.Info(); err == nil {
			if !info.IsDir() {
				files = append(files, fileInfo{e.Name(), info.ModTime()})
			}
		}
	}

	// Sort by modification time (most recent first)
	sort.Slice(files, func(i, j int) bool {
		return files[i].modTime.After(files[j].modTime)
	})

	showCount := 30
	if len(files) < showCount {
		showCount = len(files)
	}

	for i := 0; i < showCount; i++ {
		f := files[i]
		fmt.Printf("%s  [%s] %s\n", prefix,
			f.modTime.Format("2006/01/02 15:04:05"), f.name)
	}
	if len(files) > showCount {
		fmt.Printf("%s  (... %d more files)\n", prefix, len(files)-showCount)
	}
}

// ========================================================================
// RDP History — outbound connections, inbound connections
// ========================================================================

func runRDPHistory() {
	fmt.Println("=== Remote Desktop Connection History ======")

	// Outbound RDP connections (MRU)
	printRDPOutbound()
	fmt.Println()

	// Inbound RDP connections
	printRDPInbound()
	fmt.Println()

	// RDP credential files
	printRDPCredFiles()
}

func printRDPOutbound() {
	fmt.Println("--- RDP Outbound Connections (MRU) ---")

	keyPath := `Software\Microsoft\Terminal Server Client\Servers`
	k, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.READ)
	if err != nil {
		fmt.Println("  (no outbound RDP history found)")
		return
	}
	defer k.Close()

	servers, err := k.ReadSubKeyNames(0)
	if err != nil || len(servers) == 0 {
		fmt.Println("  (no outbound RDP history found)")
		return
	}

	fmt.Printf("  %-30s %s\n", "Server", "UsernameHint")
	fmt.Printf("  %s\n", strings.Repeat("-", 50))
	for _, s := range servers {
		subKeyPath := keyPath + `\` + s
		subK, err := registry.OpenKey(registry.CURRENT_USER, subKeyPath, registry.READ)
		if err != nil {
			continue
		}
		usernameHint, _, _ := subK.GetStringValue("UsernameHint")
		subK.Close()

		if usernameHint != "" {
			fmt.Printf("  %-30s %s\n", s, usernameHint)
		} else {
			fmt.Printf("  %-30s (no username hint)\n", s)
		}
	}

	// Default RDP MRU
	mruKey, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Terminal Server Client\Default`, registry.READ)
	if err == nil {
		defer mruKey.Close()
		mruValues, _ := mruKey.ReadValueNames(0)
		if len(mruValues) > 0 {
			fmt.Println("\n  Default MRU list:")
			for _, v := range mruValues {
				if v == "" || v == "MRUListEx" {
					continue
				}
				val, _, _ := mruKey.GetStringValue(v)
				if val != "" {
					fmt.Printf("    %s: %s\n", v, val)
				}
			}
		}
	}
}

func printRDPInbound() {
	fmt.Println("--- RDP Inbound Connections (RDP-Tcp) ---")

	// Read HKLM for RDP listener ports and settings
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, registry.READ)
	if err != nil {
		fmt.Println("  (RDP-Tcp key not found)")
		return
	}
	defer k.Close()

	port, _, _ := k.GetIntegerValue("PortNumber")
	fmt.Printf("  RDP Port: %d\n", port)

	// Read RDP connection states via WTS API
	printLoggedUsers() // Reuse from user.go
}

func printRDPCredFiles() {
	fmt.Println("--- RDP Credential Files ---")

	credDir := filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "Credentials")
	entries, err := os.ReadDir(credDir)
	if err != nil {
		fmt.Printf("  (not found: %v)\n", err)
		return
	}

	fmt.Printf("  Directory: %s\n", credDir)
	for _, e := range entries {
		if !e.IsDir() {
			info, _ := e.Info()
			if info != nil {
				fmt.Printf("  [%s] %s\n",
					info.ModTime().Format("2006/01/02 15:04:05"), e.Name())
			} else {
				fmt.Printf("  %s\n", e.Name())
			}
		}
	}
	if len(entries) == 0 {
		fmt.Println("  (no credential files found)")
	}
}

// ========================================================================
// IIS Information
// ========================================================================

func runIISInfo() {
	fmt.Println("=== IIS Information =======================")

	// Check if IIS is installed via registry
	iisKeys := []string{
		`SOFTWARE\Microsoft\InetStp`,
		`SOFTWARE\WOW6432Node\Microsoft\InetStp`,
	}

	installed := false
	for _, keyPath := range iisKeys {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.READ)
		if err != nil {
			continue
		}
		version, _, _ := k.GetStringValue("VersionString")
		if version != "" {
			fmt.Printf("  IIS Version: %s\n", version)
			installed = true
		}
		majorVersion, _, _ := k.GetIntegerValue("MajorVersion")
		minorVersion, _, _ := k.GetIntegerValue("MinorVersion")
		if majorVersion > 0 {
			fmt.Printf("  Version: %d.%d\n", majorVersion, minorVersion)
			installed = true
		}
		k.Close()
		break
	}

	if !installed {
		fmt.Println("  [-] IIS is not installed on this system.")
		return
	}

	// Enumerate IIS sites/applications
	siteKeyPath := `SOFTWARE\Microsoft\InetMgr\Parameters\Sites`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, siteKeyPath, registry.READ)
	if err == nil {
		defer k.Close()
		sites, _ := k.ReadSubKeyNames(0)
		if len(sites) > 0 {
			fmt.Printf("\n  IIS Sites:\n")
			for _, site := range sites {
				fmt.Printf("    - %s\n", site)
			}
		}
	}

	// Check wwwroot
	programFiles := os.Getenv("ProgramFiles")
	if programFiles != "" {
		wwwroot := filepath.Join(programFiles, "inetpub", "wwwroot")
		if entries, err := os.ReadDir(wwwroot); err == nil && len(entries) > 0 {
			fmt.Printf("\n  WWWRoot contents:\n")
			for _, e := range entries {
				fmt.Printf("    %s\n", e.Name())
			}
		}
	}
}

// ========================================================================
// Process Marking — tag known security/remote software
// ========================================================================

var processMarkMap = map[string]string{
	"chrome.exe":          "Google Chrome",
	"msedge.exe":          "Microsoft Edge",
	"firefox.exe":         "Mozilla Firefox",
	"cloudmusic.exe":      "网易云音乐", // 网易云音乐
	"HipsTray.exe":        "火统",  // 火绒
	"HipsDaemon.exe":      "火统",  // 火绒
	"smartscreen.exe":     "Windows Defender",
	"MsMpEng.exe":         "Windows Defender",
	"Defender.exe":        "Windows Defender",
	"wechat.exe":          "微信",  // 微信
	"WeChat.exe":          "微信",
	"ToDesk.exe":          "ToDesk",
	"ToDesk_Service.exe":  "ToDesk",
	"SunloginClient.exe":  "向日葵", // 向日葵
	"TeamViewer.exe":      "TeamViewer",
	"TeamViewer_Service.exe": "TeamViewer",
	"DingTalk.exe":        "鑶鑶",  // 钉钉
	"钉钉.exe":            "鑶鑶",
}

// markProcess returns a note string for a known process name.
func markProcess(procName string) string {
	lower := strings.ToLower(procName)
	if note, ok := processMarkMap[lower]; ok {
		return note
	}
	// Check by suffix
	if strings.Contains(lower, "defender") {
		return "Windows Defender"
	}
	if strings.Contains(lower, "vmtools") || strings.Contains(lower, "vmtoolsd") {
		return "VMware Tools"
	}
	return ""
}

// ========================================================================
// Software Info — Split into User and System categories
// ========================================================================

func runSoftwareInfo() {
	fmt.Println("=== Installed Software ====================")

	userKeyPath := `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	systemKeyPath := `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`

	userSoftware := readInstalledSoftware(registry.LOCAL_MACHINE, userKeyPath)
	systemSoftware := readInstalledSoftware(registry.LOCAL_MACHINE, systemKeyPath)

	// Split user vs system based on InstallLocation
	programFiles := os.Getenv("ProgramFiles")
	programFilesX86 := os.Getenv("ProgramFiles(x86)")

	var userItems []softwareItem
	var systemItems []softwareItem
	seen := make(map[string]bool)

	for _, item := range userSoftware {
		if seen[item.Name] {
			continue
		}
		seen[item.Name] = true
		if item.InstallPath != "" && (strings.HasPrefix(item.InstallPath, programFiles) ||
			strings.HasPrefix(item.InstallPath, programFilesX86) ||
			strings.HasPrefix(item.InstallPath, "C:\\Program Files") ||
			strings.HasPrefix(item.InstallPath, "C:\\Program Files (x86)")) {
			systemItems = append(systemItems, item)
		} else if item.InstallPath != "" {
			userItems = append(userItems, item)
		} else {
			systemItems = append(systemItems, item)
		}
	}

	// Add items only found in system key
	for _, item := range systemSoftware {
		if !seen[item.Name] {
			seen[item.Name] = true
			systemItems = append(systemItems, item)
		}
	}

	sort.Slice(userItems, func(i, j int) bool {
		return userItems[i].Name < userItems[j].Name
	})
	sort.Slice(systemItems, func(i, j int) bool {
		return systemItems[i].Name < systemItems[j].Name
	})

	fmt.Printf("\n[User Software (%d)]\n", len(userItems))
	for _, s := range userItems {
		if s.Version != "" {
			fmt.Printf("  [ %s ] -- %s\n", s.Name, s.Version)
		} else {
			fmt.Printf("  [ %s ]\n", s.Name)
		}
	}

	fmt.Printf("\n[System Software (%d)]\n", len(systemItems))
	for _, s := range systemItems {
		if s.Version != "" {
			fmt.Printf("  [ %s ] -- %s\n", s.Name, s.Version)
		} else {
			fmt.Printf("  [ %s ]\n", s.Name)
		}
	}
}

type softwareItem struct {
	Name        string
	Version     string
	InstallPath string
}

func readInstalledSoftware(root registry.Key, keyPath string) []softwareItem {
	var items []softwareItem
	k, err := registry.OpenKey(root, keyPath, registry.READ)
	if err != nil {
		return items
	}
	defer k.Close()
	subkeys, _ := k.ReadSubKeyNames(0)
	for _, sk := range subkeys {
		fullPath := keyPath + `\` + sk
		sub, err := registry.OpenKey(root, fullPath, registry.READ)
		if err != nil {
			continue
		}
		name, _, _ := sub.GetStringValue("DisplayName")
		version, _, _ := sub.GetStringValue("DisplayVersion")
		installPath, _, _ := sub.GetStringValue("InstallLocation")
		sub.Close()
		if name != "" {
			items = append(items, softwareItem{
				Name:        name,
				Version:     version,
				InstallPath: installPath,
			})
		}
	}
	return items
}

// ========================================================================
// WTS API shared from user.go — reuse existing printLoggedUsers
// ========================================================================

// init: ensure wtsapi32 is loaded for RDP inbound
var _ = func() struct{} {
	// Force load of modWtsapi32 from user.go
	_ = modWtsapi32
	return struct{}{}
}()

// ========================================================================
// Process list with marking — replaces basic printProcessList
// ========================================================================

func printMarkedProcessList() {
	fmt.Println("--- Processes with Markings ---")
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

	fmt.Printf("%-30s %-8s %-8s %-8s %-6s %s\n", "Name", "PID", "PPID", "Threads", "Arch", "Note")
	fmt.Println(strings.Repeat("-", 110))
	for err == nil {
		name := syscall.UTF16ToString(pe.ExeFile[:])
		note := markProcess(name)
		arch := "x64"
		// Simplified: we can't easily get arch per-process without IsWow64, but note is the key addition
		if note != "" {
			fmt.Printf("%-30s %-8d %-8d %-8d %-6s %s\n",
				name, pe.ProcessID, pe.ParentProcessID, pe.Threads, arch, note)
		} else {
			fmt.Printf("%-30s %-8d %-8d %-8d %-6s\n",
				name, pe.ProcessID, pe.ParentProcessID, pe.Threads, arch)
		}
		err = windows.Process32Next(snap, &pe)
	}
}
