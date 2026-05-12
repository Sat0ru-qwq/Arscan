package main

import (
	"encoding/xml"
	"fmt"
	"net"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// iphlpapi
var (
	modIphlpapi           = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modIphlpapi.NewProc("GetExtendedUdpTable")
	procGetIpNetTable       = modIphlpapi.NewProc("GetIpNetTable")
)

// wlanapi
var (
	modWlanapi           = syscall.NewLazyDLL("wlanapi.dll")
	procWlanOpenHandle   = modWlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle  = modWlanapi.NewProc("WlanCloseHandle")
	procWlanEnumInterfaces = modWlanapi.NewProc("WlanEnumInterfaces")
	procWlanGetProfileList = modWlanapi.NewProc("WlanGetProfileList")
	procWlanGetProfile     = modWlanapi.NewProc("WlanGetProfile")
	procWlanFreeMemory     = modWlanapi.NewProc("WlanFreeMemory")
)

const (
	AF_INET   = 2
	AF_INET6  = 23
	AF_UNSPEC = 0

)

// GAA flags
const (
	GAA_FLAG_INCLUDE_GATEWAYS = 0x0080
	GAA_FLAG_INCLUDE_PREFIX   = 0x0010
)

// TCP state names
var tcpStateNames = map[uint32]string{
	1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD",
	5: "ESTABLISHED", 6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT",
	9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT",
}

// ---- MIB structs for GetExtendedTcpTable / GetExtendedUdpTable / GetIpNetTable ----

type MibTcpRowOwnerPid struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type MibTcpTableOwnerPid struct {
	NumEntries uint32
	Table      [1]MibTcpRowOwnerPid
}

type MibUdpRowOwnerPid struct {
	LocalAddr  uint32
	LocalPort  uint32
	OwningPid  uint32
}

type MibUdpTableOwnerPid struct {
	NumEntries uint32
	Table      [1]MibUdpRowOwnerPid
}

type MibIpNetRow struct {
	Index       uint32
	PhysAddrLen uint32
	PhysAddr    [8]byte
	Addr        uint32
	Type        uint32
}

type MibIpNetTable struct {
	NumEntries uint32
	Table      [1]MibIpNetRow
}

// ---- WLAN structs ----

type WlanInterfaceInfo struct {
	InterfaceGuid windows.GUID
	StrDescription [256]uint16
	IsState       uint32
}

type WlanInterfaceInfoList struct {
	NumEntries uint32
	Index      uint32
	Info       [1]WlanInterfaceInfo
}

type WlanProfileInfo struct {
	ProfileName     [256]uint16
	Flags           uint32
	BrandingFlags   uint32
}

type WlanProfileInfoList struct {
	NumEntries uint32
	Index      uint32
	Info       [1]WlanProfileInfo
}

const (
	WLAN_PROFILE_GET_PLAINTEXT_KEY = 4
	WLAN_MAX_PHY_TYPE_NUMBER       = 0x80
)

func ntohs(v uint16) uint16 {
	return (v >> 8) | (v << 8)
}

func ipFromUint32(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

// ---- Dispatcher ----

func runNetwork(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}

	// Interactive mode
	if sub == "-i" || sub == "--interactive" {
		networkInteractive()
		return
	}

	switch sub {
	case "":
		fmt.Println("=== Network Information =================")
		printNetIPConfig()
		printNetStat()
		printNetRoute()
		printNetArp()
		printNetWiFi()
	case "ipconfig":
		printNetIPConfig()
	case "netstat":
		printNetStat()
	case "route":
		printNetRoute()
	case "arp":
		printNetArp()
	case "wifi":
		printNetWiFi()
	default:
		fmt.Printf("Unknown network subcommand: %s\n", sub)
	}
}

func networkInteractive() {
	reader := newReader()
	options := []string{
		"IP configuration (ipconfig /all)",
		"Active connections (netstat -ano)",
		"Routing table",
		"ARP cache",
		"WiFi profiles & passwords",
	}
	selected := showMultiSelect(reader, "=== Network Information ===", options, "Select items to view")
	fmt.Println()

	for _, idx := range selected {
		switch idx {
		case 0:
			printNetIPConfig()
		case 1:
			printNetStat()
		case 2:
			printNetRoute()
		case 3:
			printNetArp()
		case 4:
			printNetWiFi()
		}
		if idx < len(selected)-1 {
			fmt.Println()
		}
	}
}

// ---- ipconfig /all → GetAdaptersAddresses ----

func printNetIPConfig() {
	fmt.Println("--- IP Configuration (GetAdaptersAddresses) ---")

	var size uint32 = 16 * 1024
	buf := make([]byte, size)
	flags := uint32(GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX)

	for {
		err := windows.GetAdaptersAddresses(AF_UNSPEC, flags, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err == windows.ERROR_BUFFER_OVERFLOW {
			buf = make([]byte, size)
			continue
		}
		fmt.Printf("[err] GetAdaptersAddresses: %v\n", err)
		return
	}

	for p := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); p != nil; p = p.Next {
		friendly := ptrToString(p.FriendlyName)
		desc := ptrToString(p.FriendlyName)

		fmt.Printf("\nEthernet adapter %s:\n", friendly)
		if p.DnsSuffix != nil {
			fmt.Printf("   DNS Suffix  . . . . . . . : %s\n", ptrToString(p.DnsSuffix))
		}
		fmt.Printf("   Description . . . . . . . : %s\n", desc)

		// Physical address (MAC)
		if p.PhysicalAddressLength > 0 {
			mac := fmt.Sprintf("%02X-%02X-%02X-%02X-%02X-%02X",
				p.PhysicalAddress[0], p.PhysicalAddress[1],
				p.PhysicalAddress[2], p.PhysicalAddress[3],
				p.PhysicalAddress[4], p.PhysicalAddress[5])
			fmt.Printf("   Physical Address . . . . . : %s\n", mac)
		}

		// DHCP status
		if p.Dhcpv4Server.Sockaddr != nil {
			fmt.Printf("   DHCP Enabled . . . . . . . : Yes\n")
		} else {
			fmt.Printf("   DHCP Enabled . . . . . . . : No\n")
		}

		// Unicast addresses
		fmt.Printf("   IPv4 Address. . . . . . . :\n")
		for ua := p.FirstUnicastAddress; ua != nil; ua = ua.Next {
			ip := ua.Address.IP()
			if ip == nil {
				continue
			}
			if ipv4 := ip.To4(); ipv4 != nil {
				fmt.Printf("     %s\n", ipv4.String())
			} else {
				fmt.Printf("     %s (IPv6)\n", ip.String())
			}
		}

		// Gateway addresses
		fmt.Printf("   Gateway . . . . . . . . . :\n")
		for gw := p.FirstGatewayAddress; gw != nil; gw = gw.Next {
			ip := gw.Address.IP()
			if ip != nil {
				if ipv4 := ip.To4(); ipv4 != nil {
					fmt.Printf("     %s\n", ipv4.String())
				} else {
					fmt.Printf("     %s\n", ip.String())
				}
			}
		}

		// DNS servers
		fmt.Printf("   DNS Servers . . . . . . . :\n")
		for dns := p.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			ip := dns.Address.IP()
			if ip != nil {
				if ipv4 := ip.To4(); ipv4 != nil {
					fmt.Printf("     %s\n", ipv4.String())
				} else {
					fmt.Printf("     %s\n", ip.String())
				}
			}
		}
	}
}

// ---- netstat -ano → GetExtendedTcpTable + GetExtendedUdpTable ----

func printNetStat() {
	fmt.Println("--- Active Connections (GetExtendedTcpTable) ---")
	printTCPTable()
	fmt.Println()
	fmt.Println("--- UDP Endpoints (GetExtendedUdpTable) ---")
	printUDPTable()
}

func printTCPTable() {
	// Allocate buffer
	var size uint32 = 0
	procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, AF_INET, 0, 0)
	if size == 0 {
		fmt.Println("  (no TCP connections)")
		return
	}
	buf := make([]byte, size+1024) // extra padding
	ret, _, _ := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0, AF_INET, 0, 5) // 5 = TCP_TABLE_OWNER_PID_ALL
	if ret != 0 {
		fmt.Printf("[err] GetExtendedTcpTable: 0x%X\n", ret)
		return
	}

	table := (*MibTcpTableOwnerPid)(unsafe.Pointer(&buf[0]))
	if table.NumEntries == 0 {
		fmt.Println("  (no TCP connections)")
		return
	}

	// Access the full table: table.Table[0..NumEntries-1]
	rows := unsafe.Slice(&table.Table[0], table.NumEntries)
	fmt.Printf("%-20s %-20s %-12s %s\n", "Local", "Remote", "State", "PID")
	fmt.Println("--------------------------------------------------------------")
	for _, row := range rows {
		local := fmt.Sprintf("%s:%d", ipFromUint32(row.LocalAddr), ntohs(uint16(row.LocalPort)))
		remote := fmt.Sprintf("%s:%d", ipFromUint32(row.RemoteAddr), ntohs(uint16(row.RemotePort)))
		state := tcpStateNames[row.State]
		if state == "" {
			state = fmt.Sprintf("STATE_%d", row.State)
		}
		fmt.Printf("%-20s %-20s %-12s %d\n", local, remote, state, row.OwningPid)
	}
}

func printUDPTable() {
	var size uint32 = 0
	procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, AF_INET, 0, 0)
	if size == 0 {
		fmt.Println("  (no UDP endpoints)")
		return
	}
	buf := make([]byte, size+1024)
	ret, _, _ := procGetExtendedUdpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0, AF_INET, 0, 1) // 1 = UDP_TABLE_OWNER_PID
	if ret != 0 {
		fmt.Printf("[err] GetExtendedUdpTable: 0x%X\n", ret)
		return
	}

	table := (*MibUdpTableOwnerPid)(unsafe.Pointer(&buf[0]))
	if table.NumEntries == 0 {
		fmt.Println("  (no UDP endpoints)")
		return
	}

	rows := unsafe.Slice(&table.Table[0], table.NumEntries)
	fmt.Printf("%-20s %s\n", "Local", "PID")
	for _, row := range rows {
		local := fmt.Sprintf("%s:%d", ipFromUint32(row.LocalAddr), ntohs(uint16(row.LocalPort)))
		fmt.Printf("%-20s %d\n", local, row.OwningPid)
	}
}

// ---- route print → GetIpForwardTable2 ----

func printNetRoute() {
	fmt.Println("--- Routing Table (GetIpForwardTable2) ---")

	var table *windows.MibIpForwardTable2
	err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table)
	if err != nil {
		fmt.Printf("[err] GetIpForwardTable2: %v\n", err)
		return
	}
	if table != nil {
		defer windows.FreeMibTable(unsafe.Pointer(table))
	}

	fmt.Printf("%-20s %-20s %-18s %-12s %s\n", "Destination", "Netmask", "Gateway", "Metric", "IfIndex")
	for _, row := range table.Rows() {
		// Destination prefix
		prefixLen := row.DestinationPrefix.PrefixLength
		destStr := fmt.Sprintf("%s/%d", sockaddrInetToString(&row.DestinationPrefix.Prefix), prefixLen)

		// Netmask: derive from prefix length
		maskStr := fmt.Sprintf("%d", prefixLen)

		// Next hop
		nextHop := sockaddrInetToString(&row.NextHop)

		fmt.Printf("%-20s %-20s %-18s %-12d %d\n",
			destStr, maskStr, nextHop, row.Metric, row.InterfaceIndex)
	}
}

func sockaddrInetToString(addr *windows.RawSockaddrInet) string {
	if addr.Family == AF_INET {
		v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(addr))
		return net.IP(v4.Addr[:]).String()
	}
	if addr.Family == AF_INET6 {
		v6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(addr))
		return fmt.Sprintf("[%s]", net.IP(v6.Addr[:]).String())
	}
	return fmt.Sprintf("family=%d", addr.Family)
}

// ---- arp -a → GetIpNetTable ----

func printNetArp() {
	fmt.Println("--- ARP Cache (GetIpNetTable) ---")

	var bufSize uint32 = 0
	procGetIpNetTable.Call(0, uintptr(unsafe.Pointer(&bufSize)), 0)
	if bufSize == 0 {
		fmt.Println("  (no ARP entries)")
		return
	}
	buf := make([]byte, bufSize+1024)
	ret, _, _ := procGetIpNetTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufSize)),
		0)
	if ret != 0 {
		fmt.Printf("[err] GetIpNetTable: 0x%X\n", ret)
		return
	}

	table := (*MibIpNetTable)(unsafe.Pointer(&buf[0]))
	if table.NumEntries == 0 {
		fmt.Println("  (no ARP entries)")
		return
	}

	rows := unsafe.Slice(&table.Table[0], table.NumEntries)
	fmt.Printf("%-18s %-18s %s\n", "Internet Address", "Physical Address", "Type")
	for _, row := range rows {
		ip := ipFromUint32(row.Addr)
		var mac string
		if row.PhysAddrLen == 0 {
			mac = "---"
		} else {
			parts := make([]string, row.PhysAddrLen)
			for i := uint32(0); i < row.PhysAddrLen; i++ {
				parts[i] = fmt.Sprintf("%02X", row.PhysAddr[i])
			}
			mac = joinStrings(parts, "-")
		}
		typ := "dynamic"
		if row.Type == 4 {
			typ = "static"
		} else if row.Type == 2 {
			typ = "invalid"
		}
		fmt.Printf("%-18s %-18s %s\n", ip, mac, typ)
	}
}

func joinStrings(parts []string, sep string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += sep
		}
		out += p
	}
	return out
}

// ---- netsh wlan show profiles → Wlan* API ----

func printNetWiFi() {
	fmt.Println("--- WiFi Profiles (WlanAPI) ---")

	var dwVersion uint32
	var hClient uintptr

	// WlanOpenHandle
	ret, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&dwVersion)), uintptr(unsafe.Pointer(&hClient)))
	if ret != 0 {
		fmt.Printf("[err] WlanOpenHandle: 0x%X (service may not be running)\n", ret)
		return
	}
	defer procWlanCloseHandle.Call(hClient, 0)

	// WlanEnumInterfaces
	var ifListPtr uintptr
	ret, _, _ = procWlanEnumInterfaces.Call(hClient, 0, uintptr(unsafe.Pointer(&ifListPtr)))
	if ret != 0 || ifListPtr == 0 {
		fmt.Printf("[err] WlanEnumInterfaces: 0x%X\n", ret)
		return
	}
	defer procWlanFreeMemory.Call(ifListPtr)

	ifList := (*WlanInterfaceInfoList)(unsafe.Pointer(ifListPtr))
	if ifList.NumEntries == 0 {
		fmt.Println("  (no WiFi interfaces)")
		return
	}

	interfaces := unsafe.Slice(&ifList.Info[0], ifList.NumEntries)
	for _, iface := range interfaces {
		desc := ptrToString(&iface.StrDescription[0])
		fmt.Printf("\n  Interface: %s\n", desc)

		// WlanGetProfileList
		var profileListPtr uintptr
		ret, _, _ = procWlanGetProfileList.Call(hClient,
			uintptr(unsafe.Pointer(&iface.InterfaceGuid)),
			0,
			uintptr(unsafe.Pointer(&profileListPtr)))
		if ret != 0 || profileListPtr == 0 {
			continue
		}

		pList := (*WlanProfileInfoList)(unsafe.Pointer(profileListPtr))
		profiles := unsafe.Slice(&pList.Info[0], pList.NumEntries)

		fmt.Printf("    %-30s %s\n", "SSID", "Password")
		fmt.Printf("    %s\n", strings.Repeat("-", 50))
		for _, prof := range profiles {
			name := ptrToString(&prof.ProfileName[0])

			// WlanGetProfile with plaintext key flag
			flags := uint32(WLAN_PROFILE_GET_PLAINTEXT_KEY)
			var profileXMLPtr uintptr
			ret, _, _ = procWlanGetProfile.Call(hClient,
				uintptr(unsafe.Pointer(&iface.InterfaceGuid)),
				uintptr(unsafe.Pointer(&prof.ProfileName[0])),
				0,
				uintptr(unsafe.Pointer(&profileXMLPtr)),
				uintptr(unsafe.Pointer(&flags)),
				0)

			password := ""
			if ret == 0 && profileXMLPtr != 0 {
				xmlStr := ptrToString((*uint16)(unsafe.Pointer(profileXMLPtr)))
				password = extractWifiPassword(xmlStr)
				procWlanFreeMemory.Call(profileXMLPtr)
			}
			if password == "" {
				password = "(no password / open network)"
			}
			fmt.Printf("    %-30s %s\n", name, password)
		}
		procWlanFreeMemory.Call(profileListPtr)
	}
}

// extractWifiPassword parses WLAN profile XML and returns the keyMaterial.
func extractWifiPassword(xmlData string) string {
	type WLANProfile struct {
		MSM struct {
			Security struct {
				SharedKey struct {
					KeyMaterial string `xml:"keyMaterial"`
				} `xml:"sharedKey"`
			} `xml:"security"`
		} `xml:"MSM"`
	}
	var profile WLANProfile
	if err := xml.Unmarshal([]byte(xmlData), &profile); err != nil {
		return ""
	}
	if profile.MSM.Security.SharedKey.KeyMaterial != "" {
		return profile.MSM.Security.SharedKey.KeyMaterial
	}
	return ""
}

// ---- helpers ----

// ptrToString is already defined in util.go; we rely on it here.
// joinStrings is defined above.
