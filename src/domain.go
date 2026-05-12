package main

import (
	"fmt"
	"os"
	"strings"
	"unsafe"
)

// netapi32 (extended)
var (

	procNetWkstaGetInfo          = netapi32.NewProc("NetWkstaGetInfo")
	procDsEnumerateDomainTrustsW = netapi32.NewProc("DsEnumerateDomainTrustsW")
	procDsGetDcNameW             = netapi32.NewProc("DsGetDcNameW")
)

const (
	NetWkstaInfoLevel100 = 100

	DS_DOMAIN_IN_FOREST      = 0x0001
	DS_DOMAIN_DIRECT_OUTBOUND = 0x0002
	DS_DOMAIN_TREE_ROOT      = 0x0004
	DS_DOMAIN_PRIMARY        = 0x0008
	DS_DOMAIN_NATIVE_MODE    = 0x0010
	DS_DOMAIN_DIRECT_INBOUND = 0x0020

	DS_RETURN_DNS_NAME     = 0x40000000
	DS_RETURN_FLAT_NAME    = 0x80000000
	DS_RETURN_IP_ADDRESS   = 0x04000000
	DS_IP_REQUIRED         = 0x20000000
	DS_DIRECTORY_SERVICE_REQUIRED = 0x00000010
	DS_DIRECTORY_SERVICE_PREFERRED = 0x00000020
)

type WkstaInfo100 struct {
	platformID   uint32
	computerName *uint16
	lanGroup     *uint16
	majorVer     uint32
	minorVer     uint32
}

type DsDomainTrustInfoW struct {
	NetbiosDomainName *uint16
	DnsDomainName     *uint16
	Flags             uint32
	ParentIndex       uint32
	TrustType         uint32
	TrustAttributes   uint32
	DomainSid         uintptr // PSID
	DomainGuid        GUID
}

type GUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type DomainControllerInfo struct {
	DomainGuid               GUID
	DnsDomainName            *uint16
	NetbiosDomainName        *uint16
	FlatName                 *uint16
	DcSiteName               *uint16
	ClientSiteName           *uint16
	DnsHostName              *uint16
	LdapServerName           *uint16
	NetbiosComputerName      *uint16
	KdcServerName            *uint16
	LogonServerName          *uint16
	ComputerObjectName       *uint16
	Flags                    uint32
	DcDnsHostName            *uint16
	DcSiteDomainPrefix       *uint16
	DcSitePrefix             *uint16
	DcTopologyName           *uint16
	DcLongName               *uint16
	DcShortName              *uint16
}

// ---- Dispatcher ----

func runDomain(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}

	switch sub {
	case "":
		fmt.Println("=== Domain Information ==================")
		printDomainInfo()
		printDomainConfig()
		printDomainTrusts()
		printLogonServer()
		printDC()
	case "info":
		printDomainInfo()
		printLogonServer()
	case "trusts":
		printDomainTrusts()
	case "dc":
		printDC()
	case "config":
		printDomainConfig()
	default:
		fmt.Printf("Unknown domain subcommand: %s\n", sub)
	}
}

// ---- NetWkstaGetInfo (existing) ----

func printDomainInfo() {
	info, err := getWorkstationInfo()
	if err != nil {
		fmt.Printf("[err] NetWkstaGetInfo: %v\n", err)
		return
	}
	computerName := ptrToString(info.computerName)
	domain := ptrToString(info.lanGroup)
	fmt.Printf("Computer Name   : %s\n", computerName)
	fmt.Printf("Domain/Workgroup: %s\n", domain)
}

// ---- net config workstation (→ map through registry/environment, no external cmd) ----

func printDomainConfig() {
	fmt.Println("--- Workstation Configuration ---")
	fmt.Printf("  Computer Name    : %s\n", os.Getenv("COMPUTERNAME"))
	fmt.Printf("  User Name        : %s\n", os.Getenv("USERNAME"))
	fmt.Printf("  Logon Domain     : %s\n", os.Getenv("USERDOMAIN"))
	fmt.Printf("  Logon Server     : %s\n", os.Getenv("LOGONSERVER"))
	fmt.Printf("  DNS Domain       : %s\n", os.Getenv("USERDNSDOMAIN"))
}

// ---- nltest /domain_trusts → DsEnumerateDomainTrustsW ----

func printDomainTrusts() {
	fmt.Println("--- Domain Trusts (DsEnumerateDomainTrustsW) ---")

	var buf uintptr
	var count uint32

	ret, _, _ := procDsEnumerateDomainTrustsW.Call(
		0, // local computer
		DS_DOMAIN_IN_FOREST|DS_DOMAIN_DIRECT_OUTBOUND|DS_DOMAIN_DIRECT_INBOUND,
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&count)),
	)

	if ret != 0 {
		fmt.Printf("[err] DsEnumerateDomainTrustsW: 0x%X\n", ret)
		return
	}
	defer procNetApiBufferFree.Call(buf)

	if count == 0 || buf == 0 {
		fmt.Println("  (no trusts / not in a domain)")
		return
	}

	trusts := unsafe.Slice((*DsDomainTrustInfoW)(unsafe.Pointer(buf)), count)
	for _, t := range trusts {
		dnsName := ptrToString(t.DnsDomainName)
		netbiosName := ptrToString(t.NetbiosDomainName)

		var flags []string
		if t.Flags&DS_DOMAIN_IN_FOREST != 0 {
			flags = append(flags, "IN_FOREST")
		}
		if t.Flags&DS_DOMAIN_DIRECT_OUTBOUND != 0 {
			flags = append(flags, "OUTBOUND")
		}
		if t.Flags&DS_DOMAIN_DIRECT_INBOUND != 0 {
			flags = append(flags, "INBOUND")
		}
		if t.Flags&DS_DOMAIN_PRIMARY != 0 {
			flags = append(flags, "PRIMARY")
		}
		if t.Flags&DS_DOMAIN_NATIVE_MODE != 0 {
			flags = append(flags, "NATIVE_MODE")
		}

		trustType := "Unknown"
		switch t.TrustType {
		case 1:
			trustType = "Downlevel"
		case 2:
			trustType = "Uplevel"
		case 3:
			trustType = "MIT"
		}

		if dnsName != "" {
			fmt.Printf("  DNS  : %s\n", dnsName)
		}
		if netbiosName != "" {
			fmt.Printf("  NetBIOS: %s\n", netbiosName)
		}
		fmt.Printf("  Type : %s\n", trustType)
		fmt.Printf("  Flags: %s\n", strings.Join(flags, " | "))
		fmt.Println()
	}
}

// ---- nltest /dsgetdc:. → DsGetDcNameW ----

func printDC() {
	fmt.Println("--- DC Discovery (DsGetDcNameW) ---")

	var buf uintptr

	// DsGetDcNameW(NULL, NULL, NULL, NULL, DS_DIRECTORY_SERVICE_REQUIRED|DS_RETURN_DNS_NAME|DS_IP_REQUIRED, &pDCI)
	ret, _, _ := procDsGetDcNameW.Call(
		0, // no specific server
		0, // no specific domain (use current)
		0, // no domain GUID
		0, // no site name
		DS_DIRECTORY_SERVICE_REQUIRED|DS_RETURN_DNS_NAME, // flags
		uintptr(unsafe.Pointer(&buf)),
	)

	if ret != 0 {
		// Retry with different flags
		ret, _, _ = procDsGetDcNameW.Call(
			0, 0, 0, 0,
			DS_DIRECTORY_SERVICE_PREFERRED|DS_RETURN_DNS_NAME,
			uintptr(unsafe.Pointer(&buf)),
		)
	}

	if ret != 0 || buf == 0 {
		fmt.Println("  (not in a domain / no DC found)")
		return
	}
	defer procNetApiBufferFree.Call(buf)

	dci := (*DomainControllerInfo)(unsafe.Pointer(buf))

	dnsName := ptrToString(dci.DnsHostName)
	dcName := ptrToString(dci.DcDnsHostName)
	ldapServer := ptrToString(dci.LdapServerName)
	netbios := ptrToString(dci.NetbiosComputerName)
	clientSite := ptrToString(dci.ClientSiteName)
	dcSite := ptrToString(dci.DcSiteName)

	fmt.Printf("  DNS Host Name       : %s\n", dnsName)
	if dcName != "" {
		fmt.Printf("  DC DNS Host Name    : %s\n", dcName)
	}
	if ldapServer != "" {
		fmt.Printf("  LDAP Server         : %s\n", ldapServer)
	}
	if netbios != "" {
		fmt.Printf("  NetBIOS Name        : %s\n", netbios)
	}
	if clientSite != "" {
		fmt.Printf("  Client Site         : %s\n", clientSite)
	}
	if dcSite != "" {
		fmt.Printf("  DC Site             : %s\n", dcSite)
	}

	if dci.Flags&DS_IP_REQUIRED != 0 {
		fmt.Println("  IP Required         : Yes")
	}
}

// ---- Environment-based helpers (existing) ----

func printLogonServer() {
	fmt.Printf("  LOGONSERVER  : %s\n", os.Getenv("LOGONSERVER"))
	fmt.Printf("  USERDOMAIN   : %s\n", os.Getenv("USERDOMAIN"))
	fmt.Printf("  USERDNSDOMAIN: %s\n", os.Getenv("USERDNSDOMAIN"))
}

// ---- NetWkstaGetInfo (existing) ----

func getWorkstationInfo() (*WkstaInfo100, error) {
	var buf uintptr
	ret, _, _ := procNetWkstaGetInfo.Call(
		0, NetWkstaInfoLevel100, uintptr(unsafe.Pointer(&buf)),
	)
	if ret != 0 {
		return nil, fmt.Errorf("error code %d", ret)
	}
	defer procNetApiBufferFree.Call(buf)
	return (*WkstaInfo100)(unsafe.Pointer(buf)), nil
}
