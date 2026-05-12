package main

import (
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

func runAD(args []string) {
	// Parse connection flags and subcommand from args
	dc := ""
	domain := ""
	user := ""
	pass := ""
	hash := ""
	unsafe := true
	startTLS := false

	var positional []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--dc":
			if i+1 < len(args) {
				dc = args[i+1]; i++
			}
		case "-d":
			if i+1 < len(args) {
				domain = args[i+1]; i++
			}
		case "-u":
			if i+1 < len(args) {
				user = args[i+1]; i++
			}
		case "-p":
			if i+1 < len(args) {
				pass = args[i+1]; i++
			}
		case "-H":
			if i+1 < len(args) {
				hash = args[i+1]; i++
			}
		case "--tls":
			unsafe = false
		case "--starttls":
			unsafe = false
			startTLS = true
		default:
			if !strings.HasPrefix(args[i], "-") {
				positional = append(positional, args[i])
			}
		}
	}

	if len(positional) == 0 {
		printADUsage()
		return
	}
	subcmd := positional[0]

	// help doesn't need connection
	if subcmd == "help" || subcmd == "-h" || subcmd == "--help" {
		printADUsage()
		return
	}

	// Connection is required for all other subcommands
	if dc == "" || domain == "" || user == "" || (pass == "" && hash == "") {
		fmt.Println("[-] --dc, -d, -u, and -p/-H are required")
		fmt.Println()
		printADUsage()
		return
	}

	baseDN := "dc=" + strings.Replace(domain, ".", ",dc=", -1)
	schemaDN := "CN=Schema,CN=Configuration," + baseDN
	configDN := "CN=Configuration," + baseDN

	// Connect
	conn, err := adConnect(dc, domain, user, pass, hash, unsafe, startTLS)
	if err != nil {
		fmt.Printf("[-] LDAP connection failed: %v\n", err)
		return
	}
	defer conn.Close()

	switch subcmd {
	case "basic":
		adBasic(conn, baseDN, schemaDN)
	case "user":
		sub := "list"
		if len(positional) > 1 {
			sub = positional[1]
		}
		adUser(conn, baseDN, sub)
	case "computer":
		sub := "list"
		if len(positional) > 1 {
			sub = positional[1]
		}
		adComputer(conn, baseDN, sub)
	case "dc":
		adDomainControllers(conn, baseDN, domain)
	case "group":
		sub := "domain"
		if len(positional) > 1 {
			sub = positional[1]
		}
		adGroup(conn, baseDN, sub)
	case "spn":
		adSPN(conn, baseDN)
	case "gpo":
		adGPO(conn, baseDN)
	case "ou":
		adOU(conn, baseDN)
	case "trusts":
		adTrusts(conn, baseDN)
	case "exchange":
		adExchange(conn, configDN, domain)
	case "adcs":
		adADCS(conn, configDN, domain)
	case "dns":
		dnsBase := "DC=" + domain + ",CN=MicrosoftDNS,DC=DomainDnsZones," + baseDN
		adDNS(conn, dnsBase)
	case "laps":
		adLAPS(conn, schemaDN, baseDN)
	case "krbtgt":
		adKrbtgt(conn, baseDN)
	case "backdoor":
		adBackdoor(conn, baseDN)
	case "creatorsid":
		adCreatorSID(conn, baseDN)
	case "sidhistory":
		adSIDHistory(conn, baseDN)
	case "mail":
		adMail(conn, baseDN)
	case "all":
		adAll(conn, baseDN, schemaDN, configDN, domain)
	case "help", "-h", "--help":
		printADUsage()
	default:
		fmt.Printf("[-] Unknown ad subcommand: %s\n", subcmd)
		printADUsage()
	}
}

func printADUsage() {
	fmt.Println(`AD (Active Directory LDAP enumeration)

Usage:
  arscan ad --dc <dc_ip> -d <domain> -u <user> [-p <pass> | -H <hash>] <action>

Connection flags:
  --dc <ip>      Domain controller IP or hostname
  -d  <domain>   Domain name (e.g. redteam.lab)
  -u  <user>     Username
  -p  <pass>     Password
  -H  <hash>     NTLM hash
  --tls          Use LDAPS (636), default is plain LDAP (389)
  --starttls     Use StartTLS on port 389

Actions:
  basic            Domain version, SID, MAQ, password policy
  user [sub]       List users (sub=list/useful/high/locked/disabled/noexpire/mail)
  computer [sub]   List computers (sub=list/names)
  dc               Domain controllers
  group [sub]      Group members (sub=domain/enterprise/backup/all)
  spn              All service principal names
  gpo              Group Policy Objects
  ou               Organizational Units
  trusts           Domain trusts
  exchange         Exchange servers
  adcs             ADCS (Active Directory Certificate Services)
  dns              All DNS records
  laps             LAPS status and passwords
  krbtgt           Krbtgt password last set time
  backdoor         Backdoor checks (MAQ, AS-REP, Kerberoast, delegation, RBCD, SIDHistory)
  creatorsid       Objects with Creator SID
  sidhistory       Objects with SID history
  mail             Users with mail attribute
  all              Everything`)
}

func adConnect(server, domain, user, pass, hash string, unsafeConn, useStartTLS bool) (*ldap.Conn, error) {
	var conn *ldap.Conn
	var err error

	addr := fmt.Sprintf("%s:%d", server, 389)
	tlsAddr := fmt.Sprintf("%s:%d", server, 636)

	if unsafeConn {
		conn, err = ldap.Dial("tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("dial failed: %w", err)
		}
	} else if useStartTLS {
		conn, err = ldap.Dial("tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("dial failed: %w", err)
		}
		err = conn.StartTLS(&tls.Config{ServerName: server})
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("startTLS failed: %w", err)
		}
	} else {
		conn, err = ldap.DialTLS("tcp", tlsAddr, &tls.Config{ServerName: server})
		if err != nil {
			return nil, fmt.Errorf("dial TLS failed: %w", err)
		}
	}

	// Auth
	if hash != "" {
		err = conn.NTLMBindWithHash(domain, user, hash)
	} else {
		bindUser := user + "@" + domain
		err = conn.Bind(bindUser, pass)
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("bind failed: %w", err)
	}

	fmt.Printf("[+] Connected to DC: %s | Domain: %s | User: %s\n", server, domain, user)
	return conn, nil
}

// ---- Dispatch helpers ----

func adBasic(conn *ldap.Conn, baseDN, schemaDN string) {
	adDomainVersion(conn, schemaDN)
	adDomainSID(conn, baseDN)
	adMAQ(conn, baseDN)
	adDomainPolicy(conn, baseDN)
}

func adUser(conn *ldap.Conn, baseDN, sub string) {
	switch sub {
	case "list":
		adUsersAll(conn, baseDN)
	case "useful":
		adUsersUseful(conn, baseDN)
	case "high":
		adUsersHigh(conn, baseDN)
	case "locked":
		adUsersLocked(conn, baseDN)
	case "disabled":
		adUsersDisabled(conn, baseDN)
	case "noexpire":
		adUsersNoExpire(conn, baseDN)
	case "mail":
		adMail(conn, baseDN)
	default:
		fmt.Printf("[-] Unknown user subcommand: %s (use: list/useful/high/locked/disabled/noexpire/mail)\n", sub)
	}
}

func adComputer(conn *ldap.Conn, baseDN, sub string) {
	switch sub {
	case "list":
		adComputersAll(conn, baseDN)
	case "names":
		adComputersNames(conn, baseDN)
	default:
		fmt.Printf("[-] Unknown computer subcommand: %s (use: list/names)\n", sub)
	}
}

func adGroup(conn *ldap.Conn, baseDN, sub string) {
	switch sub {
	case "domain":
		adGroupMembers(conn, baseDN, "Domain Admins")
	case "enterprise":
		adGroupMembers(conn, baseDN, "Enterprise Admins")
	case "backup":
		adGroupMembers(conn, baseDN, "Backup Operators")
	case "all":
		adGroupsAll(conn, baseDN)
	default:
		adGroupMembers(conn, baseDN, sub)
	}
}

func adBackdoor(conn *ldap.Conn, baseDN string) {
	fmt.Println("--- Backdoor Checks ---")
	adMAQ(conn, baseDN)
	adAsReproast(conn, baseDN)
	adKerberoast(conn, baseDN)
	adSIDHistory(conn, baseDN)
	adRBCD(conn, baseDN)
	adUnconstrained(conn, baseDN)
	adConstrained(conn, baseDN)
	adSensitiveDelegate(conn, baseDN)
}

func adAll(conn *ldap.Conn, baseDN, schemaDN, configDN, domain string) {
	adBasic(conn, baseDN, schemaDN)
	adDomainControllers(conn, baseDN, domain)
	adExchange(conn, configDN, domain)
	adADCS(conn, configDN, domain)
	dnsBase := "DC=" + domain + ",CN=MicrosoftDNS,DC=DomainDnsZones," + baseDN
	adDNS(conn, dnsBase)
	adTrusts(conn, baseDN)
	adSPN(conn, baseDN)
	adGPO(conn, baseDN)
	adGroup(conn, baseDN, "domain")
	adGroup(conn, baseDN, "enterprise")
	adGroup(conn, baseDN, "backup")
	adUsersAll(conn, baseDN)
	adUsersUseful(conn, baseDN)
	adUsersHigh(conn, baseDN)
	adUsersLocked(conn, baseDN)
	adUsersDisabled(conn, baseDN)
	adUsersNoExpire(conn, baseDN)
	adComputersAll(conn, baseDN)
	adMail(conn, baseDN)
	adGroupsAll(conn, baseDN)
	adOU(conn, baseDN)
	adLAPS(conn, schemaDN, baseDN)
	adBackdoor(conn, baseDN)
	adCreatorSID(conn, baseDN)
	adKrbtgt(conn, baseDN)
}

// ldapSearch is a shared LDAP search helper with paging.
func ldapSearch(conn *ldap.Conn, searchDN, filter string, attributes []string) (*ldap.SearchResult, error) {
	req := ldap.NewSearchRequest(
		searchDN, ldap.ScopeWholeSubtree, ldap.DerefAlways,
		0, 0, false, filter, attributes, nil,
	)
	return conn.SearchWithPaging(req, 200)
}
