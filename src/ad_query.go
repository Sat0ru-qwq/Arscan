package main

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/bwmarrin/go-objectsid"
	"github.com/go-ldap/ldap/v3"
)

// ─── Domain Info ──────────────────────────────────────────────

func adDomainVersion(conn *ldap.Conn, schemaDN string) {
	sr, err := ldapSearch(conn, schemaDN, "(objectVersion=*)", []string{"objectVersion"})
	if err != nil || len(sr.Entries) == 0 {
		return
	}
	v := sr.Entries[0].GetAttributeValue("objectVersion")
	verMap := map[string]string{
		"13": "Windows 2000", "30": "Windows 2003", "31": "Windows 2003 R2",
		"44": "Windows 2008", "47": "Windows 2008 R2", "56": "Windows 2012",
		"69": "Windows 2012 R2", "87": "Windows 2016", "88": "Windows 2019",
	}
	ver := verMap[v]
	if ver == "" {
		ver = "Windows Server (objectVersion=" + v + ")"
	}
	fmt.Printf("Domain Version: %s\n", ver)
}

func adDomainSID(conn *ldap.Conn, baseDN string) {
	sr, err := ldapSearch(conn, baseDN, "(objectClass=domainDNS)", []string{"objectSid"})
	if err != nil || len(sr.Entries) == 0 {
		return
	}
	sidBytes := sr.Entries[0].GetRawAttributeValue("objectSid")
	if sidBytes == nil {
		return
	}
	sid := objectsid.Decode(sidBytes)
	fmt.Printf("Domain SID    : %s\n", sid.String())
}

func adMAQ(conn *ldap.Conn, baseDN string) {
	sr, err := ldapSearch(conn, baseDN, "(ms-DS-MachineAccountQuota=*)", []string{"ms-DS-MachineAccountQuota"})
	if err != nil || len(sr.Entries) == 0 {
		return
	}
	fmt.Printf("MAQ           : %s\n", sr.Entries[0].GetAttributeValue("ms-DS-MachineAccountQuota"))
}

func adDomainPolicy(conn *ldap.Conn, baseDN string) {
	sr, err := ldapSearch(conn, baseDN, "(objectClass=domainDNS)",
		[]string{"minPwdLength", "minPwdAge", "maxPwdAge", "pwdHistoryLength", "lockoutThreshold", "lockoutDuration"})
	if err != nil || len(sr.Entries) == 0 {
		return
	}
	e := sr.Entries[0]
	fmt.Printf("Password Policy:\n")
	fmt.Printf("  minPwdLength    : %s\n", e.GetAttributeValue("minPwdLength"))
	fmt.Printf("  minPwdAge       : %s day(s)\n", convertPwdAge(e.GetAttributeValue("minPwdAge")))
	fmt.Printf("  maxPwdAge       : %s day(s)\n", convertPwdAge(e.GetAttributeValue("maxPwdAge")))
	fmt.Printf("  pwdHistoryLength: %s\n", e.GetAttributeValue("pwdHistoryLength"))
	fmt.Printf("  lockoutThreshold: %s\n", e.GetAttributeValue("lockoutThreshold"))
	fmt.Printf("  lockoutDuration : %s min(s)\n", convertLockout(e.GetAttributeValue("lockoutDuration")))
}

// ─── Users ────────────────────────────────────────────────────

func adUsersAll(conn *ldap.Conn, baseDN string) {
	filter := "(&(objectCategory=person)(objectClass=user)(SamAccountName=*))"
	attrs := []string{"sAMAccountName", "adminCount", "lastLogon", "pwdLastSet",
		"userPrincipalName", "displayName", "givenName", "description", "distinguishedName", "memberOf"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		fmt.Printf("[-] user search: %v\n", err)
		return
	}
	fmt.Printf("--- All Users (%d) ---\n", len(sr.Entries))
	keywords := []string{"cred", "pass", "pw", "spring", "summer", "fall", "winter"}
	for _, e := range sr.Entries {
		sam := e.GetAttributeValue("sAMAccountName")
		desc := e.GetAttributeValue("description")
		lastLogon := adConvertTime(e.GetAttributeValue("lastLogon"))
		pwdSet := adConvertTime(e.GetAttributeValue("pwdLastSet"))
		fmt.Printf("  %-25s lastLogon=%s pwdSet=%s adminCount=%s\n",
			sam, lastLogon, pwdSet, e.GetAttributeValue("adminCount"))
		for _, kw := range keywords {
			if caseInsensitiveContains(desc, kw) {
				fmt.Printf("    [!] Sensitive keyword '%s' in description!\n", kw)
				break
			}
		}
	}
}

func adUsersUseful(conn *ldap.Conn, baseDN string) {
	filter := "(&(objectCategory=person)(objectClass=user)(!userAccountControl:1.2.840.113556.1.4.803:=2)(!lockoutTime>=1))"
	attrs := []string{"sAMAccountName"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		fmt.Printf("[-] useful user search: %v\n", err)
		return
	}
	fmt.Printf("--- Useful Users (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("sAMAccountName"))
	}
}

func adUsersHigh(conn *ldap.Conn, baseDN string) {
	filter := "(&(objectCategory=person)(objectClass=user)(!userAccountControl:1.2.840.113556.1.4.803:=2)(!lockoutTime>=1)(admincount=1))"
	attrs := []string{"sAMAccountName"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		fmt.Printf("[-] high user search: %v\n", err)
		return
	}
	fmt.Printf("--- High-Value Users (admincount=1) (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("sAMAccountName"))
	}
}

func adUsersLocked(conn *ldap.Conn, baseDN string) {
	filter := "(&(sAMAccountType=805306368)(lockoutTime>=1))"
	attrs := []string{"sAMAccountName", "displayName", "description", "adminCount"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Locked Users (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("sAMAccountName"))
	}
}

func adUsersDisabled(conn *ldap.Conn, baseDN string) {
	filter := "(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=2))"
	attrs := []string{"sAMAccountName", "displayName", "description", "adminCount"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Disabled Users (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("sAMAccountName"))
	}
}

func adUsersNoExpire(conn *ldap.Conn, baseDN string) {
	filter := "(&(samAccountType=805306368)(|(UserAccountControl:1.2.840.113556.1.4.803:=65536)(msDS-UserDontExpirePassword=TRUE)))"
	attrs := []string{"sAMAccountName", "displayName", "description", "whenCreated"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Users with Non-Expiring Passwords (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("sAMAccountName"))
	}
}

func adMail(conn *ldap.Conn, baseDN string) {
	filter := "(&(objectCategory=person)(objectClass=user)(SamAccountName=*)(mail=*))"
	attrs := []string{"sAMAccountName", "mail"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Users with Mail (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %-25s %s\n", e.GetAttributeValue("sAMAccountName"), e.GetAttributeValue("mail"))
	}
}

// ─── Computers & DC ───────────────────────────────────────────

func adComputersAll(conn *ldap.Conn, baseDN string) {
	filter := "(&(objectCategory=Computer)(SamAccountName=*))"
	attrs := []string{"sAMAccountName", "dNSHostName", "operatingSystem", "operatingSystemVersion"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Computers (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		os := e.GetAttributeValue("operatingSystem")
		ver := e.GetAttributeValue("operatingSystemVersion")
		fmt.Printf("  %-25s %-30s %s %s\n",
			e.GetAttributeValue("sAMAccountName"),
			e.GetAttributeValue("dNSHostName"), os, ver)
	}
}

func adComputersNames(conn *ldap.Conn, baseDN string) {
	sr, err := ldapSearch(conn, baseDN, "(objectCategory=computer)", []string{"sAMAccountName"})
	if err != nil {
		return
	}
	fmt.Printf("--- Computer Names (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("sAMAccountName"))
	}
}

func adDomainControllers(conn *ldap.Conn, baseDN, domain string) {
	filter := "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))"
	attrs := []string{"sAMAccountName", "dNSHostName", "operatingSystem", "operatingSystemVersion"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Domain Controllers (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		hostname := strings.Replace(e.GetAttributeValue("sAMAccountName"), "$", "", -1)
		ips := adGetIPByName(conn, domain, hostname)
		ipStr := strings.Join(ips, " ")
		fmt.Printf("  %-25s %-30s %s [%s] IP: %s\n",
			e.GetAttributeValue("sAMAccountName"),
			e.GetAttributeValue("dNSHostName"),
			e.GetAttributeValue("operatingSystem"),
			e.GetAttributeValue("operatingSystemVersion"),
			ipStr)
	}
}

// ─── Groups ───────────────────────────────────────────────────

func adGroupsAll(conn *ldap.Conn, baseDN string) {
	filter := "(&(objectClass=group)(samaccountname=*))"
	attrs := []string{"sAMAccountName", "description", "adminCount"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Groups (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %-30s adminCount=%s\n",
			e.GetAttributeValue("sAMAccountName"),
			e.GetAttributeValue("adminCount"))
	}
}

func adGroupMembers(conn *ldap.Conn, baseDN, group string) {
	groupDN := adGetGroupDN(conn, baseDN, group)
	if groupDN == "" {
		fmt.Printf("[-] Group '%s' not found\n", group)
		return
	}
	filter := "(&(objectCategory=user)(memberOf=" + groupDN + "))"
	attrs := []string{"sAMAccountName", "displayName", "distinguishedName"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- %s (%d) ---\n", group, len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("sAMAccountName"))
	}
}

func adGetGroupDN(conn *ldap.Conn, baseDN, group string) string {
	sr, err := ldapSearch(conn, baseDN,
		"(&(objectCategory=group)(samaccountname="+group+"))",
		[]string{"distinguishedName"})
	if err != nil || len(sr.Entries) == 0 {
		return ""
	}
	return sr.Entries[0].DN
}

// ─── Security: SPN, Delegation, RBCD ──────────────────────────

func adSPN(conn *ldap.Conn, baseDN string) {
	filter := "(servicePrincipalName=*)"
	attrs := []string{"sAMAccountName", "servicePrincipalName", "dNSHostName", "memberOf"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	total := 0
	for _, e := range sr.Entries {
		spns := e.GetAttributeValues("servicePrincipalName")
		total += len(spns)
	}
	fmt.Printf("--- SPN (%d total) ---\n", total)
	for _, e := range sr.Entries {
		da := ""
		if caseInsensitiveContains(e.GetAttributeValue("memberOf"), "Domain Admins") {
			da = " [DA]"
		}
		for _, spn := range e.GetAttributeValues("servicePrincipalName") {
			fmt.Printf("  %-25s %s%s\n", e.GetAttributeValue("sAMAccountName"), spn, da)
		}
	}
}

func adAsReproast(conn *ldap.Conn, baseDN string) {
	filter := "(userAccountControl:1.2.840.113556.1.4.803:=4194304)"
	attrs := []string{"sAMAccountName", "whenCreated"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- AS-REP Roastable Users (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("sAMAccountName"))
	}
}

func adKerberoast(conn *ldap.Conn, baseDN string) {
	filter := "(&(servicePrincipalName=*)(!(objectclass=computer)))"
	attrs := []string{"distinguishedName", "servicePrincipalName"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Kerberoastable Users (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n  -> %s\n",
			e.GetAttributeValue("distinguishedName"),
			e.GetAttributeValue("servicePrincipalName"))
	}
}

func adUnconstrained(conn *ldap.Conn, baseDN string) {
	filter := "(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))"
	attrs := []string{"sAMAccountName", "whenCreated"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Unconstrained Delegation (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("sAMAccountName"))
	}
}

func adConstrained(conn *ldap.Conn, baseDN string) {
	filter := "(userAccountControl:1.2.840.113556.1.4.803:=16777216)"
	attrs := []string{"sAMAccountName", "msDS-AllowedToDelegateTo"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Constrained Delegation (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n    -> %s\n",
			e.GetAttributeValue("sAMAccountName"),
			e.GetAttributeValue("msDS-AllowedToDelegateTo"))
	}
}

func adSensitiveDelegate(conn *ldap.Conn, baseDN string) {
	filter := "(userAccountControl:1.2.840.113556.1.4.803:=1048576)"
	attrs := []string{"sAMAccountName", "whenCreated"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Sensitive (Not Delegatable) Accounts (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("sAMAccountName"))
	}
}

func adRBCD(conn *ldap.Conn, baseDN string) {
	filter := "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)"
	attrs := []string{"sAMAccountName", "whenCreated"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- RBCD Targets (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("sAMAccountName"))
	}
}

// ─── Infrastructure: Exchange, ADCS, DNS, GPO, OU ─────────────

func adExchange(conn *ldap.Conn, configDN, domain string) {
	filter := "(objectCategory=msExchExchangeServer)"
	attrs := []string{"name", "serialNumber", "msExchInstallPath"}
	sr, err := ldapSearch(conn, configDN, filter, attrs)
	if err != nil || len(sr.Entries) == 0 {
		fmt.Printf("--- Exchange: Not found\n")
		return
	}
	fmt.Printf("--- Exchange Servers (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		ver := e.GetAttributeValue("serialNumber")
		verStr := adExchangeVersion(ver)
		ips := adGetIPByName(conn, domain, e.GetAttributeValue("name"))
		fmt.Printf("  %-25s %s IP: %s\n",
			e.GetAttributeValue("name"), verStr, strings.Join(ips, " "))
	}
}

func adExchangeVersion(ver string) string {
	switch {
	case strings.Contains(ver, "15.2"):
		return "Exchange 2019"
	case strings.Contains(ver, "15.1"):
		return "Exchange 2016"
	case strings.Contains(ver, "15.0"):
		return "Exchange 2013"
	case strings.Contains(ver, "14."):
		return "Exchange 2010"
	case strings.Contains(ver, "8."):
		return "Exchange 2007"
	default:
		return "Exchange (" + ver + ")"
	}
}

func adADCS(conn *ldap.Conn, configDN, domain string) {
	pkiBase := "CN=Public Key Services,CN=Services," + configDN
	// Root CA
	sr, _ := ldapSearch(conn, pkiBase, "(objectclass=certificationAuthority)",
		[]string{"cn", "distinguishedName", "whenCreated"})
	// Enrollment CA
	sr1, _ := ldapSearch(conn, pkiBase, "(objectClass=pKIEnrollmentService)",
		[]string{"cn", "dNSHostName", "distinguishedName", "whenCreated"})

	if len(sr.Entries) == 0 && len(sr1.Entries) == 0 {
		fmt.Printf("--- ADCS: Not found\n")
		return
	}
	fmt.Printf("--- ADCS ---\n")
	for _, e := range sr.Entries {
		if strings.Contains(e.GetAttributeValue("distinguishedName"), "Certification Authorities") {
			fmt.Printf("  [Root CA] %s\n", e.GetAttributeValue("cn"))
		}
	}
	for _, e := range sr1.Entries {
		hostname := strings.Replace(e.GetAttributeValue("dNSHostName"), "."+domain, "", -1)
		ips := adGetIPByName(conn, domain, hostname)
		fmt.Printf("  [Enrollment CA] %s (%s) IP: %s\n",
			e.GetAttributeValue("cn"),
			e.GetAttributeValue("dNSHostName"),
			strings.Join(ips, " "))
	}
}

func adDNS(conn *ldap.Conn, dnsBase string) {
	sr, err := ldapSearch(conn, dnsBase, "(objectClass=dnsNode)",
		[]string{"name", "dnsRecord", "whenCreated"})
	if err != nil {
		fmt.Printf("[-] DNS search: %v\n", err)
		return
	}
	count := 0
	fmt.Printf("--- DNS Records ---\n")
	for _, e := range sr.Entries {
		name := e.GetAttributeValue("name")
		if name == "DomainDnsZones" || name == "ForestDnsZones" || name == "@" {
			continue
		}
		for _, raw := range e.GetRawAttributeValues("dnsRecord") {
			ip := processDnsRecord(raw)
			if ip != "" {
				fmt.Printf("  %-40s %s\n", name, ip)
				count++
			}
		}
	}
	if count == 0 {
		fmt.Printf("  (no A/AAAA records found)\n")
	}
}

func adGPO(conn *ldap.Conn, baseDN string) {
	filter := "(objectClass=groupPolicyContainer)"
	attrs := []string{"displayName", "gPCFileSysPath"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- GPOs (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %-45s %s\n",
			e.GetAttributeValue("displayName"),
			e.GetAttributeValue("gPCFileSysPath"))
	}
}

func adOU(conn *ldap.Conn, baseDN string) {
	filter := "(&(objectCategory=organizationalUnit)(ou=*))"
	attrs := []string{"ou", "whenCreated"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- OUs (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		fmt.Printf("  %s\n", e.GetAttributeValue("ou"))
	}
}

// ─── Trusts ───────────────────────────────────────────────────

func adTrusts(conn *ldap.Conn, baseDN string) {
	filter := "(objectClass=trustedDomain)"
	attrs := []string{"trustPartner", "trustType", "trustDirection", "trustAttributes", "whenCreated"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	fmt.Printf("--- Domain Trusts (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		dirMap := map[string]string{"0": "Disabled", "1": "Inbound", "2": "Outbound", "3": "Bidirectional"}
		dir := dirMap[e.GetAttributeValue("trustDirection")]
		if dir == "" {
			dir = e.GetAttributeValue("trustDirection")
		}
		attr := e.GetAttributeValue("trustAttributes")
		attrStr := adTrustAttr(attr)
		fmt.Printf("  Trust Partner: %s\n", e.GetAttributeValue("trustPartner"))
		fmt.Printf("    Direction  : %s\n", dir)
		fmt.Printf("    Attributes : %s\n", attrStr)
	}
}

func adTrustAttr(attr string) string {
	m := map[string]string{
		"1": "non_transitive", "2": "uplevel_only", "4": "quarantined_domain",
		"8": "forest_transitive", "10": "cross_organization", "20": "within_forest",
		"40": "treat_as_external", "80": "trust_uses_rc4_encryption",
		"100": "trust_uses_aes_keys",
	}
	if v, ok := m[attr]; ok {
		return v
	}
	return attr
}

// ─── LAPS ─────────────────────────────────────────────────────

func adLAPS(conn *ldap.Conn, schemaDN, baseDN string) {
	// Check if LAPS exists
	sr, _ := ldapSearch(conn, schemaDN, "(CN=ms-Mcs-AdmPwd)", []string{"cn"})
	if len(sr.Entries) == 0 {
		fmt.Printf("LAPS: Not available in schema\n")
		return
	}
	fmt.Printf("LAPS: Available in schema\n")

	// Try to read passwords
	filter := "(&(objectCategory=Computer))"
	attrs := []string{"dNSHostName", "ms-Mcs-AdmPwd"}
	sr2, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	found := 0
	for _, e := range sr2.Entries {
		pwd := e.GetAttributeValue("ms-Mcs-AdmPwd")
		if pwd != "" {
			fmt.Printf("  %s -> %s\n", e.GetAttributeValue("dNSHostName"), pwd)
			found++
		}
	}
	fmt.Printf("LAPS passwords exposed: %d\n", found)
}

// ─── Krbtgt ──────────────────────────────────────────────────

func adKrbtgt(conn *ldap.Conn, baseDN string) {
	sr, err := ldapSearch(conn, baseDN,
		"(&(objectCategory=person)(objectClass=user)(SamAccountName=krbtgt))",
		[]string{"pwdLastSet"})
	if err != nil || len(sr.Entries) == 0 {
		return
	}
	t := adConvertTime(sr.Entries[0].GetAttributeValue("pwdLastSet"))
	fmt.Printf("Krbtgt password last set: %s\n", t)
}

// ─── Creator SID & SID History ────────────────────────────────

func adCreatorSID(conn *ldap.Conn, baseDN string) {
	filter := "(mS-DS-CreatorSID=*)"
	attrs := []string{"sAMAccountName", "mS-DS-CreatorSID"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	if len(sr.Entries) == 0 {
		fmt.Printf("--- Creator SID: None\n")
		return
	}
	fmt.Printf("--- Creator SID (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		raw := e.GetRawAttributeValue("mS-DS-CreatorSID")
		owner := adResolveSID(conn, baseDN, raw)
		fmt.Printf("  %s -> %s\n", e.GetAttributeValue("sAMAccountName"), owner)
	}
}

func adSIDHistory(conn *ldap.Conn, baseDN string) {
	filter := "(sidhistory=*)"
	attrs := []string{"sAMAccountName", "sIDHistory"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return
	}
	if len(sr.Entries) == 0 {
		fmt.Printf("--- SID History: None\n")
		return
	}
	fmt.Printf("--- SID History (%d) ---\n", len(sr.Entries))
	for _, e := range sr.Entries {
		raw := e.GetRawAttributeValue("sIDHistory")
		if raw == nil {
			continue
		}
		sid := objectsid.Decode(raw)
		owner := adResolveSID(conn, baseDN, raw)
		fmt.Printf("  %s -> %s (%s)\n",
			e.GetAttributeValue("sAMAccountName"), owner, sid.String())
	}
}

// adResolveSID looks up an object by SID bytes and returns its sAMAccountName.
func adResolveSID(conn *ldap.Conn, baseDN string, sidBytes []byte) string {
	if sidBytes == nil {
		return "unknown"
	}
	sid := objectsid.Decode(sidBytes)
	sidStr := sid.String()

	// Brute-force approach: iterate objects and match SID
	filter := "(&(|(objectCategory=person)(objectCategory=Computer))(objectSid=*))"
	attrs := []string{"sAMAccountName", "objectSid"}
	sr, err := ldapSearch(conn, baseDN, filter, attrs)
	if err != nil {
		return sidStr
	}
	for _, e := range sr.Entries {
		raw := e.GetRawAttributeValue("objectSid")
		if raw == nil {
			continue
		}
		s := objectsid.Decode(raw)
		if s.String() == sidStr {
			return e.GetAttributeValue("sAMAccountName")
		}
	}
	return sidStr
}

// ─── DNS Record Helpers ──────────────────────────────────────

func adGetIPByName(conn *ldap.Conn, domain, hostname string) []string {
	dnsBase := "DC=" + domain + ",CN=MicrosoftDNS,DC=DomainDnsZones," +
		"dc=" + strings.Replace(domain, ".", ",dc=", -1)
	filter := "(&(objectCategory=dnsNode)(name=" + hostname + "))"
	attrs := []string{"name", "dnsRecord"}
	sr, err := ldapSearch(conn, dnsBase, filter, attrs)
	if err != nil {
		return nil
	}
	var ips []string
	for _, e := range sr.Entries {
		for _, raw := range e.GetRawAttributeValues("dnsRecord") {
			ip := processDnsRecord(raw)
			if ip != "" {
				ips = append(ips, ip)
			}
		}
	}
	return ips
}

func processDnsRecord(record []byte) string {
	// record: DNS_RPC_RECORD struct
	// bytes 2-3: rdatatype (word LE)
	if len(record) < 28 {
		return ""
	}
	rdatatype := int(record[2]) | int(record[3])<<8
	if rdatatype != 1 { // A record only
		return ""
	}
	// IP bytes at offset 24-27
	return fmt.Sprintf("%d.%d.%d.%d", record[24], record[25], record[26], record[27])
}

// ─── Time Conversion ─────────────────────────────────────────

func adConvertTime(ldapTime string) string {
	if ldapTime == "" || ldapTime == "0" {
		return "-"
	}
	t, err := strconv.ParseInt(ldapTime, 10, 64)
	if err != nil {
		return ldapTime
	}
	if t == 0 {
		return "-"
	}
	winSecs := t / 10000000
	unixSecs := winSecs - 11644473600
	return time.Unix(unixSecs, 0).Format("2006-01-02 15:04:05")
}

func convertPwdAge(pwdage string) string {
	if pwdage == "" {
		return "-"
	}
	f, err := strconv.ParseFloat(strings.Replace(pwdage, "-", "", -1), 64)
	if err != nil {
		return pwdage
	}
	days := math.Floor(((f / (60 * 10000000)) / 60) / 24)
	return strconv.Itoa(int(days))
}

func convertLockout(lockout string) string {
	if lockout == "" {
		return "-"
	}
	i, err := strconv.Atoi(strings.Replace(lockout, "-", "", -1))
	if err != nil {
		return lockout
	}
	return strconv.Itoa(i / (60 * 10000000))
}

func caseInsensitiveContains(s, substr string) bool {
	return strings.Contains(strings.ToUpper(s), strings.ToUpper(substr))
}
