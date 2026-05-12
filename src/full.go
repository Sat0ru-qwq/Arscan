package main

import "fmt"

func runEvaluate() {
	fmt.Println("===========================================")
	fmt.Println("  Arscan - Quick Evaluate (Stealth)")
	fmt.Println("===========================================")
	fmt.Println()

	runSystem(nil)
	fmt.Println()

	runNetwork([]string{"ipconfig"})
	fmt.Println()

	runProcess([]string{"list"})
	fmt.Println()

	runUser([]string{"admins"})
	runUser([]string{"privs"})
	fmt.Println()

	runHardware(nil)
	fmt.Println()

	runSecurity([]string{"defender"})
	fmt.Println()

	runDomain([]string{"info"})
	fmt.Println()

	runCredential([]string{"edge-mem"})
	fmt.Println()

	runCredApps(nil)
	fmt.Println()

	runClipboard([]string{"text"})
	fmt.Println()

	fmt.Println("===========================================")
	fmt.Println("  Evaluate Complete")
	fmt.Println("===========================================")
}

func runFull() {
	fmt.Println("===========================================")
	fmt.Println("  Arscan - Full System Enumeration")
	fmt.Println("===========================================")
	fmt.Println()

	runSystem(nil)
	fmt.Println()

	runNetwork(nil)
	fmt.Println()

	runProcess(nil)
	fmt.Println()

	runUser(nil)
	fmt.Println()

	runHardware(nil)
	fmt.Println()

	runSecurity(nil)
	fmt.Println()

	runDesktop(nil)
	fmt.Println()

	runCredential(nil)
	fmt.Println()

	runCredApps(nil)
	fmt.Println()

	runClipboard(nil)
	fmt.Println()

	runDomain(nil)
	fmt.Println("===========================================")
	fmt.Println("  Enumeration Complete")
	fmt.Println("===========================================")
}
