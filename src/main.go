package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}

	subcommand := os.Args[1]
	args := os.Args[2:]

	// Top-level interactive mode
	if subcommand == "-i" || subcommand == "--interactive" {
		runMainInteractive()
		return
	}

	dispatch(subcommand, args)
}

func runMainInteractive() {
	reader := newReader()
	fmt.Println(`  █████╗ ██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗
 ██╔══██╗██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║
 ███████║██████╔╝███████╗██║     ███████║██╔██╗ ██║
 ██╔══██║██╔══██╗╚════██║██║     ██╔══██║██║╚██╗██║
 ██║  ██║██║  ██║███████║╚██████╗██║  ██║██║ ╚████║
 ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
   Windows Host Information Gathering Tool  (Win32 API)
   Type 'help' for commands, 'exit' to quit.`)
	for {
		fmt.Print("\narscan> ")
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if lower == "exit" || lower == "quit" || lower == "q" {
			fmt.Println("Bye!")
			break
		}

		fields := parseArgs(line)
		if len(fields) == 0 {
			continue
		}

		dispatch(fields[0], fields[1:])
	}
}

// parseArgs splits a command line into arguments, respecting quoted strings.
func parseArgs(line string) []string {
	var args []string
	current := ""
	inQuote := false
	quoteChar := byte(0)

	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote {
			if c == quoteChar {
				inQuote = false
			} else {
				current += string(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = true
			quoteChar = c
			continue
		}
		if c == ' ' || c == '\t' {
			if current != "" {
				args = append(args, current)
				current = ""
			}
			continue
		}
		current += string(c)
	}
	if current != "" {
		args = append(args, current)
	}
	return args
}

func dispatch(subcommand string, args []string) {
	switch subcommand {
	case "system":
		runSystem(args)
	case "network":
		runNetwork(args)
	case "process":
		runProcess(args)
	case "user":
		runUser(args)
	case "hardware":
		runHardware(args)
	case "security":
		runSecurity(args)
	case "credential":
		runCredential(args)
	case "credapps":
		runCredApps(args)
	case "desktop":
		runDesktop(args)
	case "domain":
		runDomain(args)
	case "clipboard":
		runClipboard(args)
	case "ad":
		runAD(args)
	case "history":
		runCommandHistory()
	case "runmru":
		runRunMRU()
	case "files":
		runUserFileInfo()
	case "rdphist":
		runRDPHistory()
	case "iis":
		runIISInfo()
	case "postex":
		runPostEx(args)
	case "swinfo":
		runSoftwareInfo()
	case "evaluate":
		if len(args) >= 1 && args[0] == "-full" {
			runFull()
		} else {
			runEvaluate()
		}
	case "help", "-h", "--help":
		printUsage()
	case "-i", "--interactive":
		fmt.Println("Already in interactive mode.")
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", subcommand)
		fmt.Println("Type 'help' for available commands.")
	}
}

func printUsage() {
	fmt.Println(`  █████╗ ██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗
 ██╔══██╗██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║
 ███████║██████╔╝███████╗██║     ███████║██╔██╗ ██║
 ██╔══██║██╔══██╗╚════██║██║     ██╔══██║██║╚██╗██║
 ██║  ██║██║  ██║███████║╚██████╗██║  ██║██║ ╚████║
 ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
   Windows Host Information Gathering Tool  (Win32 API)

Usage:  arscan <module> [subcommand] [options]

System:
  system [os|hostname|user|env|whoami]           OS version, host, user, env

Network:
  network [ipconfig|netstat|route|arp|wifi]      IP, connections, WiFi passwords
  network -i                                      Interactive menu

Process:
  process [list|services|taskmap]                 Processes, services, mappings

User:
  user [list|admins|privs|sessions|policy]        Local users, groups, privileges

Hardware:
  hardware [cpu|memory|disk]                      CPU, RAM, disk partitions

Security:
  security [patches|software|defender|firewall|rdp]  Patches, config, defenses
  security -i                                         Interactive menu

Credentials - Browsers:
  credential [chrome|edge|edge-mem|vault]         Chrome/Edge passwords, vault
  credential -i                                    Interactive menu

Credentials - Apps:
  credapps [wechat|securecrt|winscp|...]          App passwords & configs
  credapps -i                                      Interactive categorized menu
          (Messaging / SSH / FTP / Terminals / Database / Remote Desktop / VPN)

Desktop & Clipboard:
  desktop [windows|keylogger]                     Windows & keylogging
  clipboard [monitor|history]                     Clipboard capture & Win+V history

Domain & AD:
  domain [info|trusts|dc]                         Domain discovery, trusts, DC
  ad --dc <ip> -d <domain> -u <user>              LDAP enumeration
    [-p <pass> | -H <hash>] <action>

History & Artifacts:
  history                                         PS/CMD/PSReadLine history
  runmru                                          Run MRU history
  rdphist                                         RDP connection history
  files                                           User desktop & download files
  iis                                             IIS sites & configuration
  swinfo                                          Installed software (user/system)

Post-Exploitation:
  postex screenshot [options]                  Interactive screenshot
    --screen N      -1=all, 0=primary, 1+=specific
    --format fmt    jpeg, png, bmp (default: jpeg)
    --quality N     JPEG quality 1-100 (default: 85)
    --scale N       Scale % 10-100 (default: 100)
    --output path   Save to file
    --base64        Base64 stdout output
    --list-screens  List available monitors
  postex listScreens                            List available monitors
  postex samsave [dir]                          SAM/SSECURITY/SYSTEM hive export
  postex exec <cmd>                             Execute cmd via cmd.exe

Assessment:
  evaluate                                        Key modules quick check
  evaluate -full                                  All modules enumeration

Help:
  help, -h, --help                                This help message

  (omit subcommand to run all checks in a module)
  Run 'arscan ad help' for AD sub-commands details`)
}
