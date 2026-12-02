package main

import (
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
//  SID / RID helpers (Windows / AD domains)
// ---------------------------------------------------------------------------

// parseSIDString validates and splits an SDDL-style SID string.
func parseSIDString(s string) (parts []string, ok bool) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "S-") {
		return nil, false
	}
	parts = strings.Split(s, "-")
	if len(parts) < 3 {
		return nil, false
	}
	for i := 1; i < len(parts); i++ {
		if _, err := strconv.ParseUint(parts[i], 10, 64); err != nil {
			return nil, false
		}
	}
	return parts, true
}

func sidRID(s string) (uint64, bool) {
	parts, ok := parseSIDString(s)
	if !ok || len(parts) < 3 {
		return 0, false
	}
	n, err := strconv.ParseUint(parts[len(parts)-1], 10, 64)
	return n, err == nil
}

func wellKnownRID(rid uint64) string {
	switch rid {
	case 500:
		return "Administrator"
	case 501:
		return "Guest"
	case 502:
		return "KRBTGT"
	case 512:
		return "Domain Admins"
	case 513:
		return "Domain Users"
	case 514:
		return "Domain Guests"
	case 515:
		return "Domain Computers"
	case 516:
		return "Domain Controllers"
	case 518:
		return "Schema Admins"
	case 519:
		return "Enterprise Admins"
	case 520:
		return "Group Policy Creator Owners"
	case 544:
		return "Administrators (builtin)"
	case 545:
		return "Users (builtin)"
	case 546:
		return "Guests (builtin)"
	case 547:
		return "Power Users (builtin)"
	case 548:
		return "Account Operators"
	case 549:
		return "Server Operators"
	case 550:
		return "Print Operators"
	case 551:
		return "Backup Operators"
	case 552:
		return "Replicator"
	case 553:
		return "RAS and IAS Servers"
	case 554:
		return "Pre-Windows 2000 Compatible Access"
	case 555:
		return "Remote Desktop Users"
	case 556:
		return "Network Configuration Operators"
	case 557:
		return "Incoming Forest Trust Builders"
	case 558:
		return "Performance Monitor Users"
	case 559:
		return "Performance Log Users"
	case 560:
		return "Windows Authorization Access Group"
	case 561:
		return "Terminal Server License Servers"
	case 562:
		return "Distributed COM Users"
	case 568:
		return "IIS_IUSRS"
	case 569:
		return "Cryptographic Operators"
	case 573:
		return "Event Log Readers"
	case 574:
		return "Certificate Service DCOM Access"
	case 575:
		return "RDS Remote Access Servers"
	case 576:
		return "RDS Endpoint Servers"
	case 577:
		return "RDS Management Servers"
	case 578:
		return "Hyper-V Administrators"
	case 579:
		return "Access Control Assistance Operators"
	case 580:
		return "Remote Management Users"
	}
	return ""
}

func isPrivilegedRID(rid uint64) bool {
	switch rid {
	case 500, 512, 518, 519, 520, 544, 548, 549, 550, 551, 578:
		return true
	}
	return false
}
