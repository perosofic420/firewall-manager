package domains

import (
	"context"
	"log"
	"net"
	"os/exec"
	"sync"
	"time"

	commands_ipset "firewall_manager/utils/commands/ipset"
	"firewall_manager/utils/compare"
)

type ipSetKey struct {
	domain  string
	ipsetV4 string
	ipsetV6 string
}

var (
	ipSetsMu      sync.Mutex
	ipSetsRunning = make(map[ipSetKey]struct{})
)

func handle(ctx context.Context, domain, ipsetV4, ipsetV6 string) {
	//request IPs
	ips, err := ResolveDomain(ctx, domain)
	if err != nil {
		log.Println(err)
		return
	}

	//split them into v4 and v6 lists
	var v4IPs, v6IPs []string
	for _, raw := range ips {
		ip := net.ParseIP(raw)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			v4IPs = append(v4IPs, ip.String())
		} else {
			v6IPs = append(v6IPs, ip.String())
		}
	}

	//create ipsets
	createIpsetV4Str := commands_ipset.FormCreate(ipsetV4, false)
	createIpsetV4Cmd := exec.Command("sh", "-c", createIpsetV4Str)
	if err := createIpsetV4Cmd.Run(); err != nil {
		log.Println(err)
		return
	}

	createIpsetV6Str := commands_ipset.FormCreate(ipsetV6, false)
	createIpsetV6Cmd := exec.Command("sh", "-c", createIpsetV6Str)
	if err := createIpsetV6Cmd.Run(); err != nil {
		log.Println(err)
		return
	}

	//get current ipset list
	currentIpsetV4IPs, err := commands_ipset.GetIPsFromIpset(ipsetV4)
	if err != nil {
		log.Println(err)
		return
	}

	currentIpsetV6IPs, err := commands_ipset.GetIPsFromIpset(ipsetV6)
	if err != nil {
		log.Println(err)
		return
	}

	//compare IPs, add/delete as needed
	addedV4IPs, removedV4IPs := compare.IPs(currentIpsetV4IPs, v4IPs)
	addedV6IPs, removedV6IPs := compare.IPs(currentIpsetV6IPs, v6IPs)

	for _, ip := range removedV4IPs {
		deleteIpCmdStr := commands_ipset.FormDelete(ipsetV4, ip)
		deleteIpCmd := exec.Command("sh", "-c", deleteIpCmdStr)
		if err := deleteIpCmd.Run(); err != nil {
			log.Println(err)
		}
	}
	for _, ip := range removedV6IPs {
		deleteIpCmdStr := commands_ipset.FormDelete(ipsetV6, ip)
		deleteIpCmd := exec.Command("sh", "-c", deleteIpCmdStr)
		if err := deleteIpCmd.Run(); err != nil {
			log.Println(err)
		}
	}

	for _, ip := range addedV4IPs {
		addIpCmdStr := commands_ipset.FormAdd(ipsetV4, ip)
		addIpCmd := exec.Command("sh", "-c", addIpCmdStr)
		if err := addIpCmd.Run(); err != nil {
			log.Println(err)
		}
	}
	for _, ip := range addedV6IPs {
		addIpCmdStr := commands_ipset.FormAdd(ipsetV6, ip)
		addIpCmd := exec.Command("sh", "-c", addIpCmdStr)
		if err := addIpCmd.Run(); err != nil {
			log.Println(err)
		}
	}
}

func HandleIPSets(ctx context.Context, domain, ipsetV4, ipsetV6 string) {
	key := ipSetKey{
		domain:  domain,
		ipsetV4: ipsetV4,
		ipsetV6: ipsetV6,
	}

	ipSetsMu.Lock()
	if _, exists := ipSetsRunning[key]; exists {
		ipSetsMu.Unlock()
		log.Printf("domains.HandleIPSets already running for %s (%s, %s), ignoring duplicate start", domain, ipsetV4, ipsetV6)
		return
	}
	ipSetsRunning[key] = struct{}{}
	ipSetsMu.Unlock()

	defer func() {
		ipSetsMu.Lock()
		delete(ipSetsRunning, key)
		ipSetsMu.Unlock()
	}()

	handle(ctx, domain, ipsetV4, ipsetV6)

	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			handle(ctx, domain, ipsetV4, ipsetV6)
		}
	}
}
