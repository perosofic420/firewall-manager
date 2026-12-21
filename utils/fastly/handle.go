package fastly

import (
	"context"
	"encoding/json/v2"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"

	commands_ipset "firewall_manager/utils/commands/ipset"
	"firewall_manager/utils/compare"
)

func handle() {
	//path to cached IPs, used if the app fails to grab them
	currentDir, err := os.Getwd()
	if err != nil {
		log.Println(err)
		return
	}
	fastlyV4Path := filepath.Join(currentDir, "fastly-v4.json")
	fastlyV6Path := filepath.Join(currentDir, "fastly-v6.json")

	//request ips
	v4IPs, v6IPs, err := GetIPs()
	if err == nil {
		//save to disk on success
		data, err := json.Marshal(v4IPs)
		if err != nil {
			log.Println(err)
			return
		}
		err = os.WriteFile(fastlyV4Path, data, 0644)
		if err != nil {
			log.Println(err)
			return
		}

		data, err = json.Marshal(v6IPs)
		if err != nil {
			log.Println(err)
			return
		}
		err = os.WriteFile(fastlyV6Path, data, 0644)
		if err != nil {
			log.Println(err)
			return
		}
	} else {
		//failed to grab, check disk for fallback
		file, err := os.ReadFile(fastlyV4Path)
		if err == nil {
			if err := json.Unmarshal(file, &v4IPs, json.MatchCaseInsensitiveNames(true)); err != nil {
				log.Println(err)
				return
			}
		} else {
			//fall back to cdn
			v4IPs, err = GetFallbackV4IPs()
			if err != nil {
				log.Println(err)
				return
			}
		}

		file, err = os.ReadFile(fastlyV6Path)
		if err == nil {
			if err := json.Unmarshal(file, &v6IPs, json.MatchCaseInsensitiveNames(true)); err != nil {
				log.Println(err)
				return
			}
		} else {
			//fall back to cdn
			v6IPs, err = GetFallbackV6IPs()
			if err != nil {
				log.Println(err)
				return
			}
		}
	}

	//create ipsets
	createFastlyV4IpsetCmdStr := commands_ipset.FormCreate("fastly-v4", false)
	createFastlyV4IpsetCmd := exec.Command("sh", "-c", createFastlyV4IpsetCmdStr)
	if err := createFastlyV4IpsetCmd.Run(); err != nil {
		return
	}

	createFastlyV6IpsetCmdStr := commands_ipset.FormCreate("fastly-v6", true)
	createFastlyV6IpsetCmd := exec.Command("sh", "-c", createFastlyV6IpsetCmdStr)
	if err := createFastlyV6IpsetCmd.Run(); err != nil {
		return
	}

	//get current ipset list
	currentFastlyV4IPs, err := commands_ipset.GetIPsFromIpset("fastly-v4")
	if err != nil {
		log.Println(err)
		return
	}
	currentFastlyV6IPs, err := commands_ipset.GetIPsFromIpset("fastly-v6")
	if err != nil {
		log.Println(err)
		return
	}

	//compare IPs, add/delete as needed
	addedV4IPs, removedV4IPs := compare.IPs(currentFastlyV4IPs, v4IPs)
	addedV6IPs, removedV6IPs := compare.IPs(currentFastlyV6IPs, v6IPs)

	for _, ip := range removedV4IPs {
		deleteIpCmdStr := commands_ipset.FormDelete("fastly-v4", ip)
		deleteIpCmd := exec.Command("sh", "-c", deleteIpCmdStr)
		if err := deleteIpCmd.Run(); err != nil {
			log.Println(err)
		}
	}
	for _, ip := range removedV6IPs {
		deleteIpCmdStr := commands_ipset.FormDelete("fastly-v6", ip)
		deleteIpCmd := exec.Command("sh", "-c", deleteIpCmdStr)
		if err := deleteIpCmd.Run(); err != nil {
			log.Println(err)
		}
	}

	for _, ip := range addedV4IPs {
		addIpCmdStr := commands_ipset.FormAdd("fastly-v4", ip)
		addIpCmd := exec.Command("sh", "-c", addIpCmdStr)
		if err := addIpCmd.Run(); err != nil {
			log.Println(err)
		}
	}
	for _, ip := range addedV6IPs {
		addIpCmdStr := commands_ipset.FormAdd("fastly-v6", ip)
		addIpCmd := exec.Command("sh", "-c", addIpCmdStr)
		if err := addIpCmd.Run(); err != nil {
			log.Println(err)
		}
	}
}

var ipSetsStarted int32

func HandleIPSets(ctx context.Context) {
	//guard so this can't be ran more than once
	if !atomic.CompareAndSwapInt32(&ipSetsStarted, 0, 1) {
		log.Println("fastly.HandleIPSets already running, ignoring duplicate start")
		return
	}

	//handle ipsets
	handle()

	//setup ticker to handle them every 5 minutes
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return

		case <-ticker.C:
			handle()
		}
	}
}
