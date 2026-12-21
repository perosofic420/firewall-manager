package iptables

import (
	"context"
	"fmt"
	"os/exec"

	"firewall_manager/utils/bunny"
	"firewall_manager/utils/cloudflare"
	commands_ipset "firewall_manager/utils/commands/ipset"
	"firewall_manager/utils/fastly"
)

func FormCommand(protocol string, port int, policy, actionPolicy, ipsetV4Name, ipsetV6Name string) (*IptableCommands, error) {
	//verify protocol
	if protocol != "udp" && protocol != "tcp" {
		return nil, fmt.Errorf("Invalid protocol")
	}

	var command *IptableCommands

	//actionPolicy matches policy other than in the domain rule case where the policy is always allow_by_ipset but the actionPolicy is the actual policy to use for the iptables command
	var action string
	switch actionPolicy {
	case "cloudflare_only", "bunny_only", "fastly_only", "allow_by_ipset", "filter_by_ipset", "allow_all":
		action = "ACCEPT"
	case "deny_by_ipset", "deny_all":
		action = "DROP"
	default:
		return nil, fmt.Errorf("invalid actionPolicy %q", actionPolicy)
	}

	switch policy {
	case "cloudflare_only":
		{
			//create ipsets
			createCfV4IpsetCmdStr := commands_ipset.FormCreate("cloudflare-v4", false)
			createCfV4IpsetCmd := exec.Command("sh", "-c", createCfV4IpsetCmdStr)
			if err := createCfV4IpsetCmd.Run(); err != nil {
				return nil, err
			}

			createCfV6IpsetCmdStr := commands_ipset.FormCreate("cloudflare-v6", true)
			createCfV6IpsetCmd := exec.Command("sh", "-c", createCfV6IpsetCmdStr)
			if err := createCfV6IpsetCmd.Run(); err != nil {
				return nil, err
			}

			//handle adding and keeping the ipsets updated
			go cloudflare.HandleIPSets(context.Background())

			//set command
			iptCmd := IptableCommands{
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -m set --match-set cloudflare-v4 src -j %s", protocol, protocol, port, action),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -m set --match-set cloudflare-v6 src -j %s", protocol, protocol, port, action),
			}
			command = &iptCmd
			break
		}
	case "bunny_only":
		{
			//create ipsets
			createBunnyV4IpsetCmdStr := commands_ipset.FormCreate("bunny-v4", false)
			createBunnyV4IpsetCmd := exec.Command("sh", "-c", createBunnyV4IpsetCmdStr)
			if err := createBunnyV4IpsetCmd.Run(); err != nil {
				return nil, err
			}

			createBunnyV6IpsetCmdStr := commands_ipset.FormCreate("bunny-v6", true)
			createBunnyV6IpsetCmd := exec.Command("sh", "-c", createBunnyV6IpsetCmdStr)
			if err := createBunnyV6IpsetCmd.Run(); err != nil {
				return nil, err
			}

			//handle adding and keeping the ipsets updated
			go bunny.HandleIPSets(context.Background())

			//set command
			iptCmd := IptableCommands{
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -m set --match-set bunny-v4 src -j %s", protocol, protocol, port, action),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -m set --match-set bunny-v6 src -j %s", protocol, protocol, port, action),
			}
			command = &iptCmd
			break
		}
	case "fastly_only":
		{
			//create ipsets
			createFastlyV4IpsetCmdStr := commands_ipset.FormCreate("fastly-v4", false)
			createFastlyV4IpsetCmd := exec.Command("sh", "-c", createFastlyV4IpsetCmdStr)
			if err := createFastlyV4IpsetCmd.Run(); err != nil {
				return nil, err
			}

			createFastlyV6IpsetCmdStr := commands_ipset.FormCreate("fastly-v6", true)
			createFastlyV6IpsetCmd := exec.Command("sh", "-c", createFastlyV6IpsetCmdStr)
			if err := createFastlyV6IpsetCmd.Run(); err != nil {
				return nil, err
			}

			//handle adding and keeping the ipsets updated
			go fastly.HandleIPSets(context.Background())

			//set command
			iptCmd := IptableCommands{
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -m set --match-set fastly-v4 src -j %s", protocol, protocol, port, action),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -m set --match-set fastly-v6 src -j %s", protocol, protocol, port, action),
			}
			command = &iptCmd
			break
		}
	case "allow_all":
		{
			//set command
			iptCmd := IptableCommands{
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -j %s", protocol, protocol, port, action),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -j %s", protocol, protocol, port, action),
			}
			command = &iptCmd
			break
		}
	case "deny_all":
		{
			//set command
			iptCmd := IptableCommands{
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -j %s", protocol, protocol, port, action),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -j %s", protocol, protocol, port, action),
			}
			command = &iptCmd
			break
		}
	case "allow_by_ipset", "filter_by_ipset", "deny_by_ipset": //filter_by_ipset to keep support for configs before this was changed
		{
			//set command
			iptCmd := IptableCommands{
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -m set --match-set %s src -j %s", protocol, protocol, port, ipsetV4Name, action),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -m set --match-set %s src -j %s", protocol, protocol, port, ipsetV6Name, action),
			}
			command = &iptCmd
			break
		}
	default:
		{
			return nil, fmt.Errorf("invalid command policy: %s", policy)
			break
		}
	}

	return command, nil
}
