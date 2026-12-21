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

func FormCommand(protocol string, port int, policy string, ipset_v4_name string, ipset_v6_name string) (*IptableCommands, error) {
	//verify protocol
	if protocol != "udp" && protocol != "tcp" {
		return nil, fmt.Errorf("Invalid protocol")
	}

	var command *IptableCommands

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
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -m set --match-set cloudflare-v4 src -j ACCEPT", protocol, protocol, port),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -m set --match-set cloudflare-v6 src -j ACCEPT", protocol, protocol, port),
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
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -m set --match-set bunny-v4 src -j ACCEPT", protocol, protocol, port),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -m set --match-set bunny-v6 src -j ACCEPT", protocol, protocol, port),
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
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -m set --match-set fastly-v4 src -j ACCEPT", protocol, protocol, port),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -m set --match-set fastly-v6 src -j ACCEPT", protocol, protocol, port),
			}
			command = &iptCmd
			break
		}
	case "allow_all":
		{
			//set command
			iptCmd := IptableCommands{
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -j ACCEPT", protocol, protocol, port),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -j ACCEPT", protocol, protocol, port),
			}
			command = &iptCmd
			break
		}
	case "deny_all":
		{
			//set command
			iptCmd := IptableCommands{
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -j DROP", protocol, protocol, port),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -j DROP", protocol, protocol, port),
			}
			command = &iptCmd
			break
		}
	case "filter_by_ipset":
		{
			//set command
			iptCmd := IptableCommands{
				V4: fmt.Sprintf("iptables -A INPUT -p %s -m %s --dport %d -m set --match-set %s src -j ACCEPT", protocol, protocol, port, ipset_v4_name),
				V6: fmt.Sprintf("ip6tables -A INPUT -p %s -m %s --dport %d -m set --match-set %s src -j ACCEPT", protocol, protocol, port, ipset_v6_name),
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
