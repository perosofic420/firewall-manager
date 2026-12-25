package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"syscall"

	"firewall_manager/utils/commands"
	commands_docker "firewall_manager/utils/commands/docker"
	commands_ipset "firewall_manager/utils/commands/ipset"
	commands_iptables "firewall_manager/utils/commands/iptables"
	"firewall_manager/utils/config"
	"firewall_manager/utils/domains"
)

// docker
var dockerRegex = regexp.MustCompile(`^(-N|-A|-I|-P|-j).*DOCKER(-[A-Z0-9-]+)?`)
var dockerBridge0Regex = regexp.MustCompile(`docker0`)

// kubernetes
var kubernetesRegex = regexp.MustCompile(`^(-N|-A|-I|-P|-j).*(KUBE|FLANNEL|CNI)`)

func appendCommandIfDoesntExist(commandList *[]string, command string) {
	for _, c := range *commandList {
		if c == command {
			return
		}
	}
	//cmd not found
	*commandList = append(*commandList, command)
}

func applyRules(commandList *[]string, iptables, ip6tables, iptablesRaw, ip6tablesRaw, iptablesNat, iptablesMangle, ip6tablesMangle *[]string) {
	for _, rule := range *iptables {
		command := fmt.Sprintf("iptables %s", rule)
		appendCommandIfDoesntExist(commandList, command)
	}
	for _, rule := range *ip6tables {
		command := fmt.Sprintf("ip6tables %s", rule)
		appendCommandIfDoesntExist(commandList, command)
	}
	for _, rule := range *iptablesRaw {
		command := fmt.Sprintf("iptables -t raw %s", rule)
		appendCommandIfDoesntExist(commandList, command)
	}
	for _, rule := range *ip6tablesRaw {
		command := fmt.Sprintf("ip6tables -t raw %s", rule)
		appendCommandIfDoesntExist(commandList, command)
	}
	for _, rule := range *iptablesNat {
		command := fmt.Sprintf("iptables -t nat %s", rule)
		appendCommandIfDoesntExist(commandList, command)
	}
	for _, rule := range *iptablesMangle {
		command := fmt.Sprintf("iptables -t mangle %s", rule)
		appendCommandIfDoesntExist(commandList, command)
	}
	for _, rule := range *ip6tablesMangle {
		command := fmt.Sprintf("ip6tables -t mangle %s", rule)
		appendCommandIfDoesntExist(commandList, command)
	}
}

func addFilterToList(ctx context.Context, commandList *[]string, ipsetCommandList *[]string, protocol string, port int, ports []int, policy, actionPolicy, ipsetV4Name string, ipsetV4List []string, ipsetV6Name string, ipsetV6List []string, domainRules []config.DomainRule) {
	if policy == "allow_by_ipset" || policy == "filter_by_ipset" || policy == "deny_by_ipset" {
		ipsetCreateV4 := commands_ipset.FormCreate(ipsetV4Name, false)
		*ipsetCommandList = append(*ipsetCommandList, ipsetCreateV4)

		for _, ip := range ipsetV4List {
			ipsetAddV4 := commands_ipset.FormAdd(ipsetV4Name, ip)
			*ipsetCommandList = append(*ipsetCommandList, ipsetAddV4)
		}

		ipsetCreateV6 := commands_ipset.FormCreate(ipsetV4Name, true)
		*ipsetCommandList = append(*ipsetCommandList, ipsetCreateV6)

		for _, ip := range ipsetV6List {
			ipsetAddV6 := commands_ipset.FormAdd(ipsetV6Name, ip)
			*ipsetCommandList = append(*ipsetCommandList, ipsetAddV6)
		}

		commandData, err := commands_iptables.FormCommand(protocol, port, ports, policy, actionPolicy, ipsetV4Name, ipsetV6Name)
		if err != nil {
			log.Fatal(err)
			return
		}
		appendCommandIfDoesntExist(commandList, commandData.V4)
		appendCommandIfDoesntExist(commandList, commandData.V6)
	} else {
		commandData, err := commands_iptables.FormCommand(protocol, port, ports, policy, actionPolicy, "", "")
		if err != nil {
			log.Fatal(err)
			return
		}
		appendCommandIfDoesntExist(commandList, commandData.V4)
		appendCommandIfDoesntExist(commandList, commandData.V6)
	}

	for _, domainRule := range domainRules {
		go domains.HandleIPSets(ctx, domainRule.Domain, domainRule.IPSetV4, domainRule.IPSetV6)

		//create ipsets
		ipsetCreateDomainV4 := commands_ipset.FormCreate(domainRule.IPSetV4, false)
		*ipsetCommandList = append(*ipsetCommandList, ipsetCreateDomainV4)

		ipsetCreateDomainV6 := commands_ipset.FormCreate(domainRule.IPSetV6, true)
		*ipsetCommandList = append(*ipsetCommandList, ipsetCreateDomainV6)

		//add rule
		commandData, err := commands_iptables.FormCommand(protocol, port, ports, "filter_by_ipset", actionPolicy, domainRule.IPSetV4, domainRule.IPSetV6)
		if err != nil {
			log.Fatal(err)
			return
		}
		appendCommandIfDoesntExist(commandList, commandData.V4)
		appendCommandIfDoesntExist(commandList, commandData.V6)
	}
}

func main() {
	//make sure dependencies are installed
	err := commands.VerifyDependencies()
	if err != nil {
		log.Fatal(err)
		return
	}

	//get context
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	//form command list
	ipsetCommandList := []string{} //seperate from iptables ; to make matching rules simpiler
	commandList := []string{
		//drop invalid state
		"iptables -t mangle -A PREROUTING -m conntrack --ctstate INVALID -j DROP",
		"ip6tables -t mangle -A PREROUTING -m conntrack --ctstate INVALID -j DROP",
		"iptables -t mangle -A PREROUTING -p tcp -m conntrack --ctstate NEW -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -j DROP",
		"ip6tables -t mangle -A PREROUTING -p tcp -m conntrack --ctstate NEW -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -j DROP",

		//allow loopback
		"iptables -A INPUT -i lo -j ACCEPT",
		"ip6tables -A INPUT -i lo -j ACCEPT",
		"iptables -A OUTPUT -o lo -j ACCEPT",
		"ip6tables -A OUTPUT -o lo -j ACCEPT",
		//allow local subnet
		"iptables -A INPUT -s 127.0.0.0/8 -j ACCEPT",
		"ip6tables -A INPUT -s ::1/128 -j ACCEPT",

		//allow established/related connections
		"iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"ip6tables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"iptables -A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"ip6tables -A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",

		//allow ICMPv6
		"ip6tables -A INPUT -p ipv6-icmp -j ACCEPT",
	}

	//get config
	configData, err := config.GetConfig()
	if err != nil {
		log.Fatal(err)
		return
	}

	//process ssh rules
	if configData.SSH.Enabled {
		addFilterToList(ctx, &commandList, &ipsetCommandList, "tcp", configData.SSH.Port, configData.SSH.Ports, configData.SSH.Policy, configData.SSH.Policy, "ssh-v4", configData.SSH.IPSetV4, "ssh-v6", configData.SSH.IPSetV6, configData.SSH.Domains)
	}

	//process http rules
	if configData.HTTP.Enabled {
		addFilterToList(ctx, &commandList, &ipsetCommandList, "tcp", configData.HTTP.Port, configData.HTTP.Ports, configData.HTTP.Policy, configData.HTTP.Policy, "http-v4", configData.HTTP.IPSetV4, "http-v6", configData.HTTP.IPSetV6, configData.HTTP.Domains)
	}

	//process https rules
	if configData.HTTPS.Enabled {
		addFilterToList(ctx, &commandList, &ipsetCommandList, "tcp", configData.HTTPS.Port, configData.HTTPS.Ports, configData.HTTPS.Policy, configData.HTTPS.Policy, "http-v4", configData.HTTPS.IPSetV4, "http-v6", configData.HTTPS.IPSetV6, configData.HTTPS.Domains)
	}

	//get any existing docker rules and add them to the commands list
	dockerIptables, dockerIp6tables, dockerIptablesRaw, dockerIp6tablesRaw, dockerIptablesNat, dockerIptablesMangle, dockerIp6tablesMangle := commands_iptables.GetAllTablesByPattern(dockerRegex)
	applyRules(&commandList, &dockerIptables, &dockerIp6tables, &dockerIptablesRaw, &dockerIp6tablesRaw, &dockerIptablesNat, &dockerIptablesMangle, &dockerIp6tablesMangle)

	//get rules releated to docker bridges by ID
	networkIDs, err := commands_docker.GetNetworkIDs()
	if err == nil {
		for _, id := range networkIDs {
			pattern, err := regexp.Compile(regexp.QuoteMeta(id))
			if err != nil {
				log.Println("invalid pattern for network ID", id, err)
				continue
			}

			dockerIptables, dockerIp6tables, dockerIptablesRaw, dockerIp6tablesRaw, dockerIptablesNat, dockerIptablesMangle, dockerIp6tablesMangle := commands_iptables.GetAllTablesByPattern(pattern)
			applyRules(&commandList, &dockerIptables, &dockerIp6tables, &dockerIptablesRaw, &dockerIp6tablesRaw, &dockerIptablesNat, &dockerIptablesMangle, &dockerIp6tablesMangle)
		}
	}

	//get nat rules for the default docker0 bridge
	dockerBridge0Iptables, err := commands_iptables.GetAllByPattern(dockerBridge0Regex, "nat", false)
	if err != nil {
		log.Fatal(err)
		return
	}
	for _, rule := range dockerBridge0Iptables {
		command := fmt.Sprintf("iptables -t nat %s", rule)
		appendCommandIfDoesntExist(&commandList, command)
	}

	//get any kubernetes (KUBE|FLANNEL|CNI) rules and add them to the commands list, same as we do with docker
	kubeIptables, kubeIp6tables, kubeIptablesRaw, kubeIp6tablesRaw, kubeIptablesNat, kubeIptablesMangle, kubeIp6tablesMangle := commands_iptables.GetAllTablesByPattern(kubernetesRegex)
	applyRules(&commandList, &kubeIptables, &kubeIp6tables, &kubeIptablesRaw, &kubeIp6tablesRaw, &kubeIptablesNat, &kubeIptablesMangle, &kubeIp6tablesMangle)

	//process extras
	for _, extra := range configData.Extras {
		switch value := extra.(type) {
		case string:
			{
				appendCommandIfDoesntExist(&commandList, value)
				break
			}

		case map[string]any:
			{
				data, err := json.Marshal(value)
				if err != nil {
					log.Fatal(err)
					return
				}
				var extraData config.ExtraConfigSettings
				if err := json.Unmarshal(data, &extraData, json.MatchCaseInsensitiveNames(true)); err != nil {
					log.Fatal(err)
					return
				}
				addFilterToList(ctx, &commandList, &ipsetCommandList, extraData.Protocol, extraData.Port, extraData.Ports, extraData.Policy, extraData.Policy, extraData.IPSetV4.Name, extraData.IPSetV4.List, extraData.IPSetV6.Name, extraData.IPSetV6.List, extraData.Domains)
				break
			}

		default:
			{
				log.Fatal(fmt.Errorf("Unexpected type: %T\n", value))
				return
				break
			}
		}
	}

	//process default policy
	defaultPolicyCmds, err := commands_iptables.GetDefaultPolicyCommands(configData.DefaultPolicy)
	if err != nil {
		log.Fatal(err)
		return
	}

	//compare current rules against evaluated cmds
	currentIptables, currentIp6tables, currentIptablesRaw, currentIp6tablesRaw, currentIptablesNat, currentIptablesMangle, currentIp6tablesMangle, err := commands_iptables.GetAllTables()
	if err != nil {
		log.Fatal(err)
	}

	//this is gonna be heavy
	//go through commandList
	//go through all current rules
	//if cmd is found in any, continue to next in the list
	//if any aren't found toggle rules changed and break out
	rulesChanged := false
	for _, command := range commandList {
		commandFound := false
		for _, rule := range currentIptables {
			ruleCmd := fmt.Sprintf("iptables %s", rule)
			if ruleCmd == command {
				commandFound = true
			}
		}
		for _, rule := range currentIp6tables {
			ruleCmd := fmt.Sprintf("ip6tables %s", rule)
			if ruleCmd == command {
				commandFound = true
			}
		}
		for _, rule := range currentIptablesRaw {
			ruleCmd := fmt.Sprintf("iptables -t raw %s", rule)
			if ruleCmd == command {
				commandFound = true
			}
		}
		for _, rule := range currentIp6tablesRaw {
			ruleCmd := fmt.Sprintf("ip6tables -t raw %s", rule)
			if ruleCmd == command {
				commandFound = true
			}
		}
		for _, rule := range currentIptablesNat {
			ruleCmd := fmt.Sprintf("iptables -t nat %s", rule)
			if ruleCmd == command {
				commandFound = true
			}
		}
		for _, rule := range currentIptablesMangle {
			ruleCmd := fmt.Sprintf("iptables -t mangle %s", rule)
			if ruleCmd == command {
				commandFound = true
			}
		}
		for _, rule := range currentIp6tablesMangle {
			ruleCmd := fmt.Sprintf("ip6tables -t mangle %s", rule)
			if ruleCmd == command {
				commandFound = true
			}
		}
		if !commandFound {
			rulesChanged = true
			break
		}
	}

	//if rules changed, setup firewall
	if rulesChanged {
		//flush first
		commands_iptables.FlushIptables()

		//set default policies
		for _, command := range defaultPolicyCmds {
			log.Printf("Executing command: %s", command.V4)
			log.Printf("Executing command: %s", command.V6)

			v4Cmd := exec.Command("sh", "-c", command.V4)
			if err := v4Cmd.Run(); err != nil {
				log.Println(err)
			}
			v6Cmd := exec.Command("sh", "-c", command.V6)
			if err := v6Cmd.Run(); err != nil {
				log.Println(err)
			}
		}
		//setup ipsets
		for _, command := range ipsetCommandList {
			log.Printf("Executing command: %s", command)

			cmd := exec.Command("sh", "-c", command)
			if err := cmd.Run(); err != nil {
				log.Println(err)
			}
		}
		//setup iptables
		for _, command := range commandList {
			log.Printf("Executing command: %s", command)

			cmd := exec.Command("sh", "-c", command)
			if err := cmd.Run(); err != nil {
				log.Println(err)
			}
		}
	} else {
		log.Println("Current iptables match the evaluated commands, skipping...")
	}

	//block here until the context is cancelled (SIGINT/SIGTERM)
	<-ctx.Done()
	log.Println("Shutting down...")
}
