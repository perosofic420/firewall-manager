package iptables

import (
	"bufio"
	"bytes"
	"log"
	"os/exec"
	"regexp"
)

func GetAll(table string, ipv6 bool) ([]string, error) {
	cmdName := "iptables"
	if ipv6 {
		cmdName = "ip6tables"
	}

	args := []string{"-S"}
	if table != "" {
		args = []string{"-t", table, "-S"}
	}

	cmd := exec.Command(cmdName, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, err
	}

	var lines []string
	scanner := bufio.NewScanner(&out)
	for scanner.Scan() {
		line := scanner.Text()
		lines = append(lines, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return lines, nil
}

func GetAllTables() (v4, v6, raw4, raw6, nat4, mangle4, mangle6 []string, err error) {
	get := func(table string, ipv6 bool) []string {
		if err != nil {
			return nil
		}
		var lines []string
		lines, err = GetAll(table, ipv6)
		return lines
	}

	v4, v6 = get("", false), get("", true)
	raw4, raw6 = get("raw", false), get("raw", true)
	nat4 = get("nat", false)
	mangle4, mangle6 = get("mangle", false), get("mangle", true)
	return
}

func GetAllByPattern(pattern *regexp.Regexp, table string, ipv6 bool) ([]string, error) {
	iptableLines, err := GetAll(table, ipv6)
	if err != nil {
		return nil, err
	}

	var matched []string
	for _, line := range iptableLines {
		if pattern.MatchString(line) {
			matched = append(matched, line)
		}
	}

	return matched, nil
}

func GetAllTablesByPattern(regex *regexp.Regexp) ([]string, []string, []string, []string, []string, []string, []string) {
	get := func(table string, ipv6 bool) []string {
		lines, err := GetAllByPattern(regex, table, ipv6)
		if err != nil {
			log.Fatal(err)
		}
		return lines
	}

	return get("", false), get("", true), // iptables, ip6tables
		get("raw", false), get("raw", true), // raw v4, v6
		get("nat", false), // nat v4
		get("mangle", false), get("mangle", true) // mangle v4, v6
}
