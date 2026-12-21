package fastly

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"time"
)

func GetIPs() ([]string, []string, error) {
	req, err := http.NewRequest("GET", "https://api.fastly.com/public-ip-list", nil)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to request IPs from Fastly")
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{
		Timeout: 15 * time.Second,
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	resBody, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, nil, err
	}

	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		return nil, nil, fmt.Errorf("failed to get IPs from Fastly (%d): %s", res.StatusCode, string(resBody))
	}

	var payload struct {
		Addresses     []string `json:"addresses"`
		IPv6Addresses []string `json:"ipv6_addresses"`
	}
	if err := json.Unmarshal(resBody, &payload); err != nil {
		return nil, nil, fmt.Errorf("failed to decode Fastly IP list: %w", err)
	}

	return payload.Addresses, payload.IPv6Addresses, nil
}

func GetFallbackV4IPs() ([]string, error) {
	req, err := http.NewRequest("GET", "https://cdn.perosofic.dev/fastly-v4.json", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to request Fastly V4 IPs from backup")
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{
		Timeout: 15 * time.Second,
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	resBody, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}

	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("failed to get Fastly V4 IPs from backup (%d): %s", res.StatusCode, string(resBody))
	}

	var v4IPs []string
	if err := json.Unmarshal(resBody, &v4IPs, json.MatchCaseInsensitiveNames(true)); err != nil {
		return nil, fmt.Errorf("failed to parse response for Fastly V4 IPs from backup: %w", err)
	}

	return v4IPs, nil
}

func GetFallbackV6IPs() ([]string, error) {
	req, err := http.NewRequest("GET", "https://cdn.perosofic.dev/fastly-v6.json", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to request Fastly V6 IPs from backup")
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{
		Timeout: 15 * time.Second,
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	resBody, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}

	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("failed to get Fastly V6 IPs from backup (%d): %s", res.StatusCode, string(resBody))
	}

	var v6IPs []string
	if err := json.Unmarshal(resBody, &v6IPs, json.MatchCaseInsensitiveNames(true)); err != nil {
		return nil, fmt.Errorf("failed to parse response for Fastly V6 IPs from backup: %w", err)
	}

	return v6IPs, nil
}
