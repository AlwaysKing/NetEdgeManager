package ddns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

var (
	publicIPv4Endpoints = []string{
		"https://api.ipify.org",
		"https://ipv4.icanhazip.com",
		"https://v4.ident.me",
	}
	publicIPv6Endpoints = []string{
		"https://api6.ipify.org",
		"https://ipv6.icanhazip.com",
		"https://v6.ident.me",
	}
)

func detectPublicIP(ctx context.Context, network string) (string, error) {
	endpoints := publicIPv4Endpoints
	wantIPv4 := network == "ipv4"
	if !wantIPv4 {
		endpoints = publicIPv6Endpoints
	}
	httpClient := &http.Client{Timeout: 5 * time.Second}
	var lastErr error
	for _, endpoint := range endpoints {
		ip, err := fetchPublicIP(ctx, httpClient, endpoint)
		if err != nil {
			lastErr = err
			continue
		}
		parsed := net.ParseIP(ip)
		if parsed == nil {
			lastErr = fmt.Errorf("%s 返回的 IP 地址无效", endpoint)
			continue
		}
		if wantIPv4 && parsed.To4() == nil {
			lastErr = fmt.Errorf("%s 返回的不是 IPv4 地址", endpoint)
			continue
		}
		if !wantIPv4 && parsed.To4() != nil {
			lastErr = fmt.Errorf("%s 返回的不是 IPv6 地址", endpoint)
			continue
		}
		return ip, nil
	}
	if lastErr == nil {
		lastErr = errors.New("没有可用的公网 IP 探测地址")
	}
	return "", lastErr
}

func fetchPublicIP(ctx context.Context, httpClient *http.Client, endpoint string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return "", fmt.Errorf("%s 返回 HTTP %d", endpoint, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 64))
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(string(body))
	if ip == "" {
		return "", fmt.Errorf("%s 返回空响应", endpoint)
	}
	return ip, nil
}
