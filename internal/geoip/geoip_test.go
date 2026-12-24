package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalizeRegion(t *testing.T) {
	valid := map[string]string{
		"cn":                  "CN",
		" cn:gd ":             "CN:GD",
		"cn:gd:shenzhen":      "CN:GD:shenzhen",
		"CN:GD:深圳":            "CN:GD:深圳",
		"US:CA:San Francisco": "US:CA:San Francisco",
		"other":               "OTHER",
	}
	for input, want := range valid {
		got, err := NormalizeRegion(input)
		if err != nil {
			t.Fatalf("NormalizeRegion(%q) error = %v", input, err)
		}
		if got != want {
			t.Fatalf("NormalizeRegion(%q) = %q, want %q", input, got, want)
		}
	}

	invalid := []string{"", "C", "CHN", "CN:", "CN::Shenzhen", "CN:GD:", "CN:GD:Shenzhen:extra", "OTHER:CN"}
	for _, input := range invalid {
		if _, err := NormalizeRegion(input); err == nil {
			t.Fatalf("NormalizeRegion(%q) error = nil", input)
		}
	}
}

func TestMatchRegion(t *testing.T) {
	location := Location{
		Country:          "CN",
		Subdivision:      "GD",
		SubdivisionNames: []string{"Guangdong", "GD"},
		City:             "Shenzhen",
		CityNames:        []string{"Shenzhen", "深圳"},
	}
	matches := []string{"CN", "CN:GD", "CN:Guangdong", "CN:GD:Shenzhen", "cn:gd:shenzhen", "CN:GD:深圳"}
	for _, region := range matches {
		if !MatchRegion(region, location) {
			t.Fatalf("MatchRegion(%q) = false, want true", region)
		}
	}

	misses := []string{"US", "CN:BJ", "CN:GD:Guangzhou"}
	for _, region := range misses {
		if MatchRegion(region, location) {
			t.Fatalf("MatchRegion(%q) = true, want false", region)
		}
	}

	if MatchRegion("CN:GD", Location{Country: "CN", City: "Shenzhen"}) {
		t.Fatal("缺少行政区信息时 CN:GD 不应匹配")
	}

	usLocation := Location{Country: "US", Subdivision: "California", SubdivisionNames: []string{"California"}}
	if !MatchRegion("US:California", usLocation) {
		t.Fatal("无 ISO 代码时应支持按行政区名称匹配")
	}

	if !MatchRegion("CN", Location{Country: "HK", ContinentCode: "AS"}) {
		t.Fatal("大区『中国』应包含港澳台地区代码")
	}
	if !MatchRegion("EU", Location{Country: "DE", ContinentCode: "EU"}) {
		t.Fatal("大区『欧洲』应按大洲匹配")
	}
	if !MatchRegion("OTHER", Location{Country: "JP", ContinentCode: "AS"}) {
		t.Fatal("『其他国家』应匹配非中、美、欧地区")
	}
	if MatchRegion("OTHER", Location{Country: "US", ContinentCode: "NA"}) || MatchRegion("OTHER", Location{Country: "DE", ContinentCode: "EU"}) {
		t.Fatal("『其他国家』不应匹配美国或欧洲")
	}
	if !MatchRegion("CN:GD:深圳", location) || !MatchRegion("CN:GD:深圳市", location) {
		t.Fatal("中文城市名称应通过拼音匹配英文城市名")
	}
	if MatchRegion("CN:GD:广州", location) {
		t.Fatal("不匹配的中文城市名称不应命中")
	}
}

func TestCanonicalSubdivision(t *testing.T) {
	code, aliases := canonicalSubdivision("CN", "", map[string]string{"en": "Guangdong"})
	if code != "GD" {
		t.Fatalf("canonicalSubdivision() code = %q, want GD", code)
	}
	if !strings.Contains(strings.Join(aliases, ","), "Guangdong") || !strings.Contains(strings.Join(aliases, ","), "GD") {
		t.Fatalf("canonicalSubdivision() aliases = %#v", aliases)
	}

	code, _ = canonicalSubdivision("US", "CA", map[string]string{"en": "California"})
	if code != "CA" {
		t.Fatalf("canonicalSubdivision() US code = %q, want CA", code)
	}
}

func TestLocationDisplayName(t *testing.T) {
	tests := []struct {
		name     string
		location Location
		want     string
		domestic bool
	}{
		{name: "中国省份", location: Location{Country: "CN", CountryName: "中国", Subdivision: "GD"}, want: "广东", domestic: true},
		{name: "中国直辖市", location: Location{Country: "CN", CountryName: "中国", Subdivision: "SH"}, want: "上海", domestic: true},
		{name: "中国兜底", location: Location{Country: "CN", CountryName: "中国"}, want: "中国", domestic: true},
		{name: "香港", location: Location{Country: "HK", CountryName: "中国香港"}, want: "香港", domestic: true},
		{name: "国外", location: Location{Country: "US", CountryName: "美国"}, want: "美国", domestic: false},
		{name: "国外无中文名", location: Location{Country: "JP"}, want: "JP", domestic: false},
		{name: "空位置", location: Location{}, want: "", domestic: false},
	}
	for _, test := range tests {
		if got := test.location.DisplayName(); got != test.want {
			t.Fatalf("%s DisplayName() = %q, want %q", test.name, got, test.want)
		}
		if got := test.location.IsDomestic(); got != test.domestic {
			t.Fatalf("%s IsDomestic() = %v, want %v", test.name, got, test.domestic)
		}
	}
}

func TestDefaultDatabaseURLs(t *testing.T) {
	urls := DefaultDatabaseURLs(time.Date(2026, time.January, 15, 0, 0, 0, 0, time.UTC))
	if len(urls) != 2 {
		t.Fatalf("len(urls) = %d, want 2", len(urls))
	}
	if urls[0] != "https://download.db-ip.com/free/dbip-city-lite-2026-01.mmdb.gz" {
		t.Fatalf("urls[0] = %q", urls[0])
	}
	if urls[1] != "https://download.db-ip.com/free/dbip-city-lite-2025-12.mmdb.gz" {
		t.Fatalf("urls[1] = %q", urls[1])
	}
}

func TestDownloadDatabaseFallsBackAndValidates(t *testing.T) {
	var payload bytes.Buffer
	gzipWriter := gzip.NewWriter(&payload)
	if _, err := gzipWriter.Write([]byte("validated-database")); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}

	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests = append(requests, request.URL.Path)
		if request.URL.Path == "/current" {
			http.NotFound(writer, request)
			return
		}
		writer.Write(payload.Bytes())
	}))
	defer server.Close()

	directory := t.TempDir()
	target := filepath.Join(directory, "geoip.mmdb")
	validated := false
	err := downloadDatabase(context.Background(), server.Client(), slog.New(slog.NewTextHandler(io.Discard, nil)), []string{server.URL + "/current", server.URL + "/previous"}, target, func(path string) error {
		validated = true
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(content) != "validated-database" {
			t.Fatalf("校验文件内容 = %q", content)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("downloadDatabase() error = %v", err)
	}
	if !validated {
		t.Fatal("下载后未执行校验")
	}
	if len(requests) != 2 || !strings.HasSuffix(requests[0], "/current") || !strings.HasSuffix(requests[1], "/previous") {
		t.Fatalf("请求路径 = %#v", requests)
	}
	content, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "validated-database" {
		t.Fatalf("目标文件内容 = %q", content)
	}
	tempFiles, err := filepath.Glob(filepath.Join(directory, ".geoip.mmdb.tmp-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(tempFiles) != 0 {
		t.Fatalf("临时文件未清理: %#v", tempFiles)
	}
}

func TestDownloadDatabaseKeepsOldFileOnValidationFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Write([]byte("broken-database"))
	}))
	defer server.Close()

	directory := t.TempDir()
	target := filepath.Join(directory, "geoip.mmdb")
	if err := os.WriteFile(target, []byte("old-database"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := downloadDatabase(context.Background(), server.Client(), slog.New(slog.NewTextHandler(io.Discard, nil)), []string{server.URL}, target, func(path string) error {
		return os.ErrInvalid
	})
	if err == nil {
		t.Fatal("downloadDatabase() error = nil")
	}
	content, readErr := os.ReadFile(target)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(content) != "old-database" {
		t.Fatalf("校验失败后目标文件 = %q", content)
	}
}

func TestOpenCityDatabaseRejectsInvalidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geoip.mmdb")
	if err := os.WriteFile(path, []byte("not-mmdb"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCityDatabase(path); err == nil {
		t.Fatal("OpenCityDatabase() error = nil")
	}
}
