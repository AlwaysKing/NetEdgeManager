package geoip

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	pinyin "github.com/mozillazg/go-pinyin"
	"github.com/oschwald/maxminddb-golang"
)

const (
	defaultMaxAge      = 32 * 24 * time.Hour
	maxDownloadBytes   = 256 << 20
	maxDatabaseBytes   = 512 << 20
	dbIPCityURLPattern = "https://download.db-ip.com/free/dbip-city-lite-%s.mmdb.gz"
)

// Location 描述单个 IP 的 GeoIP 位置信息。
type Location struct {
	Country          string
	CountryName      string
	ContinentCode    string
	Subdivision      string
	SubdivisionName  string
	SubdivisionNames []string
	City             string
	CityDisplayName  string
	CityNames        []string
}

// DisplayName 返回适合界面展示的简短归属地。
func (location Location) DisplayName() string {
	country := strings.ToUpper(strings.TrimSpace(location.Country))
	if isGreaterChinaCountry(country) {
		switch country {
		case "HK":
			return "香港"
		case "MO":
			return "澳门"
		case "TW":
			return "台湾"
		}
		if provinceName := chinaProvinceDisplayNames[strings.ToUpper(strings.TrimSpace(location.Subdivision))]; provinceName != "" {
			return provinceName
		}
		if containsHan(location.CityDisplayName) {
			return strings.TrimSpace(location.CityDisplayName)
		}
		if name := strings.TrimSpace(location.CountryName); name != "" {
			return name
		}
		return "中国"
	}
	if name := strings.TrimSpace(location.CountryName); name != "" {
		return name
	}
	return country
}

// IsDomestic 判断位置是否属于国内（含港澳台）。
func (location Location) IsDomestic() bool {
	return isGreaterChinaCountry(location.Country)
}

// RegionPath 返回规范化的地区路径，例如 CN:GD:Shenzhen。
func (location Location) RegionPath() string {
	parts := make([]string, 0, 3)
	if location.Country != "" {
		parts = append(parts, location.Country)
	}
	if location.Subdivision != "" {
		parts = append(parts, location.Subdivision)
	}
	if location.City != "" {
		parts = append(parts, location.City)
	}
	return strings.Join(parts, ":")
}

// Locator 提供 IP 对应的地理位置。
type Locator interface {
	Lookup(ip net.IP) (Location, bool)
}

// DB 是基于 mmdb 的离线 GeoIP 查询器。
type DB struct {
	reader *maxminddb.Reader
}

// OpenCityDatabase 打开并校验 City 级 mmdb 数据库。
func OpenCityDatabase(path string) (*DB, error) {
	reader, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("打开 GeoIP 数据库 %s 失败: %w", path, err)
	}
	databaseType := reader.Metadata.DatabaseType
	if !strings.Contains(strings.ToLower(databaseType), "city") {
		reader.Close()
		return nil, fmt.Errorf("需要 City 级 GeoIP 数据库，当前类型为 %q", databaseType)
	}
	return &DB{reader: reader}, nil
}

// Close 关闭数据库文件。
func (db *DB) Close() error {
	if db == nil || db.reader == nil {
		return nil
	}
	return db.reader.Close()
}

// DatabaseType 返回 mmdb 元数据中的数据库类型。
func (db *DB) DatabaseType() string {
	if db == nil || db.reader == nil {
		return ""
	}
	return db.reader.Metadata.DatabaseType
}

// BuildTime 返回 mmdb 元数据中的构建时间。
func (db *DB) BuildTime() time.Time {
	if db == nil || db.reader == nil || db.reader.Metadata.BuildEpoch == 0 {
		return time.Time{}
	}
	return time.Unix(int64(db.reader.Metadata.BuildEpoch), 0).UTC()
}

// Lookup 查询 IP 对应的位置信息。
func (db *DB) Lookup(ip net.IP) (Location, bool) {
	if db == nil || db.reader == nil || ip == nil {
		return Location{}, false
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		ip = ipv4
	}

	var record struct {
		Continent struct {
			Code string `maxminddb:"code"`
		} `maxminddb:"continent"`
		Country struct {
			ISOCode string            `maxminddb:"iso_code"`
			Names   map[string]string `maxminddb:"names"`
		} `maxminddb:"country"`
		Subdivisions []struct {
			ISOCode string            `maxminddb:"iso_code"`
			Names   map[string]string `maxminddb:"names"`
		} `maxminddb:"subdivisions"`
		City struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"city"`
	}
	if err := db.reader.Lookup(ip, &record); err != nil {
		return Location{}, false
	}

	location := Location{
		Country:       strings.ToUpper(strings.TrimSpace(record.Country.ISOCode)),
		CountryName:   preferredName(record.Country.Names, "zh-CN", "en"),
		ContinentCode: strings.ToUpper(strings.TrimSpace(record.Continent.Code)),
	}
	if location.Country == "" {
		return Location{}, false
	}
	if len(record.Subdivisions) > 0 {
		subdivision := record.Subdivisions[0]
		location.SubdivisionName = preferredName(subdivision.Names, "zh-CN", "en")
		location.Subdivision, location.SubdivisionNames = canonicalSubdivision(location.Country, subdivision.ISOCode, subdivision.Names)
	}

	seenNames := make(map[string]struct{}, len(record.City.Names))
	for _, name := range record.City.Names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, exists := seenNames[strings.ToLower(name)]; exists {
			continue
		}
		seenNames[strings.ToLower(name)] = struct{}{}
		location.CityNames = append(location.CityNames, name)
	}
	location.City = preferredCityName(record.City.Names)
	location.CityDisplayName = preferredName(record.City.Names, "zh-CN", "en")
	sort.Strings(location.CityNames)
	return location, true
}

func preferredCityName(names map[string]string) string {
	return preferredName(names, "en", "zh-CN")
}

func preferredName(names map[string]string, languages ...string) string {
	for _, language := range languages {
		if name := strings.TrimSpace(names[language]); name != "" {
			return name
		}
	}
	keys := make([]string, 0, len(names))
	for key, value := range names {
		if strings.TrimSpace(value) != "" {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	return strings.TrimSpace(names[keys[0]])
}

var chinaProvinceCodes = map[string]string{
	"beijing":        "BJ",
	"tianjin":        "TJ",
	"hebei":          "HE",
	"shanxi":         "SX",
	"inner mongolia": "NM",
	"nei mongol":     "NM",
	"liaoning":       "LN",
	"jilin":          "JL",
	"heilongjiang":   "HL",
	"shanghai":       "SH",
	"jiangsu":        "JS",
	"zhejiang":       "ZJ",
	"anhui":          "AH",
	"fujian":         "FJ",
	"jiangxi":        "JX",
	"shandong":       "SD",
	"henan":          "HA",
	"hubei":          "HB",
	"hunan":          "HN",
	"guangdong":      "GD",
	"guangxi":        "GX",
	"guangxi zhuang": "GX",
	"hainan":         "HI",
	"chongqing":      "CQ",
	"sichuan":        "SC",
	"guizhou":        "GZ",
	"yunnan":         "YN",
	"tibet":          "XZ",
	"xizang":         "XZ",
	"shaanxi":        "SN",
	"gansu":          "GS",
	"qinghai":        "QH",
	"ningxia":        "NX",
	"ningxia hui":    "NX",
	"xinjiang":       "XJ",
	"xinjiang uygur": "XJ",
	"taiwan":         "TW",
	"hong kong":      "HK",
	"macau":          "MO",
	"macao":          "MO",
}

var chinaProvinceDisplayNames = map[string]string{
	"BJ": "北京",
	"TJ": "天津",
	"HE": "河北",
	"SX": "山西",
	"NM": "内蒙古",
	"LN": "辽宁",
	"JL": "吉林",
	"HL": "黑龙江",
	"SH": "上海",
	"JS": "江苏",
	"ZJ": "浙江",
	"AH": "安徽",
	"FJ": "福建",
	"JX": "江西",
	"SD": "山东",
	"HA": "河南",
	"HB": "湖北",
	"HN": "湖南",
	"GD": "广东",
	"GX": "广西",
	"HI": "海南",
	"CQ": "重庆",
	"SC": "四川",
	"GZ": "贵州",
	"YN": "云南",
	"XZ": "西藏",
	"SN": "陕西",
	"GS": "甘肃",
	"QH": "青海",
	"NX": "宁夏",
	"XJ": "新疆",
	"TW": "台湾",
	"HK": "香港",
	"MO": "澳门",
}

func canonicalSubdivision(country string, isoCode string, names map[string]string) (string, []string) {
	code := strings.ToUpper(strings.TrimSpace(isoCode))
	nameValues := make([]string, 0, len(names))
	for _, name := range names {
		nameValues = appendUniqueFold(nameValues, name)
	}
	sort.Strings(nameValues)

	mapped := ""
	if strings.EqualFold(country, "CN") {
		candidates := append([]string{preferredName(names, "en", "zh-CN")}, nameValues...)
		for _, candidate := range candidates {
			if value, exists := chinaProvinceCodes[strings.ToLower(strings.TrimSpace(candidate))]; exists {
				mapped = value
				break
			}
		}
	}

	canonical := code
	if canonical == "" {
		canonical = mapped
	}
	if canonical == "" {
		canonical = preferredName(names, "en", "zh-CN")
	}

	aliases := make([]string, 0, len(nameValues)+2)
	for _, name := range nameValues {
		aliases = appendUniqueFold(aliases, name)
	}
	aliases = appendUniqueFold(aliases, code)
	aliases = appendUniqueFold(aliases, mapped)
	return canonical, aliases
}

func appendUniqueFold(values []string, candidate string) []string {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return values
	}
	for _, existing := range values {
		if strings.EqualFold(existing, candidate) {
			return values
		}
	}
	return append(values, candidate)
}

// NormalizeRegion 校验并规范化地区路径，例如 CN、CN:GD、CN:GD:Shenzhen。
func NormalizeRegion(value string) (string, error) {
	value = strings.TrimSpace(value)
	if strings.EqualFold(value, "OTHER") {
		return "OTHER", nil
	}
	parts := strings.Split(value, ":")
	if len(parts) < 1 || len(parts) > 3 {
		return "", errors.New("地区格式应为 CN、CN:GD 或 CN:GD:Shenzhen")
	}

	country := strings.ToUpper(strings.TrimSpace(parts[0]))
	if len(country) != 2 || !isASCIIAlpha(country) {
		return "", errors.New("地区第一段必须是两位国家/地区代码，例如 CN")
	}
	normalized := country

	if len(parts) >= 2 {
		subdivision := strings.TrimSpace(parts[1])
		if subdivision == "" || len([]rune(subdivision)) > 80 || strings.Contains(subdivision, ":") {
			return "", errors.New("地区第二段必须是行政区代码或名称，例如 GD 或 Guangdong")
		}
		if len(subdivision) <= 3 && isASCIIAlphaNumeric(strings.ToUpper(subdivision)) {
			subdivision = strings.ToUpper(subdivision)
		}
		normalized += ":" + subdivision
	}
	if len(parts) == 3 {
		city := strings.TrimSpace(parts[2])
		if city == "" || len([]rune(city)) > 80 || strings.Contains(city, ":") {
			return "", errors.New("地区第三段必须是有效的城市名称，例如 Shenzhen")
		}
		normalized += ":" + city
	}
	return normalized, nil
}

// MatchRegion 判断位置是否匹配规范化地区路径。
func MatchRegion(region string, location Location) bool {
	region = strings.TrimSpace(region)
	if strings.EqualFold(region, "OTHER") {
		return !isGreaterChinaCountry(location.Country) && !strings.EqualFold(location.Country, "US") && !strings.EqualFold(location.ContinentCode, "EU")
	}
	parts := strings.Split(region, ":")
	if len(parts) < 1 || len(parts) > 3 {
		return false
	}
	if len(parts) == 1 {
		switch strings.ToUpper(parts[0]) {
		case "CN":
			return isGreaterChinaCountry(location.Country)
		case "US":
			return strings.EqualFold(location.Country, "US")
		case "EU":
			return strings.EqualFold(location.ContinentCode, "EU")
		default:
			return strings.EqualFold(location.Country, parts[0])
		}
	}
	if !strings.EqualFold(location.Country, parts[0]) {
		return false
	}
	if len(parts) >= 2 && !matchesSubdivision(location, parts[1]) {
		return false
	}
	if len(parts) == 3 && !matchesCity(location, parts[2]) {
		return false
	}
	return true
}

func isGreaterChinaCountry(country string) bool {
	switch strings.ToUpper(strings.TrimSpace(country)) {
	case "CN", "HK", "MO", "TW":
		return true
	default:
		return false
	}
}

func matchesSubdivision(location Location, value string) bool {
	if strings.EqualFold(location.Subdivision, value) {
		return true
	}
	for _, name := range location.SubdivisionNames {
		if strings.EqualFold(name, value) {
			return true
		}
	}
	return false
}

func matchesCity(location Location, value string) bool {
	candidates := make([]string, 0, len(location.CityNames)+1)
	if location.City != "" {
		candidates = append(candidates, location.City)
	}
	candidates = append(candidates, location.CityNames...)

	normalizedWanted := normalizeLatin(value)
	if normalizedWanted != "" {
		for _, candidate := range candidates {
			if normalizeLatin(candidate) == normalizedWanted {
				return true
			}
		}
	}
	if !containsHan(value) {
		return false
	}
	pinyinValue := cityLatin(value)
	if pinyinValue == "" {
		return false
	}
	for _, candidate := range candidates {
		if normalizeLatin(candidate) == pinyinValue {
			return true
		}
	}
	return false
}

var cityLatinOverrides = map[string]string{
	"哈尔滨":         "harbin",
	"呼和浩特":        "hohhot",
	"乌鲁木齐":        "urumqi",
	"拉萨":          "lhasa",
	"齐齐哈尔":        "qiqihar",
	"鄂尔多斯":        "ordos",
	"呼伦贝尔":        "hulunbuir",
	"巴彦淖尔":        "bayannur",
	"乌兰察布":        "ulanqab",
	"吐鲁番":         "turpan",
	"喀什":          "kashgar",
	"和田":          "hotan",
	"阿克苏":         "aksu",
	"阿勒泰":         "altay",
	"日喀则":         "shigatse",
	"昌都":          "qamdo",
	"林芝":          "nyingchi",
	"那曲":          "nagqu",
	"阿里":          "ngari",
	"香港":          "hongkong",
	"澳门":          "macao",
	"台北":          "taipei",
	"高雄":          "kaohsiung",
	"台中":          "taichung",
	"重庆":          "chongqing",
	"厦门":          "xiamen",
	"长沙":          "changsha",
	"长春":          "changchun",
	"长治":          "changzhi",
	"恩施土家族苗族自治州":  "enshi",
	"湘西土家族苗族自治州":  "xiangxi",
	"延边朝鲜族自治州":    "yanbian",
	"阿坝藏族羌族自治州":   "aba",
	"甘孜藏族自治州":     "ganzi",
	"凉山彝族自治州":     "liangshan",
	"黔东南苗族侗族自治州":  "qiandongnan",
	"黔南布依族苗族自治州":  "qiannan",
	"黔西南布依族苗族自治州": "qianxinan",
	"楚雄彝族自治州":     "chuxiong",
	"红河哈尼族彝族自治州":  "honghe",
	"文山壮族苗族自治州":   "wenshan",
	"西双版纳傣族自治州":   "xishuangbanna",
	"大理白族自治州":     "dali",
	"德宏傣族景颇族自治州":  "dehong",
	"怒江傈僳族自治州":    "nujiang",
	"迪庆藏族自治州":     "diqing",
	"临夏回族自治州":     "linxia",
	"甘南藏族自治州":     "gannan",
	"海北藏族自治州":     "haibei",
	"黄南藏族自治州":     "huangnan",
	"海南藏族自治州":     "hainan",
	"果洛藏族自治州":     "guoluo",
	"玉树藏族自治州":     "yushu",
	"海西蒙古族藏族自治州":  "haixi",
	"昌吉回族自治州":     "changji",
	"博尔塔拉蒙古自治州":   "bortala",
	"巴音郭楞蒙古自治州":   "bayingolin",
	"克孜勒苏柯尔克孜自治州": "kizilsu",
	"伊犁哈萨克自治州":    "ili",
	"兴安盟":         "hinggan",
	"锡林郭勒盟":       "xilingol",
	"阿拉善盟":        "alxa",
	"大兴安岭地区":      "daxinganling",
	"阿里地区":        "ngari",
}

func cityLatin(city string) string {
	city = strings.TrimSpace(city)
	if city == "" {
		return ""
	}
	if value, exists := cityLatinOverrides[city]; exists {
		return normalizeLatin(value)
	}
	base := cityBaseName(city)
	if value, exists := cityLatinOverrides[base]; exists {
		return normalizeLatin(value)
	}
	if !containsHan(base) {
		return normalizeLatin(base)
	}
	args := pinyin.NewArgs()
	args.Style = pinyin.Normal
	parts := pinyin.LazyPinyin(base, args)
	if len(parts) == 0 {
		return ""
	}
	return normalizeLatin(strings.Join(parts, ""))
}

func cityBaseName(city string) string {
	suffixes := []string{"特别行政区", "自治州", "自治县", "自治旗", "市辖区", "地区", "林区", "特区", "市", "盟", "县", "区", "旗"}
	for _, suffix := range suffixes {
		if strings.HasSuffix(city, suffix) && len([]rune(city)) > len([]rune(suffix)) {
			return strings.TrimSuffix(city, suffix)
		}
	}
	return city
}

func normalizeLatin(value string) string {
	var builder strings.Builder
	for _, character := range strings.ToLower(value) {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') {
			builder.WriteRune(character)
		}
	}
	return builder.String()
}

func containsHan(value string) bool {
	for _, character := range value {
		if unicode.Is(unicode.Han, character) {
			return true
		}
	}
	return false
}

// DefaultDatabaseURLs 返回当前月份和上个月份的 DB-IP City Lite 下载地址。
func DefaultDatabaseURLs(now time.Time) []string {
	utcNow := now.UTC()
	current := time.Date(utcNow.Year(), utcNow.Month(), 1, 0, 0, 0, 0, time.UTC)
	previous := current.AddDate(0, -1, 0)
	return []string{
		fmt.Sprintf(dbIPCityURLPattern, current.Format("2006-01")),
		fmt.Sprintf(dbIPCityURLPattern, previous.Format("2006-01")),
	}
}

// EnsureDatabase 确保本地存在可用的 City 级 GeoIP 数据库，缺失或过期时自动下载更新。
func EnsureDatabase(ctx context.Context, logger *slog.Logger, path string, client *http.Client) (*DB, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if client == nil {
		client = newHTTPClient()
	}

	var current *DB
	if db, err := OpenCityDatabase(path); err == nil {
		current = db
		if !databaseNeedsUpdate(path, db, time.Now()) {
			return db, nil
		}
		logger.Info("GeoIP 城市数据库已过期，尝试自动更新", "path", path, "database_type", db.DatabaseType(), "build_time", db.BuildTime())
	} else if !errors.Is(err, os.ErrNotExist) {
		logger.Warn("现有 GeoIP 数据库不可用，尝试重新下载", "path", path, "error", err)
	}

	urls := DefaultDatabaseURLs(time.Now())
	if err := downloadDatabase(ctx, client, logger, urls, path, validateCityDatabase); err != nil {
		if current != nil {
			logger.Warn("更新 GeoIP 数据库失败，继续使用现有数据库", "path", path, "error", err)
			return current, nil
		}
		return nil, err
	}

	if current != nil {
		current.Close()
	}
	db, err := OpenCityDatabase(path)
	if err != nil {
		return nil, err
	}
	logger.Info("GeoIP 城市数据库已就绪", "path", path, "database_type", db.DatabaseType(), "build_time", db.BuildTime())
	return db, nil
}

// UpdateDatabase 强制下载最新可用的 City 级 GeoIP 数据库并返回新的查询器。
func UpdateDatabase(ctx context.Context, logger *slog.Logger, path string, client *http.Client) (*DB, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if client == nil {
		client = newHTTPClient()
	}
	urls := DefaultDatabaseURLs(time.Now())
	if err := downloadDatabase(ctx, client, logger, urls, path, validateCityDatabase); err != nil {
		return nil, err
	}
	db, err := OpenCityDatabase(path)
	if err != nil {
		return nil, err
	}
	logger.Info("GeoIP 城市数据库已更新", "path", path, "database_type", db.DatabaseType(), "build_time", db.BuildTime())
	return db, nil
}

func databaseNeedsUpdate(path string, db *DB, now time.Time) bool {
	buildTime := db.BuildTime()
	if buildTime.IsZero() {
		info, err := os.Stat(path)
		if err != nil {
			return true
		}
		buildTime = info.ModTime()
	}
	return now.Sub(buildTime) > defaultMaxAge
}

// DatabaseNeedsUpdate 判断已打开的数据库是否需要后台更新。
func DatabaseNeedsUpdate(path string, db *DB, now time.Time) bool {
	if db == nil {
		return true
	}
	return databaseNeedsUpdate(path, db, now)
}

func validateCityDatabase(path string) error {
	db, err := OpenCityDatabase(path)
	if err != nil {
		return err
	}
	return db.Close()
}

func downloadDatabase(ctx context.Context, client *http.Client, logger *slog.Logger, urls []string, targetPath string, validate func(string) error) error {
	var lastErr error
	for _, url := range urls {
		if err := ctx.Err(); err != nil {
			return err
		}
		logger.Info("正在下载 GeoIP 城市数据库", "url", url)
		if err := downloadDatabaseURL(ctx, client, url, targetPath, validate); err != nil {
			lastErr = err
			logger.Warn("下载 GeoIP 城市数据库失败", "url", url, "error", err)
			continue
		}
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("没有可用的 GeoIP 下载地址")
	}
	return fmt.Errorf("下载 GeoIP 城市数据库失败: %w", lastErr)
}

func downloadDatabaseURL(ctx context.Context, client *http.Client, url string, targetPath string, validate func(string) error) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", "NetEdgeManager/1.0 (+https://db-ip.com)")

	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s", response.Status)
	}
	if response.ContentLength > maxDownloadBytes {
		return fmt.Errorf("下载内容过大: %d 字节", response.ContentLength)
	}

	directory := filepath.Dir(targetPath)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return fmt.Errorf("创建 GeoIP 目录失败: %w", err)
	}
	temp, err := os.CreateTemp(directory, "."+filepath.Base(targetPath)+".tmp-*")
	if err != nil {
		return fmt.Errorf("创建 GeoIP 临时文件失败: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)

	reader := bufio.NewReader(io.LimitReader(response.Body, maxDownloadBytes+1))
	header, _ := reader.Peek(2)
	var source io.Reader = reader
	var gzipReader *gzip.Reader
	if len(header) == 2 && header[0] == 0x1f && header[1] == 0x8b {
		gzipReader, err = gzip.NewReader(reader)
		if err != nil {
			temp.Close()
			return fmt.Errorf("解压 GeoIP 数据库失败: %w", err)
		}
		source = gzipReader
	}

	written, copyErr := io.Copy(temp, io.LimitReader(source, maxDatabaseBytes+1))
	if gzipReader != nil {
		closeErr := gzipReader.Close()
		if copyErr == nil {
			copyErr = closeErr
		}
	}
	if copyErr != nil {
		temp.Close()
		return fmt.Errorf("写入 GeoIP 数据库失败: %w", copyErr)
	}
	if written > maxDatabaseBytes {
		temp.Close()
		return errors.New("GeoIP 数据库解压后超过大小限制")
	}
	if err := temp.Chmod(0o644); err != nil {
		temp.Close()
		return fmt.Errorf("设置 GeoIP 文件权限失败: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("同步 GeoIP 文件失败: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("关闭 GeoIP 临时文件失败: %w", err)
	}
	if err := validate(tempPath); err != nil {
		return err
	}
	if err := os.Rename(tempPath, targetPath); err != nil {
		return fmt.Errorf("替换 GeoIP 数据库失败: %w", err)
	}
	return nil
}

func newHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: 5 * time.Minute}
}

func isASCIIAlpha(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < 'A' || character > 'Z' {
			return false
		}
	}
	return true
}

func isASCIIAlphaNumeric(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if (character < 'A' || character > 'Z') && (character < '0' || character > '9') {
			return false
		}
	}
	return true
}
