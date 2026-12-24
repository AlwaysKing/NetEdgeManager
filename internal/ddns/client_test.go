package ddns

import (
	"testing"

	"github.com/cloudflare/cloudflare-go"
)

func TestNormalizeRecordName(t *testing.T) {
	tests := []struct {
		name    string
		zone    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "empty", zone: "example.com", input: "", want: "@"},
		{name: "at", zone: "example.com", input: "@", want: "@"},
		{name: "zone", zone: "example.com", input: "Example.COM.", want: "@"},
		{name: "subdomain", zone: "example.com", input: "WWW.Example.com.", want: "www"},
		{name: "wildcard", zone: "example.com", input: "*.example.com", want: "*"},
		{name: "invalid", zone: "example.com", input: "bad name", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := normalizeRecordName(test.zone, test.input)
			if test.wantErr {
				if err == nil {
					t.Fatalf("normalizeRecordName() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeRecordName() error = %v", err)
			}
			if got != test.want {
				t.Fatalf("normalizeRecordName() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestNormalizeRecordInput(t *testing.T) {
	valid := []RecordInput{
		{Name: "www", Type: "A", Value: "1.2.3.4"},
		{Name: "www", Type: "A", Dynamic: true},
		{Name: "www", Type: "AAAA", Value: "2001:db8::1"},
		{Name: "mail", Type: "MX", Value: "mail.example.com", Priority: 10},
		{Name: "_sip._tcp", Type: "SRV", Value: "sip.example.com", Priority: 0, Weight: 5, Port: 5060},
		{Name: "@", Type: "CAA", Value: "letsencrypt.org", Flags: 0, Tag: "issue"},
	}
	for _, input := range valid {
		if _, err := normalizeRecordInput("example.com", input); err != nil {
			t.Fatalf("normalizeRecordInput(%#v) error = %v", input, err)
		}
	}
	invalid := []RecordInput{
		{Name: "www", Type: "A", Value: "2001:db8::1"},
		{Name: "www", Type: "AAAA", Value: "1.2.3.4"},
		{Name: "www", Type: "CNAME", Value: "target.example.com", Dynamic: true},
		{Name: "www", Type: "MX", Value: "mail.example.com", Priority: 70000},
		{Name: "_sip._tcp", Type: "SRV", Value: "sip.example.com", Port: 0},
		{Name: "@", Type: "CAA", Value: "letsencrypt.org", Flags: 300, Tag: "issue"},
		{Name: "@", Type: "CAA", Value: "letsencrypt.org", Flags: 0},
		{Name: "www", Type: "SOA", Value: "ns1.example.com"},
	}
	for _, input := range invalid {
		if _, err := normalizeRecordInput("example.com", input); err == nil {
			t.Fatalf("normalizeRecordInput(%#v) error = nil", input)
		}
	}
}

func TestSRVAndCAAValueRoundTrip(t *testing.T) {
	srv := RecordInput{Type: RecordTypeSRV, Value: "sip.example.com", Priority: 1, Weight: 2, Port: 5060}
	priority, weight, port, target := parseSRVValue(formatSRVValue(srv))
	if priority != 1 || weight != 2 || port != 5060 || target != "sip.example.com" {
		t.Fatalf("parseSRVValue() = %d %d %d %q", priority, weight, port, target)
	}
	caa := RecordInput{Type: RecordTypeCAA, Value: "letsencrypt.org", Flags: 0, Tag: "issue"}
	flags, tag, value := parseCAAValue(formatCAAValue(caa))
	if flags != 0 || tag != "issue" || value != "letsencrypt.org" {
		t.Fatalf("parseCAAValue() = %d %q %q", flags, tag, value)
	}
}

func TestHuaweiRecordValues(t *testing.T) {
	txt := huaweiRecordValues(RecordInput{Type: RecordTypeTXT, Value: "v=spf1 ~all\nsecond"})
	if len(txt) != 2 || txt[0] != `"v=spf1 ~all"` || txt[1] != `"second"` {
		t.Fatalf("TXT values = %#v", txt)
	}
	mx := huaweiRecordValues(RecordInput{Type: RecordTypeMX, Value: "mail.example.com", Priority: 10})
	if len(mx) != 1 || mx[0] != "10 mail.example.com." {
		t.Fatalf("MX values = %#v", mx)
	}
	srv := huaweiRecordValues(RecordInput{Type: RecordTypeSRV, Value: "sip.example.com", Priority: 0, Weight: 5, Port: 5060})
	if len(srv) != 1 || srv[0] != "0 5 5060 sip.example.com." {
		t.Fatalf("SRV values = %#v", srv)
	}
	cname := huaweiRecordValues(RecordInput{Type: RecordTypeCNAME, Value: "target.example.com"})
	if len(cname) != 1 || cname[0] != "target.example.com." {
		t.Fatalf("CNAME values = %#v", cname)
	}
}

func TestGoDaddySRVName(t *testing.T) {
	service, protocol, host := splitGoDaddySRVName("_sip._tcp.sub")
	if service != "_sip" || protocol != "_tcp" || host != "sub" {
		t.Fatalf("splitGoDaddySRVName() = %q %q %q", service, protocol, host)
	}
	combined := goDaddyRecordName(goDaddyRecord{Type: RecordTypeSRV, Name: "sub", Service: "_sip", Protocol: "_tcp"})
	if combined != "_sip._tcp.sub" {
		t.Fatalf("goDaddyRecordName() = %q", combined)
	}
	txtRecords := goDaddyRecordsFromInput(RecordInput{Type: RecordTypeTXT, Name: "@", Value: "first\nsecond", TTL: 600})
	if len(txtRecords) != 2 || txtRecords[0].Data != "first" || txtRecords[1].Data != "second" {
		t.Fatalf("goDaddyRecordsFromInput(TXT) = %#v", txtRecords)
	}
}

func TestCloudflareRecordConversion(t *testing.T) {
	zone := Zone{ID: "zone-1", Name: "example.com"}
	srv := cloudflareRecord(zone, cloudflare.DNSRecord{
		ID:   "rec-1",
		Type: RecordTypeSRV,
		Name: "_sip._tcp.example.com",
		TTL:  600,
		Data: map[string]interface{}{
			"priority": float64(0),
			"weight":   float64(5),
			"port":     float64(5060),
			"target":   "sip.example.com",
		},
	})
	if srv.Name != "_sip._tcp" || srv.Port != 5060 || srv.Value != "sip.example.com" {
		t.Fatalf("cloudflare SRV = %#v", srv)
	}
	caa := cloudflareRecord(zone, cloudflare.DNSRecord{
		ID:   "rec-2",
		Type: RecordTypeCAA,
		Name: "example.com",
		TTL:  600,
		Data: map[string]interface{}{
			"flags": float64(0),
			"tag":   "issue",
			"value": "letsencrypt.org",
		},
	})
	if caa.Name != "@" || caa.Tag != "issue" || caa.Value != "letsencrypt.org" {
		t.Fatalf("cloudflare CAA = %#v", caa)
	}
}
