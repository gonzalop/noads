package noads

import (
	"net"
	"strings"

	"github.com/miekg/dns"
)

type safeSearchVIP struct {
	cname string
	ipv4  net.IP
	ipv6  net.IP
}

var (
	vipGoogle  = safeSearchVIP{cname: "forcesafesearch.google.com.", ipv4: net.ParseIP("216.239.38.120").To4(), ipv6: net.ParseIP("2001:4860:4802:32::78").To16()}
	vipYouTube = safeSearchVIP{cname: "restrict.youtube.com.", ipv4: net.ParseIP("216.239.38.120").To4(), ipv6: net.ParseIP("2001:4860:4802:32::78").To16()}
	vipBing    = safeSearchVIP{cname: "strict.bing.com.", ipv4: net.ParseIP("204.79.197.220").To4(), ipv6: net.ParseIP("2620:1ec:c11::200").To16()}
	vipDDG     = safeSearchVIP{cname: "safe.duckduckgo.com.", ipv4: net.ParseIP("52.149.247.1").To4()}
	vipYandex  = safeSearchVIP{cname: "family.yandex.ru.", ipv4: net.ParseIP("213.180.204.242").To4(), ipv6: net.ParseIP("2a02:6b8::242").To16()}
)

// matchSafeSearch returns the safeSearchVIP if name matches a SafeSearch rule.
func matchSafeSearch(name string) *safeSearchVIP {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if target := googleSafeSearch(name); target != nil {
		return target
	}
	if target := bingSafeSearch(name); target != nil {
		return target
	}
	if target := duckDuckGoSafeSearch(name); target != nil {
		return target
	}
	if target := youtubeSafeSearch(name); target != nil {
		return target
	}
	if target := yandexSafeSearch(name); target != nil {
		return target
	}
	return nil
}

// safeSearchTarget returns the target FQDN for SafeSearch, or empty if no rule matches.
func safeSearchTarget(name string, qtype uint16) string {
	if qtype != dns.TypeA && qtype != dns.TypeAAAA && qtype != dns.TypeCNAME && qtype != dns.TypeHTTPS {
		return ""
	}
	if vip := matchSafeSearch(name); vip != nil {
		return vip.cname
	}
	return ""
}

// safeSearchRecords returns the flattened DNS records (A, AAAA, CNAME) for SafeSearch.
func safeSearchRecords(name string, qtype uint16, ttl uint32) ([]dns.RR, bool) {
	if qtype != dns.TypeA && qtype != dns.TypeAAAA && qtype != dns.TypeCNAME && qtype != dns.TypeHTTPS {
		return nil, false
	}
	vip := matchSafeSearch(name)
	if vip == nil {
		return nil, false
	}
	hdr := dns.RR_Header{
		Name:   dns.Fqdn(name),
		Rrtype: qtype,
		Class:  dns.ClassINET,
		Ttl:    ttl,
	}
	switch qtype {
	case dns.TypeA:
		if vip.ipv4 != nil {
			return []dns.RR{&dns.A{Hdr: hdr, A: vip.ipv4}}, true
		}
	case dns.TypeAAAA:
		if vip.ipv6 != nil {
			return []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: vip.ipv6}}, true
		}
	case dns.TypeCNAME:
		return []dns.RR{&dns.CNAME{Hdr: hdr, Target: vip.cname}}, true
	case dns.TypeHTTPS:
		// NODATA
	}
	return nil, true
}

func googleSafeSearch(name string) *safeSearchVIP {
	if name == "forcesafesearch.google.com" {
		return nil
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return nil
	}
	if labels[0] == "google" && len(labels) <= 3 {
		return &vipGoogle
	}
	if labels[0] == "www" && len(labels) >= 3 && labels[1] == "google" && len(labels) <= 4 {
		return &vipGoogle
	}
	return nil
}

func bingSafeSearch(name string) *safeSearchVIP {
	if name == "strict.bing.com" {
		return nil
	}
	if name == "bing.com" || name == "www.bing.com" {
		return &vipBing
	}
	return nil
}

func duckDuckGoSafeSearch(name string) *safeSearchVIP {
	if name == "safe.duckduckgo.com" {
		return nil
	}
	if name == "duckduckgo.com" || name == "www.duckduckgo.com" {
		return &vipDDG
	}
	return nil
}

func youtubeSafeSearch(name string) *safeSearchVIP {
	if name == "restrict.youtube.com" || name == "restrictmoderate.youtube.com" {
		return nil
	}
	switch name {
	case "youtube.com", "www.youtube.com", "m.youtube.com",
		"youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com":
		return &vipYouTube
	}
	return nil
}

func yandexSafeSearch(name string) *safeSearchVIP {
	if name == "family.yandex.ru" {
		return nil
	}
	switch name {
	case "yandex.ru", "www.yandex.ru", "yandex.com", "www.yandex.com", "ya.ru", "www.ya.ru":
		return &vipYandex
	}
	return nil
}
