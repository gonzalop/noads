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
func safeSearchRecords(name string, qtype, qclass uint16, ttl uint32) ([]dns.RR, bool) {
	if qclass != dns.ClassINET {
		return nil, false
	}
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

// googleSearchDomains lists official Google Search domains (google.com/supported_domains).
var googleSearchDomains = map[string]bool{
	"google.com": true, "google.cat": true,
	"google.ac": true, "google.ad": true, "google.ae": true, "google.al": true, "google.am": true,
	"google.as": true, "google.at": true, "google.az": true, "google.ba": true, "google.be": true,
	"google.bf": true, "google.bg": true, "google.bi": true, "google.bj": true, "google.bs": true,
	"google.bt": true, "google.by": true, "google.ca": true, "google.cd": true, "google.cf": true,
	"google.cg": true, "google.ch": true, "google.ci": true, "google.cl": true, "google.cm": true,
	"google.cn": true, "google.cv": true, "google.cz": true, "google.de": true, "google.dj": true,
	"google.dk": true, "google.dm": true, "google.dz": true, "google.ee": true, "google.es": true,
	"google.fi": true, "google.fm": true, "google.fr": true, "google.ga": true, "google.ge": true,
	"google.gg": true, "google.gl": true, "google.gm": true, "google.gp": true, "google.gr": true,
	"google.gy": true, "google.hn": true, "google.hr": true, "google.ht": true, "google.hu": true,
	"google.ie": true, "google.im": true, "google.iq": true, "google.is": true, "google.it": true,
	"google.je": true, "google.jo": true, "google.kg": true, "google.ki": true, "google.kz": true,
	"google.la": true, "google.li": true, "google.lk": true, "google.lt": true, "google.lu": true,
	"google.lv": true, "google.md": true, "google.me": true, "google.mg": true, "google.mk": true,
	"google.ml": true, "google.mn": true, "google.ms": true, "google.mu": true, "google.mv": true,
	"google.mw": true, "google.ne": true, "google.nl": true, "google.no": true, "google.nr": true,
	"google.nu": true, "google.pl": true, "google.pn": true, "google.ps": true, "google.pt": true,
	"google.ro": true, "google.rs": true, "google.ru": true, "google.rw": true, "google.sc": true,
	"google.se": true, "google.sh": true, "google.si": true, "google.sk": true, "google.sm": true,
	"google.sn": true, "google.so": true, "google.sr": true, "google.st": true, "google.td": true,
	"google.tg": true, "google.tk": true, "google.tl": true, "google.tm": true, "google.tn": true,
	"google.to": true, "google.tt": true, "google.vg": true, "google.vu": true, "google.ws": true,
	"google.co.ao": true, "google.co.bw": true, "google.co.ck": true, "google.co.cr": true,
	"google.co.id": true, "google.co.il": true, "google.co.in": true, "google.co.jp": true,
	"google.co.ke": true, "google.co.kr": true, "google.co.ls": true, "google.co.ma": true,
	"google.co.mz": true, "google.co.nz": true, "google.co.th": true, "google.co.tz": true,
	"google.co.ug": true, "google.co.uk": true, "google.co.uz": true, "google.co.ve": true,
	"google.co.vi": true, "google.co.za": true, "google.co.zm": true, "google.co.zw": true,
	"google.com.af": true, "google.com.ag": true, "google.com.ai": true, "google.com.ar": true,
	"google.com.au": true, "google.com.bd": true, "google.com.bh": true, "google.com.bn": true,
	"google.com.bo": true, "google.com.br": true, "google.com.bz": true, "google.com.co": true,
	"google.com.cu": true, "google.com.cy": true, "google.com.do": true, "google.com.ec": true,
	"google.com.eg": true, "google.com.et": true, "google.com.fj": true, "google.com.gh": true,
	"google.com.gi": true, "google.com.gt": true, "google.com.hk": true, "google.com.jm": true,
	"google.com.kh": true, "google.com.kw": true, "google.com.lb": true, "google.com.ly": true,
	"google.com.mm": true, "google.com.mt": true, "google.com.mx": true, "google.com.my": true,
	"google.com.na": true, "google.com.nf": true, "google.com.ng": true, "google.com.ni": true,
	"google.com.np": true, "google.com.om": true, "google.com.pa": true, "google.com.pe": true,
	"google.com.pg": true, "google.com.ph": true, "google.com.pk": true, "google.com.pr": true,
	"google.com.py": true, "google.com.qa": true, "google.com.sa": true, "google.com.sb": true,
	"google.com.sg": true, "google.com.sl": true, "google.com.sv": true, "google.com.tj": true,
	"google.com.tr": true, "google.com.tw": true, "google.com.ua": true, "google.com.uy": true,
	"google.com.vc": true, "google.com.vn": true,
}

func googleSafeSearch(name string) *safeSearchVIP {
	if googleSearchDomains[strings.TrimPrefix(name, "www.")] {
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
