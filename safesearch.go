package noads

import (
	"strings"

	"github.com/miekg/dns"
)

// safeSearchTarget returns the target FQDN for SafeSearch, or empty if no rule matches.
func safeSearchTarget(name string, qtype uint16) string {
	if qtype != dns.TypeA && qtype != dns.TypeAAAA && qtype != dns.TypeCNAME && qtype != dns.TypeHTTPS {
		return ""
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if target := googleSafeSearch(name); target != "" {
		return target
	}
	if target := bingSafeSearch(name); target != "" {
		return target
	}
	if target := duckDuckGoSafeSearch(name); target != "" {
		return target
	}
	if target := youtubeSafeSearch(name); target != "" {
		return target
	}
	if target := yandexSafeSearch(name); target != "" {
		return target
	}
	return ""
}

func googleSafeSearch(name string) string {
	if name == "forcesafesearch.google.com" {
		return ""
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return ""
	}
	if labels[0] == "google" && len(labels) <= 3 {
		return "forcesafesearch.google.com."
	}
	if labels[0] == "www" && len(labels) >= 3 && labels[1] == "google" && len(labels) <= 4 {
		return "forcesafesearch.google.com."
	}
	return ""
}

func bingSafeSearch(name string) string {
	if name == "strict.bing.com" {
		return ""
	}
	if name == "bing.com" || name == "www.bing.com" {
		return "strict.bing.com."
	}
	return ""
}

func duckDuckGoSafeSearch(name string) string {
	if name == "safe.duckduckgo.com" {
		return ""
	}
	if name == "duckduckgo.com" || name == "www.duckduckgo.com" {
		return "safe.duckduckgo.com."
	}
	return ""
}

func youtubeSafeSearch(name string) string {
	if name == "restrict.youtube.com" || name == "restrictmoderate.youtube.com" {
		return ""
	}
	switch name {
	case "youtube.com", "www.youtube.com", "m.youtube.com",
		"youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com":
		return "restrict.youtube.com."
	}
	return ""
}

func yandexSafeSearch(name string) string {
	if name == "family.yandex.ru" {
		return ""
	}
	switch name {
	case "yandex.ru", "www.yandex.ru", "yandex.com", "www.yandex.com", "ya.ru", "www.ya.ru":
		return "family.yandex.ru."
	}
	return ""
}
