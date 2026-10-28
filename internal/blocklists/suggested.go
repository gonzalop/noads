package blocklists

// Suggested is a curated downloadable blocklist recommended for users.
type Suggested struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Description string `json:"description"`
	Category    string `json:"category"`
}

// SuggestedLists contains popular, well-maintained public blocklists compatible
// with noads, grouped into categories.
var SuggestedLists = []Suggested{
	// General Ads & Tracking
	{
		Name:        "StevenBlack Unified",
		URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
		Description: "Curated ad, tracking, and malware hosts list with minimal breakage.",
		Category:    "General Ads & Tracking",
	},
	{
		Name:        "HaGeZi Multi Light",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light.txt",
		Description: "Conservative protection against ads and metrics; ideal for households requiring zero breakage.",
		Category:    "General Ads & Tracking",
	},
	{
		Name:        "HaGeZi Multi Pro",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt",
		Description: "Balanced, comprehensive blocking of ads, tracking, telemetry, and metrics.",
		Category:    "General Ads & Tracking",
	},
	{
		Name:        "HaGeZi Multi Pro++",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus.txt",
		Description: "Aggressive ad and tracker coverage (included in noads defaults).",
		Category:    "General Ads & Tracking",
	},
	{
		Name:        "OISD Big",
		URL:         "https://big.oisd.nl",
		Description: "Extensive, highly regarded ad and tracker blocklist engineered to avoid false positives.",
		Category:    "General Ads & Tracking",
	},
	{
		Name:        "OISD Small",
		URL:         "https://small.oisd.nl",
		Description: "Lighter OISD variant focused strictly on ads and telemetry.",
		Category:    "General Ads & Tracking",
	},
	{
		Name:        "AdGuard DNS Filter",
		URL:         "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
		Description: "AdGuard's official baseline filter adapted for DNS-level blocking.",
		Category:    "General Ads & Tracking",
	},
	{
		Name:        "Peter Lowe's List",
		URL:         "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
		Description: "Classic, lean, curated list of ad and tracking servers.",
		Category:    "General Ads & Tracking",
	},

	// Security & Malware
	{
		Name:        "HaGeZi Threat Intelligence Feeds (TIF)",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.txt",
		Description: "Blocks malware, phishing, botnet C2, scams, and cryptominers.",
		Category:    "Security & Threat Intelligence",
	},
	{
		Name:        "HaGeZi Threat Intelligence Feeds Medium",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium.txt",
		Description: "High-confidence threat intelligence feed balanced for home and office networks.",
		Category:    "Security & Threat Intelligence",
	},
	{
		Name:        "URLhaus Malicious Hosts",
		URL:         "https://malware-filter.gitlab.io/urlhaus-filter/urlhaus-filter-hosts.txt",
		Description: "abuse.ch URLhaus feed of active malware distribution and payload hosts.",
		Category:    "Security & Threat Intelligence",
	},
	{
		Name:        "Phishing Army Extended",
		URL:         "https://phishing.army/download/phishing_army_blocklist_extended.txt",
		Description: "Active phishing and identity theft domains.",
		Category:    "Security & Threat Intelligence",
	},

	// Specialized & Content Filters
	{
		Name:        "HaGeZi Pop-up Ads",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/popupads.txt",
		Description: "Pop-up servers, fake updates, redirectors, and aggressive ad networks.",
		Category:    "Specialized & Content Filters",
	},
	{
		Name:        "HaGeZi Gambling",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.txt",
		Description: "Online gambling, betting, and lottery domains.",
		Category:    "Specialized & Content Filters",
	},
	{
		Name:        "HaGeZi Encrypted DNS (DoH/DoT)",
		URL:         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh.txt",
		Description: "Public DoH/DoT resolvers to prevent clients from bypassing local DNS filtering.",
		Category:    "Specialized & Content Filters",
	},
	{
		Name:        "StevenBlack + Fake News",
		URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews/hosts",
		Description: "Standard StevenBlack list plus identified disinformation and fake news sources.",
		Category:    "Specialized & Content Filters",
	},
	{
		Name:        "StevenBlack + Adult / Porn",
		URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts",
		Description: "Standard StevenBlack list plus adult content domains.",
		Category:    "Specialized & Content Filters",
	},
}
