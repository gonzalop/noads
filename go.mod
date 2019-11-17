module github.com/gonzalop/noads

go 1.13

replace golang.org/x/net v0.0.0-20190813000000-74dc4d7220e7 => golang.org/x/net v0.0.0-20190827160401-ba9fcec4b297

require (
	github.com/caddyserver/caddy v1.0.4
	github.com/coredns/coredns v1.6.5
	github.com/fsnotify/fsnotify v1.4.7
	github.com/miekg/dns v1.1.22
	github.com/prometheus/client_golang v1.2.1
)
