package main

import (
	"bufio"
	"cmp"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: count <directory>")
		os.Exit(1)
	}

	dir := os.Args[1]
	counts := make(map[string]int)

	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || strings.HasSuffix(path, ".etag") {
			return nil
		}

		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()

		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}

			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}

			// Skip IP address if present (standard hosts format)
			startIdx := 0
			if net.ParseIP(fields[0]) != nil {
				startIdx = 1
			}

			for i := startIdx; i < len(fields); i++ {
				domain := strings.ToLower(fields[i])
				parts := strings.Split(domain, ".")
				if len(parts) > 2 {
					// 3rd+ level domain (e.g., a.b.domain.com)
					// Heuristic: base domain is the last two parts
					base := parts[len(parts)-2] + "." + parts[len(parts)-1]
					counts[base]++
				}
			}
		}
		return scanner.Err()
	})

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error walking path: %v\n", err)
		os.Exit(1)
	}

	type kv struct {
		Key   string
		Value int
	}

	var ss []kv
	for k, v := range counts {
		ss = append(ss, kv{k, v})
	}

	slices.SortFunc(ss, func(a, b kv) int {
		return cmp.Compare(b.Value, a.Value)
	})

	for _, kv := range ss {
		fmt.Printf("%s: %d\n", kv.Key, kv.Value)
	}
}
