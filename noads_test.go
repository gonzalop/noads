package noads

import (
	"bytes"
	"context"
	"io/ioutil"
	"net"
	"os"
	"path"
	"reflect"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
)

func TestServeDNS(t *testing.T) {
	blocked := map[string]bool{
		"coredns.io.": true,
	}
	na := &NoAds{verbose: true}
	na.blocked.Store(blocked)
	na.AddPlugin(test.NextHandler(0, nil))

	tests := []struct {
		name     string
		qtype    uint16
		wantCode int
		blocked  bool
	}{
		{name: "www.coredns.io.", qtype: dns.TypeA},
		{name: "www.coredns.io.", qtype: dns.TypeAAAA},
		{name: "www.coredns.io.", qtype: dns.TypeMX},
		{name: "www.coredns.io.", qtype: dns.TypeCNAME},
		{name: "coredns.io.", qtype: dns.TypeA, blocked: true},
		{name: "coredns.io.", qtype: dns.TypeAAAA, blocked: true},
		{name: "coredns.io.", qtype: dns.TypeMX, wantCode: dns.RcodeRefused},
		{name: "coredns.io.", qtype: dns.TypeCNAME, wantCode: dns.RcodeRefused},
	}

	ctx := context.TODO()

	for _, tc := range tests {
		req := &dns.Msg{}
		req.SetQuestion(tc.name, tc.qtype)

		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		code, err := na.ServeDNS(ctx, rec, req)
		if err != nil {
			t.Errorf("Test %q %v: %v", tc.name, tc.qtype, err)
		}

		if code != tc.wantCode {
			t.Errorf("Test %q %v: expected status code %v, but got %v", tc.name, tc.qtype,
				dns.RcodeToString[tc.wantCode], dns.RcodeToString[code])

		}
		if !tc.blocked {
			continue
		}
		if len(rec.Msg.Answer) != 1 {
			t.Errorf("blocked %v %v should have 1 answer", tc.name, tc.qtype)
			continue
		}
		ans := rec.Msg.Answer[0]
		if tc.name != ans.Header().Name {
			t.Errorf("wrong name in answer; want %q, got %q", tc.name, ans.Header().Name)
		}
		if tc.qtype == dns.TypeA {
			a := ans.(*dns.A)
			if bytes.Compare(a.A, net.IPv4zero) != 0 {
				t.Errorf("wrong IPv4 in answer; want %v, got %v", net.IPv4zero, a.A)
			}
			continue
		}
		a := ans.(*dns.AAAA)
		if bytes.Compare(a.AAAA, net.IPv6zero) != 0 {
			t.Errorf("wrong IPv6 in answer; want %v, got %v", net.IPv6zero, a.AAAA)
		}
	}
}

func TestLoadDir(t *testing.T) {
	// Nonexistent dir fails.
	m := make(map[string]bool)
	loadDir("somedir", m)
	if len(m) > 0 {
		t.Errorf("unexpected elements loaded: %#v", m)
	}

	// New dir
	dir, err := ioutil.TempDir(os.TempDir(), "noads")
	if err != nil {
		t.Fatalf("error creating temp dir: %v", err)
	}
	defer os.RemoveAll(dir)

	m = make(map[string]bool)
	ioutil.WriteFile(path.Join(dir, "notatxtfile"), []byte("stringinnotatxtfile"), 0600)
	ioutil.WriteFile(path.Join(dir, "names.txt"), []byte("one.com.\ndos.com.\n"), 0600)
	ioutil.WriteFile(path.Join(dir, "namesdup.txt"), []byte("tres.com.\ndos.com."), 0600)
	loadDir(dir, m) // loads the two .txt files with 3 domains
	if len(m) != 3 || !m["one.com."] || !m["dos.com."] || !m["tres.com."] {
		t.Errorf("unexpected elements loaded: %#v", m)
	}

	m = make(map[string]bool)
	ioutil.WriteFile(path.Join(dir, "namesdup.txt"), []byte("one.com.\n\ndos.com."), 0600)
	loadDir(dir, m) // loads the two .txt files; both have the same 2 domains.
	if len(m) != 2 || !m["one.com."] || !m["dos.com."] {
		t.Errorf("unexpected elements loaded: %#v", m)
	}
}

func TestWatch(t *testing.T) {
	na := &NoAds{}
	dir, err := ioutil.TempDir(os.TempDir(), na.Name())
	if err != nil {
		t.Fatalf("error creating temp dir: %v", err)
	}
	defer os.RemoveAll(dir)
	na.dir = dir

	// Avoid waiting too much when running tests.
	t1 := _updateWaitTime
	t2 := _updateSkipInterval
	_updateWaitTime = 100 * time.Millisecond
	_updateSkipInterval = 0
	defer func() {
		_updateWaitTime = t1
		_updateSkipInterval = t2
	}()

	if err := na.OnStartup(); err != nil {
		t.Fatalf("unexpected error OnStartUp: %v", err)
	}
	defer na.OnShutdown()

	m := na.blocked.Load().(map[string]bool)
	if len(m) != 0 {
		t.Fatal("the map should be empty")
	}

	ioutil.WriteFile(path.Join(dir, "notatxtfile"), nil, 0600)
	// [1] These writes trigger a notification...
	ioutil.WriteFile(path.Join(dir, "notreadable.txt"), nil, 0000)
	ioutil.WriteFile(path.Join(dir, "names.txt"), []byte("one.com.\ndos.com.\n"), 0600)
	if len(m) != 0 {
		t.Fatal("the map should be empty immediately after writing the new file")
	}
	// This could be flaky: 300ms for fsnotify to get the event and notify us.
	time.Sleep(400 * time.Millisecond)
	// [2] ...which should have happened at this point, so the old map is still empty...
	if len(m) != 0 {
		t.Fatal("the map should be still be empty")
	}
	// [3] ...and there is a new map with the two domains written in [1].
	m = na.blocked.Load().(map[string]bool)
	if len(m) != 2 {
		t.Errorf("unexpected elements loaded: %#v", m)
	}
	// [4] Now we try to get back to 0 domains with an empty file
	ioutil.WriteFile(path.Join(dir, "names.txt"), nil, 0600)
	time.Sleep(400 * time.Millisecond)
	m2 := na.blocked.Load().(map[string]bool)
	if len(m2) != 2 || !reflect.DeepEqual(m, m2) {
		t.Errorf("trying to load an empty file overwrote the map: %#v", m)
	}
}
