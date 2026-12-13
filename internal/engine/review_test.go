package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Uses buildTestDNSQuery from the repository's dns_test.go.
func reviewAnswer(ttl uint32) []byte {
	q := buildTestDNSQuery(123, "example.test", 1)
	q[2], q[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(q[6:8], 1)
	q = append(q, 0xc0, 12, 0, 1, 0, 1)
	q = binary.BigEndian.AppendUint32(q, ttl)
	return append(q, 0, 4, 192, 0, 2, 7)
}

func TestReviewZeroTTL(t *testing.T) {
	c := NewDNSCache()
	c.Put("p", "example.test", 1, reviewAnswer(0))
	if _, hit := c.Get("p", "example.test", 1, 456); hit {
		t.Error("zero-TTL record was reused")
	}
}

func TestReviewRemainingTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewDNSCache()
		c.Put("p", "example.test", 1, reviewAnswer(30))
		time.Sleep(29 * time.Second) // virtual clock
		resp, hit := c.Get("p", "example.test", 1, 456)
		if !hit {
			t.Log("not reused, no stale TTL served")
			return
		}
		if len(resp) < 10 {
			t.Fatal("short response")
		}
		ttl := binary.BigEndian.Uint32(resp[len(resp)-10:])
		if ttl > 1 {
			t.Errorf("TTL=%d after 29s, want at most 1", ttl)
		}
	})
}

type reviewHTMLTransport struct{}

func (reviewHTMLTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       io.NopCloser(strings.NewReader("<html>maintenance</html>")),
	}, nil
}

func TestReviewDoHResponseType(t *testing.T) {
	client := &http.Client{Transport: reviewHTMLTransport{}}
	q := buildTestDNSQuery(123, "example.test", 1)
	b, err := QueryDNSOverDoH(context.Background(), client, "https://resolver.test/dns-query", q, time.Second)
	if err == nil {
		t.Errorf("200 text/html was accepted as a %d-byte DNS reply", len(b))
	}
}

type reviewCustomTransport struct {
	fn func(*http.Request) (*http.Response, error)
}

func (r reviewCustomTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return r.fn(req)
}

func TestDoHValidationEdgeCases(t *testing.T) {
	q := buildTestDNSQuery(123, "example.test", 1)

	// 1. Oversized 65536-byte body must be rejected (prevents uint16 TCP length overflow).
	oversizedClient := &http.Client{Transport: reviewCustomTransport{fn: func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
			Body:       io.NopCloser(bytes.NewReader(make([]byte, 65536))),
		}, nil
	}}}
	if _, err := QueryDNSOverDoH(context.Background(), oversizedClient, "https://resolver.test/dns-query", q, time.Second); err == nil {
		t.Error("oversized 65536-byte DoH response was accepted")
	}

	// 2. Question mismatch must be rejected.
	wrongQ := buildTestDNSQuery(123, "other.test", 1)
	wrongQ[2], wrongQ[3] = 0x81, 0x80
	mismatchClient := &http.Client{Transport: reviewCustomTransport{fn: func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
			Body:       io.NopCloser(bytes.NewReader(wrongQ)),
		}, nil
	}}}
	if _, err := QueryDNSOverDoH(context.Background(), mismatchClient, "https://resolver.test/dns-query", q, time.Second); err == nil {
		t.Error("mismatched DoH question was accepted")
	}

	// 3. HTTP Age header reduces cached TTL (RFC 8484 §5.1).
	ans30 := reviewAnswer(30)
	ageClient := &http.Client{Transport: reviewCustomTransport{fn: func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Header: http.Header{
				"Content-Type": []string{"application/dns-message"},
				"Age":          []string{"25"},
			},
			Body: io.NopCloser(bytes.NewReader(ans30)),
		}, nil
	}}}
	resp, age, err := QueryDNSOverDoHWithMeta(context.Background(), ageClient, "https://resolver.test/dns-query", q, time.Second)
	if err != nil {
		t.Fatalf("unexpected DoH error: %v", err)
	}
	if age != 25*time.Second {
		t.Fatalf("age=%v, want 25s", age)
	}
	c := NewDNSCache()
	c.PutWithMeta(c.Generation(), "p", "example.test", 1, resp, age)
	got, hit := c.Get("p", "example.test", 1, 789)
	if !hit {
		t.Fatal("expected cache hit with remaining 5s TTL")
	}
	ttl := binary.BigEndian.Uint32(got[len(got)-10:])
	if ttl > 5 {
		t.Errorf("expected Age-adjusted TTL <= 5, got %d", ttl)
	}
}

func TestDNSCacheNegativeSOAAndGenerationIsolation(t *testing.T) {
	c := NewDNSCache()

	// NXDOMAIN without SOA must not be cached.
	nxNoSOA := buildTestDNSQuery(1, "missing.test", 1)
	nxNoSOA[2], nxNoSOA[3] = 0x81, 0x83 // QR=1, RCODE=NXDOMAIN
	c.Put("p", "missing.test", 1, nxNoSOA)
	if _, hit := c.Get("p", "missing.test", 1, 2); hit {
		t.Error("NXDOMAIN without SOA should not be cached")
	}

	// NXDOMAIN with SOA (RR TTL=60, SOA MINIMUM=10) -> cached with 10s TTL.
	nxWithSOA := append([]byte(nil), nxNoSOA...)
	binary.BigEndian.PutUint16(nxWithSOA[8:10], 1) // NSCOUNT=1
	var soaRData []byte
	soaRData = append(soaRData, 2, 'n', 's', 0) // MNAME
	soaRData = append(soaRData, 4, 'h', 'o', 's', 't', 0) // RNAME
	soaRData = binary.BigEndian.AppendUint32(soaRData, 1)  // serial
	soaRData = binary.BigEndian.AppendUint32(soaRData, 60) // refresh
	soaRData = binary.BigEndian.AppendUint32(soaRData, 60) // retry
	soaRData = binary.BigEndian.AppendUint32(soaRData, 60) // expire
	soaRData = binary.BigEndian.AppendUint32(soaRData, 10) // minimum = 10s
	nxWithSOA = append(nxWithSOA, 0xc0, 12, 0, 6, 0, 1) // SOA IN
	nxWithSOA = binary.BigEndian.AppendUint32(nxWithSOA, 60) // RR TTL = 60s
	nxWithSOA = binary.BigEndian.AppendUint16(nxWithSOA, uint16(len(soaRData)))
	nxWithSOA = append(nxWithSOA, soaRData...)
	c.Put("p", "missing.test", 1, nxWithSOA)
	if _, hit := c.Get("p", "missing.test", 1, 3); !hit {
		t.Error("expected NXDOMAIN with valid SOA to be cached")
	}

	// Generation isolation: stale in-flight Put after Clear must be ignored.
	oldGen := c.Generation()
	c.Clear()
	c.PutWithMeta(oldGen, "p", "example.test", 1, reviewAnswer(30), 0)
	if _, hit := c.Get("p", "example.test", 1, 9); hit {
		t.Error("stale pre-Clear DNS response polluted post-Clear cache")
	}
}

func TestDoHFirstResponseAppliesHTTPCAgeAndClassIsolation(t *testing.T) {
	q := buildTestDNSQuery(201, "example.test", 1)

	// 1. Direct QueryDNSOverDoH must decrement TTL by Age on the first response (including Age > TTL clamp to 0 and huge Age).
	for _, tc := range []struct {
		name    string
		ageHdr  string
		wantTTL uint32
	}{
		{name: "age_29_on_ttl_30", ageHdr: "29", wantTTL: 1},
		{name: "age_exceeds_ttl_clamps_zero", ageHdr: "45", wantTTL: 0},
		{name: "huge_age_overflow_clamps_zero", ageHdr: "999999999999999999999999", wantTTL: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: reviewCustomTransport{fn: func(req *http.Request) (*http.Response, error) {
				reqBody, _ := io.ReadAll(req.Body)
				ans := reviewAnswer(30)
				copy(ans[:2], reqBody[:2])
				return &http.Response{
					StatusCode: 200,
					Header: http.Header{
						"Content-Type": {"application/dns-message"},
						"Age":          {tc.ageHdr},
					},
					Body: io.NopCloser(bytes.NewReader(ans)),
				}, nil
			}}}
			resp, err := QueryDNSOverDoH(context.Background(), client, "https://resolver.test/dns-query", q, time.Second)
			if err != nil {
				t.Fatalf("QueryDNSOverDoH failed: %v", err)
			}
			gotTTL := binary.BigEndian.Uint32(resp[len(resp)-10:])
			if gotTTL != tc.wantTTL {
				t.Fatalf("TTL=%d, want %d (Age=%s)", gotTTL, tc.wantTTL, tc.ageHdr)
			}
		})
	}

	// 2. DNSCache.GetForQuery must isolate non-IN classes (e.g. CH=3) and QDCount != 1 from IN cache.
	c := NewDNSCache()
	c.Put("p", "example.test", 1, reviewAnswer(30))
	if _, hit := c.GetForQuery("p", DNSQueryMeta{TxID: 1, QName: "example.test", QType: 1, QClass: 3, QDCount: 1}); hit {
		t.Fatal("CH-class query unexpectedly hit IN-class DNS cache")
	}
	if _, hit := c.GetForQuery("p", DNSQueryMeta{TxID: 2, QName: "example.test", QType: 1, QClass: 1, QDCount: 2}); hit {
		t.Fatal("multi-question query unexpectedly hit single-question DNS cache")
	}
	if _, hit := c.GetForQuery("p", DNSQueryMeta{TxID: 3, QName: "example.test", QType: 1, QClass: 1, QDCount: 1}); !hit {
		t.Fatal("valid single-question IN-class query missed cache")
	}
}
