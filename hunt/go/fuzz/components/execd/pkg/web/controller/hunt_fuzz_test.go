package controller

// Hunt-only fuzz target: execd's Range parser against net/http's.

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func FuzzParseRangeVsNetHTTP(f *testing.F) {
	f.Add("bytes=0-0", int64(10))
	f.Add("bytes=-5", int64(3))
	f.Add("bytes=5-", int64(5))
	f.Add("bytes= 1 - 2 ,", int64(10))
	f.Add("bytes=9223372036854775806-", int64(10))
	f.Fuzz(func(t *testing.T, header string, size int64) {
		if size < 0 || size > 4096 {
			return
		}
		ranges, err := ParseRange(header, size)
		for _, r := range ranges {
			if r.start < 0 || r.length <= 0 || r.start+r.length > size {
				t.Fatalf("ParseRange(%q,%d) produced out-of-bounds range %+v", header, size, r)
			}
		}
		if err != nil || len(ranges) != 1 {
			return
		}
		content := bytes.Repeat([]byte("0123456789"), int(size/10)+1)[:size]
		req := httptest.NewRequest("GET", "/x", nil)
		req.Header.Set("Range", header)
		rec := httptest.NewRecorder()
		http.ServeContent(rec, req, "x", time.Time{}, bytes.NewReader(content))
		if rec.Code != http.StatusPartialContent {
			// execd is more lenient than net/http (e.g. any unicode space);
			// only byte disagreements on ranges both accept are reported.
			return
		}
		if rec.Header().Get("Content-Range") == "" {
			return // net/http answered multipart for a header execd collapsed
		}
		want := rec.Body.Bytes()
		got := content[ranges[0].start : ranges[0].start+ranges[0].length]
		if !bytes.Equal(got, want) {
			t.Fatalf("ParseRange(%q,%d)=%+v (%q) net/http=%q cr=%s", header, size, ranges, got, want,
				rec.Header().Get("Content-Range")+" "+strconv.Itoa(rec.Code))
		}
	})
}
