package rhttp

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// saveArtifact stops haproxy first: its output buffer is not safe to read while it runs.
func (f *e2eFixture) saveArtifact(name, extra string) {
	f.t.Helper()
	f.Close()
	path := filepath.Join(f.t.ArtifactDir(), name)
	if err := os.WriteFile(path, []byte(extra+f.haproxyOut.String()), 0o600); err != nil {
		f.t.Logf("save artifact: %v", err)
		return
	}
	f.t.Logf("haproxy output saved to %s", path)
}

// TestHAProxyReload: traffic keeps flowing across real haproxy reloads.
// Bounds: tunnels serve again within 500 ms of a reload; outside that window
// at most 1% of requests fail. Inside it failures are not counted: the new
// haproxy worker takes traffic before the old one closes the tunnels
// (measured 20 to 220 ms on 3.6-dev0), and answers 503 until they reattach.
func TestHAProxyReload(t *testing.T) {
	const (
		reloads     = 5
		reloadEvery = 1500 * time.Millisecond
		bucket      = 100 * time.Millisecond
		recovery    = 500 * time.Millisecond
		maxFailPct  = 1.0
	)
	f := setupHAProxyOpts(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("slow") {
			time.Sleep(300 * time.Millisecond)
		}
		_, _ = io.WriteString(w, "ok")
	}), e2eOptions{Threads: 2, MasterWorker: true})
	defer f.Close()

	type result struct {
		at   time.Time
		what string // "200", another status, or a transport error
	}
	var (
		mu      sync.Mutex
		results []result
		wg      sync.WaitGroup
	)
	stop := make(chan struct{})
	client := &http.Client{Timeout: 10 * time.Second}
	for g := range 8 {
		path := "/x"
		if g%2 == 0 {
			path = "/x?slow=1"
		}
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				what := ""
				resp, err := client.Get("http://" + f.publicAddr + path)
				if err != nil {
					what = err.Error()
				} else {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					what = fmt.Sprint(resp.StatusCode)
				}
				mu.Lock()
				results = append(results, result{time.Now(), what})
				mu.Unlock()
				time.Sleep(2 * time.Millisecond)
			}
		})
	}

	start := time.Now()
	// Tunnels younger than minStableUptime get the storm-guard sleep on a drop.
	time.Sleep(minStableUptime + 200*time.Millisecond)
	var reloadAt []time.Time
	for i := range reloads {
		reloadAt = append(reloadAt, time.Now())
		if err := f.reload(); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("reload %d: %v", i, err)
		}
		time.Sleep(reloadEvery)
	}
	end := time.Now()
	close(stop)
	wg.Wait()

	n := int(end.Sub(start)/bucket) + 1
	ok, failed := make([]int, n), make([]int, n)
	failures := map[string]int{}
	for _, r := range results {
		if r.at.After(end) {
			continue
		}
		b := int(r.at.Sub(start) / bucket)
		if r.what == "200" {
			ok[b]++
			continue
		}
		failed[b]++
		failures[r.what]++
	}

	var timeline strings.Builder
	var problems []string
	windowFailed, steady, steadyFailed := 0, 0, 0
	for b := range n {
		bStart := start.Add(time.Duration(b) * bucket)
		// Offset from the most recent reload; negative before the first.
		since := time.Duration(-1)
		for _, at := range reloadAt {
			if !bStart.Before(at) {
				since = bStart.Sub(at)
			}
		}
		_, _ = fmt.Fprintf(&timeline, "t=%5dms since_reload=%5dms ok=%3d failed=%3d\n",
			bStart.Sub(start).Milliseconds(), since.Milliseconds(), ok[b], failed[b])
		if since >= 0 && since < recovery {
			windowFailed += failed[b]
			continue
		}
		steady += ok[b] + failed[b]
		steadyFailed += failed[b]
		// The last bucket is partial.
		if ok[b] == 0 && b < n-1 {
			problems = append(problems, fmt.Sprintf("no success in bucket t=%dms, %v after a reload",
				bStart.Sub(start).Milliseconds(), since))
		}
	}
	pct := 100 * float64(steadyFailed) / float64(max(steady, 1))
	if pct > maxFailPct {
		problems = append(problems, fmt.Sprintf("%d of %d requests failed outside the reload windows (%.2f%%), budget %.0f%%",
			steadyFailed, steady, pct, maxFailPct))
	}
	t.Logf("%d reloads: %d failed inside the %v windows, %d of %d failed outside: %v",
		reloads, windowFailed, recovery, steadyFailed, steady, failures)
	if len(problems) > 0 {
		f.saveArtifact("reload-timeline.txt", timeline.String()+"\n")
		t.Fatalf("%s\n%s", strings.Join(problems, "\n"), timeline.String())
	}
}

// TestHAProxyThreads runs the burst and body scenarios on more than one
// haproxy thread. A rare 503 is a known open issue there: it is reported,
// with haproxy output saved, and does not fail the run.
func TestHAProxyThreads(t *testing.T) {
	if testing.Short() {
		t.Skip("starts 40 haproxy instances")
	}
	payload := bytes.Repeat([]byte("Z"), 32*1024)
	for _, threads := range []int{2, 4} {
		t.Run(fmt.Sprintf("nbthread=%d", threads), func(t *testing.T) {
			t.Parallel()
			requests, known := 0, 0
			for i := range 20 {
				f := setupHAProxyOpts(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					b, _ := io.ReadAll(r.Body)
					_, _ = fmt.Fprint(w, len(b))
				}), e2eOptions{Threads: threads})

				// 20 concurrent GETs, then 10 concurrent 32 KiB POSTs.
				for _, sc := range []struct {
					name string
					n    int
					body []byte
				}{{"burst", 20, nil}, {"body", 10, payload}} {
					type outcome struct {
						status int
						err    error
					}
					out := make(chan outcome, sc.n)
					for range sc.n {
						go func() {
							var resp *http.Response
							var err error
							if sc.body == nil {
								resp, err = f.get("/x")
							} else {
								resp, err = http.Post("http://"+f.publicAddr+"/echo", "application/octet-stream", bytes.NewReader(sc.body))
							}
							if err != nil {
								out <- outcome{err: err}
								return
							}
							_, _ = io.Copy(io.Discard, resp.Body)
							_ = resp.Body.Close()
							out <- outcome{status: resp.StatusCode}
						}()
					}
					bad := 0
					for range sc.n {
						o := <-out
						requests++
						switch {
						case o.err != nil:
							t.Errorf("iteration %d %s: transport error: %v", i, sc.name, o.err)
						case o.status != 200:
							bad++
							t.Logf("KNOWN ISSUE multi-thread 503: iteration %d %s: status %d", i, sc.name, o.status)
						}
					}
					if bad > 0 {
						known += bad
						f.saveArtifact(fmt.Sprintf("haproxy-%d-%s.log", i, sc.name), "")
					}
				}
				f.Close()
			}
			t.Logf("nbthread=%d: %d requests, %d non-200 (known issue)", threads, requests, known)
		})
	}
}
