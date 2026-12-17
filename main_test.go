package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDemo(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := run(context.Background(), []string{"demo", "--json"}, &out, &stderr); code != 1 {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	var r Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if !r.Complete || !r.Demo || len(r.Findings) != 5 {
		t.Fatalf("unexpected report: %+v", r)
	}
	for i, want := range []struct{ kind, status string }{
		{"asset", "changed"}, {"asset", "missing"}, {"comment", "missing"}, {"pr-comment", "missing"}, {"ref", "missing"},
	} {
		if got := r.Findings[i]; got.Kind != want.kind || got.Status != want.status {
			t.Errorf("finding %d: %+v", i, got)
		}
	}
}

type remoteWithRefs struct {
	*remote
	gitRefs map[string]string
}

func (r remoteWithRefs) refs(context.Context) (map[string]string, error) { return r.gitRefs, nil }

func TestComparisonWithHTTP(t *testing.T) {
	source, _ := demoRepos()
	source.pullList = nil
	var failComments atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fake-test-token" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		page := r.URL.Query().Get("page")
		switch {
		case r.URL.Path == "/forge/api/v1/repos/test/atlas/issues" && page == "1":
			if r.URL.Query().Get("state") != "all" || r.URL.Query().Get("type") != "issues" {
				t.Error("issue filters missing")
			}
			fmt.Fprint(w, `[{"number":1,"title":"Other","state":"closed"}]`)
		case r.URL.Path == "/forge/api/v1/repos/test/atlas/issues" && page == "2":
			fmt.Fprint(w, `[{"number":2,"title":"Document installation","body":"Add Linux steps.","state":"open"}]`)
		case strings.HasSuffix(r.URL.Path, "/issues/2/comments") && failComments.Load():
			w.WriteHeader(http.StatusServiceUnavailable)
		case strings.HasSuffix(r.URL.Path, "/issues/2/comments") && page == "":
			fmt.Fprint(w, `[{"id":201,"body":"Linux steps added."}]`)
		case strings.HasSuffix(r.URL.Path, "/releases") && page == "1":
			fmt.Fprint(w, `[{"id":10,"tag_name":"v1.0.0"}]`)
		case strings.HasSuffix(r.URL.Path, "/releases/10/assets") && page == "":
			fmt.Fprintf(w, `[{"id":10,"name":"atlas-linux.zip","size":3,"browser_download_url":"http://%s/files/atlas.zip"}]`, r.Host)
		case r.URL.Path == "/files/atlas.zip":
			fmt.Fprint(w, "abd")
		default:
			fmt.Fprint(w, `[]`)
		}
	}))
	defer server.Close()
	live, err := newRemote(server.URL+"/forge/test/atlas.git", false, "fake-test-token")
	if err != nil {
		t.Fatal(err)
	}
	target := remoteWithRefs{live, source.gitRefs}
	report := audit(context.Background(), source, target, auditOptions{HashAssets: true})
	if !report.Complete || len(report.Findings) != 3 || report.Findings[0].Status != "changed" || report.Findings[2].Kind != "comment" {
		t.Fatalf("unexpected HTTP comparison: %+v", report)
	}
	failComments.Store(true)
	report = audit(context.Background(), source, target, auditOptions{HashAssets: true})
	if report.Complete || len(report.Findings) != 3 || report.Findings[2].Status != "unverified" || !strings.Contains(report.Findings[2].Detail, "503") {
		t.Fatalf("partial HTTP comparison: %+v", report)
	}
}

func TestGitHubIssueList(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/test/atlas/issues" || r.URL.Query().Get("per_page") != "50" {
			t.Errorf("unexpected URL: %s", r.URL)
		}
		if r.URL.Query().Get("page") == "1" {
			fmt.Fprint(w, `[{"number":1,"state":"closed"},{"number":2,"pull_request":{"url":"https://example.org/pulls/2"}}]`)
			return
		}
		fmt.Fprint(w, `[]`)
	}))
	defer server.Close()
	source, err := newRemote("https://github.com/test/atlas", true, "")
	if err != nil {
		t.Fatal(err)
	}
	source.api = server.URL + "/repos/test/atlas"
	issues, err := source.issues(context.Background())
	if err != nil || len(issues) != 1 || issues[0].Number != 1 {
		t.Fatalf("issues %v, error %v", issues, err)
	}
}

func TestGitHubRepeatedIssueAcrossPages(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/test/atlas/issues" {
			fmt.Fprint(w, `[]`)
			return
		}
		switch r.URL.Query().Get("page") {
		case "1":
			w.Header().Set("Link", `</repos/test/atlas/issues?page=2>; rel="next"`)
			fmt.Fprint(w, `[{"id":101,"number":1,"title":"Install"},{"id":102,"number":2,"title":"Build"}]`)
		case "2":
			fmt.Fprint(w, `[{"id":102,"number":2,"title":"Build"}]`)
		default:
			t.Errorf("unexpected page: %s", r.URL)
			fmt.Fprint(w, `[]`)
		}
	}))
	defer server.Close()

	source, err := newRemote("https://github.com/test/atlas", true, "")
	if err != nil {
		t.Fatal(err)
	}
	source.api = server.URL + "/repos/test/atlas"
	report := audit(context.Background(), remoteWithRefs{source, nil}, demoRepo{}, auditOptions{})
	issues := report.Coverage["issue"]
	if report.Complete || issues.Unverified != 1 || issues.Missing != 0 {
		t.Fatalf("expected incomplete issue inventory without missing issues: %+v", report)
	}
	for _, finding := range report.Findings {
		if finding.Kind == "issue" && finding.Status == "unverified" && strings.Contains(finding.Detail, "page 2: missing or repeated item ID") {
			return
		}
	}
	t.Fatalf("expected repeated ID on page 2: %+v", report.Findings)
}
