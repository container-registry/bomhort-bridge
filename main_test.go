package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

const (
	testRepo           = "demo-2/nginx"
	testArtifactDigest = "sha256:aaaa1111"
	testSBOMDigest     = "sha256:bbbb2222"
	testLayerDigest    = "sha256:cccc3333"
	testSBOMContent    = `{"spdxVersion":"SPDX-2.3","name":"test-sbom","creationInfo":{"created":"2026-07-08T14:00:00Z"},"documentNamespace":"http://trivy.dev/x-1111","packages":[{"name":"pkg-a","annotations":[{"annotationDate":"2026-07-08T14:00:00Z","comment":"layer-diff-id: sha256:dd"}]}]}`
)

// fakeHarbor serves the registry endpoints the bridge hits, requiring the
// bearer-token flow (401 challenge -> /service/token -> retry with bearer).
func fakeHarbor(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server

	mux.HandleFunc("/service/token", func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "robot$bridge" || pass != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if scope := r.URL.Query().Get("scope"); scope != "repository:"+testRepo+":pull" {
			t.Errorf("unexpected token scope %q", scope)
		}
		json.NewEncoder(w).Encode(map[string]string{"token": "test-bearer-token"})
	})

	requireBearer := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer test-bearer-token" {
			w.Header().Set("Www-Authenticate",
				fmt.Sprintf(`Bearer realm=%q,service="harbor-registry"`, srv.URL+"/service/token"))
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}

	mux.HandleFunc("/v2/"+testRepo+"/manifests/"+testSBOMDigest, func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.manifest.v1+json",
			"layers": []map[string]any{
				{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": testLayerDigest},
			},
		})
	})

	mux.HandleFunc("/v2/"+testRepo+"/blobs/"+testLayerDigest, func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		w.Write([]byte(testSBOMContent))
	})

	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func webhookBody(eventType string, sbomOverview map[string]any) []byte {
	payload := map[string]any{
		"type": eventType,
		"event_data": map[string]any{
			"resources": []map[string]any{
				{"digest": testArtifactDigest, "tag": "latest", "sbom_overview": sbomOverview},
			},
			"repository": map[string]any{"repo_full_name": testRepo},
		},
	}
	b, _ := json.Marshal(payload)
	return b
}

func newTestBridge(t *testing.T, harborURL, sbomDir string) *bridge {
	t.Helper()
	return &bridge{
		cfg: &config{
			harborURL:   harborURL,
			username:    "robot$bridge",
			password:    "secret",
			sbomDir:     sbomDir,
			webhookAuth: "topsecret",
		},
		client: newHTTPClient(false),
	}
}

func TestWebhookDropsSBOM(t *testing.T) {
	harbor := fakeHarbor(t)
	sbomDir := t.TempDir()
	b := newTestBridge(t, harbor.URL, sbomDir)

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(
		webhookBody("SCANNING_COMPLETED", map[string]any{
			"sbom_repository": testRepo,
			"sbom_digest":     testSBOMDigest,
		})))
	req.Header.Set("Authorization", "topsecret")
	rec := httptest.NewRecorder()
	b.handleWebhook(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	wantFile := filepath.Join(sbomDir, "demo-2__nginx@sha256-aaaa1111.spdx.json")
	got, err := os.ReadFile(wantFile)
	if err != nil {
		t.Fatalf("expected SBOM file: %v", err)
	}
	if string(got) != testSBOMContent {
		t.Errorf("SBOM content = %q, want %q", got, testSBOMContent)
	}

	// No leftover "_"-prefixed temp files that the watcher would skip forever.
	entries, _ := os.ReadDir(sbomDir)
	if len(entries) != 1 {
		t.Errorf("expected exactly 1 file in sbomDir, got %d", len(entries))
	}
}

func TestWebhookIgnoresVulnScanEvents(t *testing.T) {
	sbomDir := t.TempDir()
	b := newTestBridge(t, "http://harbor.invalid", sbomDir)

	// SCANNING_COMPLETED for a vulnerability scan: no sbom_overview.
	req := httptest.NewRequest(http.MethodPost, "/webhook",
		bytes.NewReader(webhookBody("SCANNING_COMPLETED", nil)))
	req.Header.Set("Authorization", "topsecret")
	rec := httptest.NewRecorder()
	b.handleWebhook(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	entries, _ := os.ReadDir(sbomDir)
	if len(entries) != 0 {
		t.Errorf("expected no files, got %d", len(entries))
	}
}

func TestWebhookIgnoresOtherEventTypes(t *testing.T) {
	b := newTestBridge(t, "http://harbor.invalid", t.TempDir())

	req := httptest.NewRequest(http.MethodPost, "/webhook",
		bytes.NewReader(webhookBody("PUSH_ARTIFACT", nil)))
	req.Header.Set("Authorization", "topsecret")
	rec := httptest.NewRecorder()
	b.handleWebhook(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestWebhookRejectsBadAuth(t *testing.T) {
	b := newTestBridge(t, "http://harbor.invalid", t.TempDir())

	req := httptest.NewRequest(http.MethodPost, "/webhook",
		bytes.NewReader(webhookBody("SCANNING_COMPLETED", nil)))
	req.Header.Set("Authorization", "wrong")
	rec := httptest.NewRecorder()
	b.handleWebhook(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestRescanUnchangedSkipsWrite(t *testing.T) {
	harbor := fakeHarbor(t)
	sbomDir := t.TempDir()
	b := newTestBridge(t, harbor.URL, sbomDir)

	// A previous drop of the same artifact: same SBOM apart from the scan
	// metadata Trivy regenerates every run (document- and annotation-level).
	previous := `{"spdxVersion":"SPDX-2.3","name":"test-sbom","creationInfo":{"created":"2026-07-01T09:30:00Z"},"documentNamespace":"http://trivy.dev/x-9999","packages":[{"name":"pkg-a","annotations":[{"annotationDate":"2026-07-01T09:30:00Z","comment":"layer-diff-id: sha256:dd"}]}]}`
	wantFile := filepath.Join(sbomDir, "demo-2__nginx@sha256-aaaa1111.spdx.json")
	if err := os.WriteFile(wantFile, []byte(previous), 0o644); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(
		webhookBody("SCANNING_COMPLETED", map[string]any{
			"sbom_repository": testRepo,
			"sbom_digest":     testSBOMDigest,
		})))
	req.Header.Set("Authorization", "topsecret")
	rec := httptest.NewRecorder()
	b.handleWebhook(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	got, err := os.ReadFile(wantFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != previous {
		t.Errorf("file was rewritten; content = %q, want untouched %q", got, previous)
	}
}

func TestRescanChangedContentOverwrites(t *testing.T) {
	harbor := fakeHarbor(t)
	sbomDir := t.TempDir()
	b := newTestBridge(t, harbor.URL, sbomDir)

	// A previous drop with genuinely different content (different package set).
	previous := `{"spdxVersion":"SPDX-2.3","name":"test-sbom","creationInfo":{"created":"2026-07-01T09:30:00Z"},"documentNamespace":"http://trivy.dev/x-9999","packages":[{"name":"pkg-OLD","annotations":[{"annotationDate":"2026-07-01T09:30:00Z","comment":"layer-diff-id: sha256:dd"}]}]}`
	wantFile := filepath.Join(sbomDir, "demo-2__nginx@sha256-aaaa1111.spdx.json")
	if err := os.WriteFile(wantFile, []byte(previous), 0o644); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(
		webhookBody("SCANNING_COMPLETED", map[string]any{
			"sbom_repository": testRepo,
			"sbom_digest":     testSBOMDigest,
		})))
	req.Header.Set("Authorization", "topsecret")
	rec := httptest.NewRecorder()
	b.handleWebhook(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	got, err := os.ReadFile(wantFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != testSBOMContent {
		t.Errorf("file content = %q, want overwritten with %q", got, testSBOMContent)
	}
}

func TestSBOMFileName(t *testing.T) {
	got := sbomFileName("demo-2/team/app", "sha256:ff00")
	want := "demo-2__team__app@sha256-ff00.spdx.json"
	if got != want {
		t.Errorf("sbomFileName = %q, want %q", got, want)
	}
}
