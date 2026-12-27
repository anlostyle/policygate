package devices

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func sampleImages() map[string][]byte {
	return map[string][]byte{
		"png":  minimalPNG(),
		"webp": []byte("RIFF\x24\x00\x00\x00WEBPVP8 \x18\x00\x00\x00"),
		"jpg":  []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F'},
		"gif":  []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00"),
		"ico":  []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10, 0x00, 0x00},
		"svg":  []byte(`<?xml version="1.0" encoding="UTF-8"?><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#2563eb"/></svg>`),
	}
}

func TestCustomImportIPPolicy(t *testing.T) {
	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"192.168.1.20",
		"172.28.0.5",
		"192.168.1.1",
		"100.64.0.12",
		"fd00::1",
		"2606:4700:4700::1111",
	}
	for _, raw := range allowed {
		if !isAllowedCustomImportIP(netip.MustParseAddr(raw)) {
			t.Fatalf("expected %s to be allowed for custom icon import", raw)
		}
	}
	blocked := []string{
		"127.0.0.1",
		"127.0.1.1",
		"::1",
		"0.0.0.0",
		"::",
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"224.0.0.1",
		"255.255.255.255",
		"ff02::1",
	}
	for _, raw := range blocked {
		if isAllowedCustomImportIP(netip.MustParseAddr(raw)) {
			t.Fatalf("expected %s to be blocked for custom icon import", raw)
		}
	}
}

func TestCustomIconMagicDetectionAndSVGSafety(t *testing.T) {
	for ext, data := range sampleImages() {
		got, err := detectAndValidateCustomIcon(data)
		if err != nil || got != ext {
			t.Fatalf("detect(%s) = (%q, %v), want (%q, nil)", ext, got, err, ext)
		}
	}
	// BOM + whitespace before <svg> should still pass.
	bomSVG := append([]byte{0xEF, 0xBB, 0xBF}, []byte("  \n<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\"/></svg>")...)
	if got, err := detectAndValidateCustomIcon(bomSVG); err != nil || got != "svg" {
		t.Fatalf("bom svg = (%q, %v)", got, err)
	}

	// Malicious SVGs must be rejected.
	maliciousSVGs := []string{
		`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`,
		`<svg xmlns="http://www.w3.org/2000/svg"><FOREIGNOBJECT><body>hi</body></FOREIGNOBJECT></svg>`,
		`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><circle r="5"/></svg>`,
		`<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"><rect width="10" height="10"/></a></svg>`,
		`<svg xmlns="http://www.w3.org/2000/svg"><rect onClick = "evil()"/></svg>`,
		`<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg>&xxe;</svg>`,
	}
	for _, payload := range maliciousSVGs {
		if got, err := detectAndValidateCustomIcon([]byte(payload)); err == nil {
			t.Fatalf("malicious SVG unexpectedly accepted as %q: %s", got, payload)
		}
	}

	// Non-image HTML or oversized buffer must be rejected.
	if _, err := detectAndValidateCustomIcon([]byte("<html><body>hello</body></html>")); err == nil {
		t.Fatal("html unexpectedly accepted")
	}
	oversized := append(append([]byte(nil), pngMagic...), bytes.Repeat([]byte("A"), maxCustomIconBytes)...)
	if _, err := detectAndValidateCustomIcon(oversized); err != errCustomIconTooLarge {
		t.Fatalf("oversized err = %v, want errCustomIconTooLarge", err)
	}
}

func TestCustomIconImportUploadServeAndSecurity(t *testing.T) {
	imgs := sampleImages()

	// Upstream server simulating remote/LAN image hosts.
	var upURL string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/favicon.ico":
			// Misleading .ico URL and text/plain header, actually PNG magic bytes!
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(imgs["png"])
		case "/logo.svg":
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = w.Write(imgs["svg"])
		case "/xss.svg":
			_, _ = w.Write([]byte(`<svg onload="alert(1)"></svg>`))
		case "/huge.png":
			_, _ = w.Write(append(append([]byte(nil), pngMagic...), bytes.Repeat([]byte("Z"), maxCustomIconBytes+16)...))
		case "/redir-ok":
			http.Redirect(w, r, upURL+"/logo.svg", http.StatusFound)
		case "/redir-loopback":
			http.Redirect(w, r, "http://127.0.0.1:1/secret.png", http.StatusFound)
		case "/redir-meta":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/redir-chain-1":
			http.Redirect(w, r, upURL+"/redir-chain-2", http.StatusFound)
		case "/redir-chain-2":
			http.Redirect(w, r, upURL+"/redir-chain-3", http.StatusFound)
		case "/redir-chain-3":
			http.Redirect(w, r, upURL+"/logo.svg", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	upURL = upstream.URL

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state := &api.State{PolicyStore: st, Config: config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir}}
	reg := New(state)

	mux := http.NewServeMux()
	reg.RegisterIcons(mux)

	// 1. Default real client strictly blocks loopback (127.0.0.1) and cloud metadata (169.254.169.254) as well as invalid schemes/userinfo.
	for _, badURL := range []string{
		upstream.URL + "/favicon.ico", // 127.0.0.1 loopback must be blocked by default dialer!
		"http://127.0.0.1:8088/favicon.ico",
		"http://169.254.169.254/latest/meta-data/",
		"file:///etc/passwd",
		"ftp://example.com/a.png",
		"https://user:pass@example.com/a.png",
		"https:///no-host.png",
	} {
		body, _ := json.Marshal(M{"url": badURL})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/devices/icons/import-url", bytes.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("blocked URL %q status = %d, want 400 (body=%s)", badURL, rec.Code, rec.Body.String())
		}
	}

	// 2. Swap in test client that allows upstream.URL while keeping redirect/SSRF checks to verify full import flow.
	testImportClient := upstream.Client()
	realCheck := newSafeCustomImportClient().CheckRedirect
	testImportClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := realCheck(req, via); err != nil {
			return err
		}
		if host := req.URL.Hostname(); host == "169.254.169.254" || (host == "127.0.0.1" && req.URL.Port() == "1") {
			return errCustomIconBlockedTarget
		}
		return nil
	}
	reg.IconCache().customImportClient = testImportClient

	// Import /favicon.ico (actually PNG bytes) -> saved as .png with 0700 dir & 0600 file.
	recPNG := httptest.NewRecorder()
	mux.ServeHTTP(recPNG, httptest.NewRequest("POST", "/api/devices/icons/import-url", strings.NewReader(`{"url":"`+upURL+`/favicon.ico"}`)))
	var pngRes M
	if recPNG.Code != http.StatusOK || json.Unmarshal(recPNG.Body.Bytes(), &pngRes) != nil {
		t.Fatalf("import png failed: %d %s", recPNG.Code, recPNG.Body.String())
	}
	pngURL := api.S(pngRes, "icon_url")
	if api.S(pngRes, "format") != "png" || !strings.HasPrefix(pngURL, "/api/devices/icon/custom/") || !strings.HasSuffix(pngURL, ".png") {
		t.Fatalf("unexpected png import response: %v", pngRes)
	}
	if _, ok := NormalizeSafeIconURL(pngURL); !ok {
		t.Fatalf("NormalizeSafeIconURL rejected valid custom URL %q", pngURL)
	}
	customDir := reg.IconCache().customDir()
	if di, err := os.Stat(customDir); err != nil || di.Mode().Perm() != 0700 {
		t.Fatalf("custom dir perm = %v err = %v", di, err)
	}
	if fi, err := os.Stat(filepath.Join(customDir, api.S(pngRes, "file"))); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("custom file perm = %v err = %v", fi, err)
	}

	// Valid redirect to SVG succeeds and serves with strict CSP sandbox header.
	recSVG := httptest.NewRecorder()
	mux.ServeHTTP(recSVG, httptest.NewRequest("POST", "/api/devices/icons/import-url", strings.NewReader(`{"url":"`+upURL+`/redir-ok"}`)))
	var svgRes M
	if recSVG.Code != http.StatusOK || json.Unmarshal(recSVG.Body.Bytes(), &svgRes) != nil {
		t.Fatalf("import svg failed: %d %s", recSVG.Code, recSVG.Body.String())
	}
	svgURL := api.S(svgRes, "icon_url")
	serveSVG := httptest.NewRecorder()
	mux.ServeHTTP(serveSVG, httptest.NewRequest("GET", svgURL, nil))
	if serveSVG.Code != http.StatusOK || serveSVG.Header().Get("Content-Type") != "image/svg+xml" ||
		serveSVG.Header().Get("X-Content-Type-Options") != "nosniff" ||
		serveSVG.Header().Get("Content-Security-Policy") != customIconSVGCSP {
		t.Fatalf("serve svg headers wrong: code=%d headers=%v", serveSVG.Code, serveSVG.Header())
	}

	// Malicious SVG, oversized PNG, redirect SSRF, and excessive redirects (>3) are rejected.
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/xss.svg", http.StatusBadRequest},
		{"/huge.png", http.StatusRequestEntityTooLarge},
		{"/redir-loopback", http.StatusBadRequest},
		{"/redir-meta", http.StatusBadRequest},
		{"/redir-chain-1", http.StatusBadRequest},
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/devices/icons/import-url", strings.NewReader(`{"url":"`+upURL+tc.path+`"}`)))
		if rec.Code != tc.want {
			t.Fatalf("import %s status = %d, want %d (body=%s)", tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}

	// 3. Multipart upload for WebP + content deduplication + oversized upload rejection.
	uploadFile := func(filename string, content []byte) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", filename)
		_, _ = fw.Write(content)
		_ = mw.Close()
		req := httptest.NewRequest("POST", "/api/devices/icons/upload", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	upWebp := uploadFile("custom.bin", imgs["webp"])
	var webpRes M
	if upWebp.Code != http.StatusOK || json.Unmarshal(upWebp.Body.Bytes(), &webpRes) != nil {
		t.Fatalf("upload webp failed: %d %s", upWebp.Code, upWebp.Body.String())
	}
	if api.S(webpRes, "format") != "webp" {
		t.Fatalf("expected webp format, got %v", webpRes)
	}
	// Duplicate upload produces identical SHA-256 icon_url.
	upWebpDup := uploadFile("another.webp", imgs["webp"])
	var webpRes2 M
	_ = json.Unmarshal(upWebpDup.Body.Bytes(), &webpRes2)
	if api.S(webpRes2, "icon_url") != api.S(webpRes, "icon_url") {
		t.Fatalf("content dedup failed: %v vs %v", webpRes, webpRes2)
	}
	// Serving WebP returns image/webp without SVG CSP.
	serveWebp := httptest.NewRecorder()
	mux.ServeHTTP(serveWebp, httptest.NewRequest("GET", api.S(webpRes, "icon_url"), nil))
	if serveWebp.Code != http.StatusOK || serveWebp.Header().Get("Content-Type") != "image/webp" || serveWebp.Header().Get("Content-Security-Policy") != "" {
		t.Fatalf("serve webp unexpected: code=%d headers=%v", serveWebp.Code, serveWebp.Header())
	}

	// Oversized multipart upload rejected with 413.
	upHuge := uploadFile("huge.png", append(append([]byte(nil), pngMagic...), bytes.Repeat([]byte("B"), maxCustomIconBytes+100)...))
	if upHuge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload status = %d, want 413", upHuge.Code)
	}

	// 4. List custom icons returns all 3 unique icons, and DELETE guards active overrides with 409.
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, httptest.NewRequest("GET", "/api/devices/icons/custom", nil))
	var listRes M
	if listRec.Code != http.StatusOK || json.Unmarshal(listRec.Body.Bytes(), &listRes) != nil {
		t.Fatalf("list custom icons failed: %d %s", listRec.Code, listRec.Body.String())
	}
	if api.Int(listRes["count"]) != 3 {
		t.Fatalf("expected 3 custom icons, got %v", listRes)
	}

	// Assign pngURL to a container -> DELETE must return 409 Conflict.
	if _, _, fail := reg.SetIconOverride("container", "", "nas-node", "sample-app", pngURL); fail != nil {
		t.Fatalf("set custom icon override failed: %v", fail)
	}
	delInUse := httptest.NewRecorder()
	mux.ServeHTTP(delInUse, httptest.NewRequest("DELETE", "/api/devices/icons/custom/"+api.S(pngRes, "file"), nil))
	if delInUse.Code != http.StatusConflict {
		t.Fatalf("deleting in-use icon status = %d, want 409", delInUse.Code)
	}
	// Unused icon can be deleted cleanly.
	delUnused := httptest.NewRecorder()
	mux.ServeHTTP(delUnused, httptest.NewRequest("DELETE", "/api/devices/icons/custom/"+api.S(webpRes, "file"), nil))
	if delUnused.Code != http.StatusOK {
		t.Fatalf("deleting unused icon status = %d, want 200", delUnused.Code)
	}

	// 5. Traversal / invalid filenames rejected with 400; symlink refused with 404.
	for _, bad := range []string{
		"/api/devices/icon/custom/not-a-hash.png",
		"/api/devices/icon/custom/0123456789abcdef0123456789abcdef.exe",
		"/api/devices/icon/custom/0123456789ABCDEF0123456789ABCDEF.png",
		"/api/devices/icon/custom/..%2Fsecret.png",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", bad, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad custom icon path %q status = %d, want 400", bad, rec.Code)
		}
	}
	linkName := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.png"
	_ = os.Symlink(filepath.Join(customDir, api.S(pngRes, "file")), filepath.Join(customDir, linkName))
	symRec := httptest.NewRecorder()
	mux.ServeHTTP(symRec, httptest.NewRequest("GET", "/api/devices/icon/custom/"+linkName, nil))
	if symRec.Code != http.StatusNotFound {
		t.Fatalf("symlink custom icon status = %d, want 404", symRec.Code)
	}

	// 6. Auth middleware protects import-url, upload, list, and custom icon serving.
	protected := (&auth.Auth{Config: config.Settings{AdminToken: "top-secret-token"}}).Middleware(mux)
	for _, tc := range []struct {
		method, path string
	}{
		{"POST", "/api/devices/icons/import-url"},
		{"POST", "/api/devices/icons/upload"},
		{"GET", "/api/devices/icons/custom"},
		{"GET", pngURL},
	} {
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s status = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
}
