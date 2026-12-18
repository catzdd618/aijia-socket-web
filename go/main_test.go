package main

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makePNG(t *testing.T, width, height int, fn func(x, y int) color.NRGBA) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.SetNRGBA(x, y, fn(x, y))
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func captchaImages(t *testing.T) (base, slider []byte) {
	base = makePNG(t, 200, 80, func(x, y int) color.NRGBA {
		if x >= 120 && x < 160 && y >= 20 && y < 60 {
			return color.NRGBA{10, 10, 10, 255}
		}
		return color.NRGBA{240, 240, 240, 255}
	})
	slider = makePNG(t, 50, 80, func(x, y int) color.NRGBA {
		if x >= 5 && x < 45 && y >= 20 && y < 60 {
			return color.NRGBA{200, 200, 200, 255}
		}
		return color.NRGBA{0, 0, 0, 0}
	})
	return base, slider
}

func TestAESVectors(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	pt, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, 16)
	block.Encrypt(ct, pt)
	if hex.EncodeToString(ct) != "69c4e0d86a7b0430d8cdb78070b4c55a" {
		t.Fatalf("FIPS-197 向量不符: %x", ct)
	}

	key2, _ := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	pt2, _ := hex.DecodeString("6bc1bee22e409f96e93d7e117393172a")
	ct2, err := aesECBEncrypt(key2, pt2)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(ct2[:16]) != "3ad77bb40d7a3660a89ecaf32466ef97" || len(ct2) != 32 {
		t.Fatalf("ECB 向量不符: %x", ct2)
	}

	nonce := []byte("0123456789abcdef")
	data := bytes.Repeat([]byte("hello aijia socket"), 5)
	enc, _ := aesCTRCrypt(key, nonce, data)
	dec, _ := aesCTRCrypt(key, nonce, enc)
	if !bytes.Equal(dec, data) {
		t.Fatal("CTR 往返失败")
	}
}

func TestPBKDF2Vector(t *testing.T) {
	// RFC 7914 已知向量: PBKDF2-HMAC-SHA256("password","salt",1,32)
	dk := pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32)
	want := "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
	if hex.EncodeToString(dk) != want {
		t.Fatalf("PBKDF2 向量不符: %x", dk)
	}
}

func TestSolveCaptchaX(t *testing.T) {
	base, slider := captchaImages(t)
	x, err := solveCaptchaX(
		base64.StdEncoding.EncodeToString(base),
		base64.StdEncoding.EncodeToString(slider))
	if err != nil {
		t.Fatal(err)
	}
	if x != 115 { // 120 - min_x(5)
		t.Fatalf("求解 x=%d, 期望 115", x)
	}
}

type fakeCall struct {
	method  string
	url     string
	headers map[string]string
	payload map[string]any
}

type fakeTransport struct {
	t       *testing.T
	calls   []fakeCall
	captcha map[string]any
}

func newFakeTransport(t *testing.T) *fakeTransport {
	base, slider := captchaImages(t)
	return &fakeTransport{t: t, captcha: map[string]any{
		"code": "1000000",
		"data": map[string]any{
			"secretKey":         "0123456789abcdef",
			"baseImageBase64":   base64.StdEncoding.EncodeToString(base),
			"sliderImageBase64": base64.StdEncoding.EncodeToString(slider),
		},
	}}
}

func (f *fakeTransport) do(method, url string, headers map[string]string, body []byte) (int, string, error) {
	var payload map[string]any
	if len(body) > 0 {
		_ = json.Unmarshal(body, &payload)
	}
	h := map[string]string{}
	for k, v := range headers {
		h[k] = v
	}
	f.calls = append(f.calls, fakeCall{method, url, h, payload})
	reply := func(v any) (int, string, error) {
		raw, _ := json.Marshal(v)
		return 200, string(raw), nil
	}
	switch {
	case strings.HasSuffix(url, "/captcha/get"):
		return reply(f.captcha)
	case strings.HasSuffix(url, "/captcha/check"):
		return reply(map[string]any{"code": "1000000", "data": "verify-token-x"})
	case strings.HasSuffix(url, "/oauth/msg/send/v2"):
		if headers["verifyToken"] != "verify-token-x" {
			f.t.Errorf("verifyToken 头不对: %v", headers)
		}
		return reply(map[string]any{"code": "1000000", "data": map[string]any{"isSend": 1}})
	case strings.HasSuffix(url, "/oauth/login/v3"):
		return reply(map[string]any{"code": "1000000", "data": map[string]any{
			"hjqInfo": map[string]any{"sessionId": "sess-123", "passId": "pass-9"}}})
	case strings.Contains(url, "loginByApp"):
		if headers["API_KEY"] != "sess-123:010108:15" {
			f.t.Errorf("loginByApp 头不对: %v", headers)
		}
		return reply(map[string]any{"resultCode": 0, "key": "api-key-abc"})
	case strings.HasSuffix(url, "/family/devices/list"):
		return reply(map[string]any{"resultCode": 0, "devices": []any{
			map[string]any{"id": "dev1", "desc": "客厅插座", "connected": true},
			map[string]any{"id": "cam1", "desc": "摄像头", "connected": true},
		}})
	case strings.Contains(url, "/family/devices/detail/get"):
		if strings.Contains(url, "deviceId=dev1") {
			return reply(map[string]any{"resultCode": 0, "device": map[string]any{
				"desc": "客厅插座", "deviceModel": "S30", "connected": true,
				"parameters": []any{
					map[string]any{"name": "outletStatus", "index": 0, "value": "1"},
					map[string]any{"name": "outletStatus", "index": 1, "value": "0"},
					map[string]any{"name": "power", "value": "12.5"},
					map[string]any{"name": "volts", "value": "220"},
					map[string]any{"name": "current", "value": "0.06"},
					map[string]any{"name": "powerConsumption", "value": "3.2"},
				}}})
		}
		return reply(map[string]any{"resultCode": 0, "device": map[string]any{
			"desc": "摄像头", "parameters": []any{}}})
	case strings.HasSuffix(url, "/parameters/control"):
		return reply(map[string]any{"resultCode": 0})
	case strings.Contains(url, "/timeTask") && method == "GET":
		return reply(map[string]any{"resultCode": 0, "timeTasks": []any{
			map[string]any{"id": 42, "deviceId": "dev1", "name": "off",
				"schedule": "0 30 22 ? * 2,3,4,5,6", "status": 1,
				"parameters": []any{map[string]any{"name": "outletStatus", "value": "0"}}}}})
	case strings.HasSuffix(url, "/timeTask") && method == "POST":
		return reply(map[string]any{"resultCode": 0, "timeTask": map[string]any{
			"id": 43, "deviceId": payload["deviceId"], "name": payload["name"],
			"schedule": payload["schedule"], "status": 1,
			"parameters": payload["parameters"]}})
	case strings.Contains(url, "/attrs") || method == "DELETE":
		return reply(map[string]any{"resultCode": 0})
	}
	f.t.Fatalf("unexpected url %s", url)
	return 0, "", nil
}

func TestSendSMSFlow(t *testing.T) {
	ft := newFakeTransport(t)
	client := newAndlinkClient(ft.do)
	if err := client.sendSMS("13800000000"); err != nil {
		t.Fatal(err)
	}
	if len(ft.calls) != 3 ||
		!strings.HasSuffix(ft.calls[0].url, "/captcha/get") ||
		!strings.HasSuffix(ft.calls[1].url, "/captcha/check") ||
		!strings.HasSuffix(ft.calls[2].url, "/oauth/msg/send/v2") {
		t.Fatalf("请求顺序不对: %+v", ft.calls)
	}
	expect := aesECBHex(`{"x":115,"y":0}`, "0123456789abcdef")
	if ft.calls[1].payload["verificationCode"] != expect {
		t.Fatalf("verificationCode 不对: %v", ft.calls[1].payload)
	}
	if ft.calls[2].payload["phoneNumber"] != aesCBCPhone("13800000000") {
		t.Fatalf("phoneNumber 加密不对: %v", ft.calls[2].payload)
	}
}

func TestLoginDevicesAndStore(t *testing.T) {
	ft := newFakeTransport(t)
	client := newAndlinkClient(ft.do)
	sessionID, _, err := client.smsLogin("13800000000", "123456")
	if err != nil || sessionID != "sess-123" {
		t.Fatalf("smsLogin: %s %v", sessionID, err)
	}
	apiKey, err := client.loginByApp(sessionID)
	if err != nil || apiKey != "api-key-abc" {
		t.Fatalf("loginByApp: %s %v", apiKey, err)
	}

	td := t.TempDir()
	store := newCredentialStore(td, "test-api-key")
	sess := &session{client: client, store: store}
	store.data = map[string]string{
		"phone": "13800000000", "hjq_token": sessionID, "api_key": apiKey,
	}
	if err := store.save(); err != nil {
		t.Fatal(err)
	}
	devices, err := sess.listSockets(false)
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 { // 摄像头被过滤（无插孔通道）
		t.Fatalf("设备数 %d, 期望 1", len(devices))
	}
	dev := devices[0]
	if dev.Name != "客厅插座" || len(dev.Channels) != 2 ||
		!dev.Channels[0].On || dev.Channels[1].On ||
		dev.Readings["power"] != "12.5" {
		t.Fatalf("设备解析不对: %+v", dev)
	}
	// 凭据落盘加密且可恢复
	store2 := newCredentialStore(td, "test-api-key")
	if store2.data["api_key"] != "api-key-abc" {
		t.Fatalf("凭据恢复失败: %v", store2.data)
	}
	if info, err := os.Stat(store.path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("凭据文件权限不对: %v %v", info, err)
	}
	// 换 API Key 解不开
	store3 := newCredentialStore(td, "wrong-key")
	if len(store3.data) != 0 {
		t.Fatalf("换 key 应解不开: %v", store3.data)
	}
}

func TestControlAndTimersPayload(t *testing.T) {
	ft := newFakeTransport(t)
	client := newAndlinkClient(ft.do)
	if err := client.control("k", "dev1", "outletStatus", 1, true); err != nil {
		t.Fatal(err)
	}
	body := ft.calls[len(ft.calls)-1].payload
	params := asMap(body["parameters"])["param"].([]any)
	param := asMap(params[0])
	if body["deviceId"] != "dev1" || param["name"] != "outletStatus" ||
		toInt(param["index"], -1) != 1 || param["content"] != "1" {
		t.Fatalf("control 请求体不对: %v", body)
	}

	if err := client.control("k", "dev1", "outletStatus", 0, true); err != nil { t.Fatal(err) }; body = ft.calls[len(ft.calls)-1].payload; param = asMap(asMap(body["parameters"])["param"].([]any)[0]); if _, ok := param["index"]; ok || param["content"] != "1" { t.Fatalf("index=0 不应带 index 字段: %v", body) }; tasks, err := client.listTimeTasks("k", "dev1")
	if err != nil {
		t.Fatal(err)
	}
	if tasks[0].Describe != "22:30 工作日" || tasks[0].On {
		t.Fatalf("定时解析不对: %+v", tasks[0])
	}

	schedule, _ := buildCron(7, 0, "daily", nil, time.Now())
	task, err := client.createTimeTask("k", "dev1", "on", schedule, "outletStatus", true)
	if err != nil {
		t.Fatal(err)
	}
	body = ft.calls[len(ft.calls)-1].payload
	if body["schedule"] != "0 0 7 ? * * *" {
		t.Fatalf("schedule 不对: %v", body)
	}
	p := asMap(body["parameters"].([]any)[0])
	if p["name"] != "outletStatus" || p["value"] != "1" {
		t.Fatalf("定时参数不对: %v", body)
	}
	if toInt(task.ID, 0) != 43 {
		t.Fatalf("task id 不对: %v", task.ID)
	}
}

func TestCron(t *testing.T) {
	now := time.Date(2026, 12, 18, 23, 0, 0, 0, time.Local)
	cases := []struct {
		hour, minute int
		repeat       string
		dow          []any
		want         string
	}{
		{22, 30, "weekday", nil, "0 30 22 ? * 2,3,4,5,6"},
		{9, 0, "weekend", nil, "0 0 9 ? * 1,7"},
		{9, 0, "custom", []any{float64(2), float64(4)}, "0 0 9 ? * 2,4"},
		{7, 30, "once", nil, "0 30 7 19 12 ? 2026"}, // 已过点 -> 明天
	}
	for _, c := range cases {
		got, err := buildCron(c.hour, c.minute, c.repeat, c.dow, now)
		if err != nil || got != c.want {
			t.Errorf("buildCron(%v) = %q, %v; 期望 %q", c, got, err, c.want)
		}
	}
	if describeCron("0 0 7 ? * * *") != "07:00 每天" {
		t.Fatal("describeCron 不对")
	}
}

// TestCredentialCompatWithPython 用 Python 版同格式手工构造凭据文件，验证可读。
func TestCredentialCompatWithPython(t *testing.T) {
	td := t.TempDir()
	apiKey := "compat-key"
	salt := []byte("0123456789abcdef")
	nonce := []byte("fedcba9876543210")
	dk := pbkdf2SHA256([]byte(apiKey), salt, 200_000, 64)
	plain, _ := json.Marshal(map[string]string{
		"phone": "13800000000", "hjq_token": "sess", "api_key": "k1",
	})
	ct, _ := aesCTRCrypt(dk[:16], nonce, plain)
	// 用 crypto/hmac 直接算，与 Python hmac.new(mac_key, salt+nonce+ct) 一致
	mac := hmacSHA256(dk[32:], salt, nonce, ct)
	blob, _ := json.Marshal(map[string]string{
		"salt":  base64.StdEncoding.EncodeToString(salt),
		"nonce": base64.StdEncoding.EncodeToString(nonce),
		"ct":    base64.StdEncoding.EncodeToString(ct),
		"mac":   base64.StdEncoding.EncodeToString(mac),
	})
	if err := os.WriteFile(filepath.Join(td, "credentials.enc.json"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	store := newCredentialStore(td, apiKey)
	if store.data["api_key"] != "k1" || store.data["phone"] != "13800000000" {
		t.Fatalf("兼容读取失败: %v", store.data)
	}
}

func hmacSHA256(key []byte, parts ...[]byte) []byte {
	// 测试辅助，避免与实现共用同一段代码路径之外的重复
	h := hmac.New(sha256.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func TestHTTPAPI(t *testing.T) {
	ft := newFakeTransport(t)
	a := newApp("secret-key", t.TempDir(), newAndlinkClient(ft.do))
	srv := httptest.NewServer(&handler{app: a})
	defer srv.Close()

	req := func(method, path string, body any, key string) (int, map[string]any) {
		var reader io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			reader = bytes.NewReader(raw)
		}
		r, _ := http.NewRequest(method, srv.URL+path, reader)
		r.Header.Set("Content-Type", "application/json")
		if key != "" {
			r.Header.Set("X-API-Key", key)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	if code, _ := req("GET", "/api/devices", nil, ""); code != 401 {
		t.Fatalf("无 key 应 401, 得 %d", code)
	}
	if code, _ := req("GET", "/api/devices", nil, "wrong"); code != 401 {
		t.Fatalf("错 key 应 401, 得 %d", code)
	}
	if code, _ := req("GET", "/api/health", nil, ""); code != 200 {
		t.Fatalf("health 应 200, 得 %d", code)
	}
	if code, _ := req("POST", "/api/auth/send-sms",
		map[string]any{"phone": "13800000000"}, "secret-key"); code != 200 {
		t.Fatalf("send-sms 应 200, 得 %d", code)
	}
	// 60 秒内重复发送被限流
	if code, _ := req("POST", "/api/auth/send-sms",
		map[string]any{"phone": "13800000000"}, "secret-key"); code != 400 {
		t.Fatalf("限流应 400, 得 %d", code)
	}
	if code, _ := req("POST", "/api/auth/login",
		map[string]any{"phone": "13800000000", "code": "123456"}, "secret-key"); code != 200 {
		t.Fatalf("login 应 200, 得 %d", code)
	}
	code, body := req("GET", "/api/devices", nil, "secret-key")
	if code != 200 {
		t.Fatalf("devices 应 200, 得 %d", code)
	}
	devs := body["data"].([]any)
	if asMap(devs[0])["id"] != "dev1" {
		t.Fatalf("devices 数据不对: %v", body)
	}
	if code, _ := req("POST", "/api/devices/dev1/power",
		map[string]any{"on": false, "index": 0}, "secret-key"); code != 200 {
		t.Fatalf("power 应 200, 得 %d", code)
	}
	code, body = req("POST", "/api/devices/dev1/timers",
		map[string]any{"time": "22:30", "repeat": "weekday", "on": false}, "secret-key")
	if code != 200 || asMap(body["data"])["schedule"] != "0 30 22 ? * 2,3,4,5,6" {
		t.Fatalf("timers 不对: %d %v", code, body)
	}
	if code, _ := req("DELETE", "/api/timers/42", nil, "secret-key"); code != 200 {
		t.Fatalf("delete timer 应 200, 得 %d", code)
	}
	// 网页 UI
	resp, err := http.Get(srv.URL + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("UI 应 200: %v %v", resp, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(raw), "移动爱家 · 智能插座") {
		t.Fatal("UI 内容不对")
	}
}
