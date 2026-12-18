// 移动爱家智能插座 - 网页版服务 + REST API（Go 版）
//
// 只依赖 Go 标准库，单个二进制即可运行。
//
// 用法:
//
//	AIJIA_API_KEY=你自己设的密钥 ./aijia-socket-web
//	# 可选环境变量: HOST(默认127.0.0.1) PORT(默认8765) AIJIA_DATA_DIR(默认可执行文件旁 data/)
//	# 不设 AIJIA_API_KEY 时会自动生成并保存在 data/api_key.txt (0600)
//
// 安全: 所有 /api/* 接口(health 除外)都要求请求头 X-API-Key 正确。
// 请勿把本服务以裸 http 暴露公网，详见 README.md。
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/png"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// 错误类型
// ---------------------------------------------------------------------------

type apiError struct{ msg string }

func (e *apiError) Error() string { return e.msg }

type authError struct{ msg string }

func (e *authError) Error() string { return e.msg }

func errf(format string, args ...any) error {
	return &apiError{msg: fmt.Sprintf(format, args...)}
}

func isAuthErr(err error) bool {
	var ae *authError
	return errors.As(err, &ae)
}

// ---------------------------------------------------------------------------
// AES 辅助（ECB/CBC/CTR）
// ---------------------------------------------------------------------------

func pkcs7Pad(data []byte) []byte {
	n := 16 - len(data)%16
	out := make([]byte, len(data)+n)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(n)
	}
	return out
}

func aesECBEncrypt(key, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	data = pkcs7Pad(data)
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += 16 {
		block.Encrypt(out[i:i+16], data[i:i+16])
	}
	return out, nil
}

func aesCBCEncrypt(key, iv, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	data = pkcs7Pad(data)
	out := make([]byte, len(data))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, data)
	return out, nil
}

// aesCTRCrypt 的计数器为大端整数递增，加密解密同函数。
func aesCTRCrypt(key, nonce, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	cipher.NewCTR(block, nonce).XORKeyStream(out, data)
	return out, nil
}

// pbkdf2SHA256 为 PBKDF2-HMAC-SHA256 实现。
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha256.Size
	numBlocks := (keyLen + hLen - 1) / hLen
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// ---------------------------------------------------------------------------
// 滑块验证码求解
// ---------------------------------------------------------------------------

func decodeB64Image(s string) (image.Image, error) {
	if s == "" {
		return nil, errf("验证码图片为空")
	}
	if i := strings.Index(s, ","); i >= 0 {
		s = s[i+1:]
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errf("验证码图片解码失败: %s", err)
	}
	img, format, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, errf("验证码图片解码失败: %s", err)
	}
	if format != "png" {
		return nil, errf("验证码图片不是 PNG")
	}
	return img, nil
}

// solveCaptchaX：滑块不透明像素形状在底图上找最暗的匹配位置。
func solveCaptchaX(baseB64, sliderB64 string) (int, error) {
	base, err := decodeB64Image(baseB64)
	if err != nil {
		return 0, err
	}
	slider, err := decodeB64Image(sliderB64)
	if err != nil {
		return 0, err
	}
	sb := slider.Bounds()
	sw, sh := sb.Dx(), sb.Dy()
	alpha := func(img image.Image, x, y int) uint8 {
		b := img.Bounds()
		return color.NRGBAModel.Convert(img.At(b.Min.X+x, b.Min.Y+y)).(color.NRGBA).A
	}
	minX, minY, maxX, maxY := sw, sh, -1, -1
	for y := 0; y < sh; y++ {
		for x := 0; x < sw; x++ {
			if alpha(slider, x, y) > 50 {
				if x < minX {
					minX = x
				}
				if x > maxX {
					maxX = x
				}
				if y < minY {
					minY = y
				}
				if y > maxY {
					maxY = y
				}
			}
		}
	}
	if maxX < 0 {
		return 0, errf("滑块图为空")
	}
	shapeW, shapeH := maxX-minX+1, maxY-minY+1
	type point struct{ x, y int }
	var points []point
outer:
	for y := minY; y <= maxY; y += 2 {
		for x := minX; x <= maxX; x += 2 {
			if alpha(slider, x, y) > 50 {
				points = append(points, point{x - minX, y - minY})
				if len(points) >= 2048 {
					break outer
				}
			}
		}
	}
	if len(points) == 0 {
		return 0, errf("滑块图为空")
	}
	bb := base.Bounds()
	bw, bh := bb.Dx(), bb.Dy()
	bright := make([]int, bw*bh)
	for y := 0; y < bh; y++ {
		for x := 0; x < bw; x++ {
			c := color.NRGBAModel.Convert(base.At(bb.Min.X+x, bb.Min.Y+y)).(color.NRGBA)
			bright[y*bw+x] = int(c.R) + int(c.G) + int(c.B)
		}
	}
	bestSum, bestX, found := 0, 0, false
	for oy := 0; oy+shapeH <= bh; oy++ {
		for ox := 0; ox+shapeW <= bw; ox++ {
			total := 0
			for _, p := range points {
				total += bright[(oy+p.y)*bw+ox+p.x]
				if found && total >= bestSum {
					break
				}
			}
			if !found || total < bestSum {
				bestSum, bestX, found = total, ox, true
			}
		}
	}
	if bestX-minX < 0 {
		return 0, nil
	}
	return bestX - minX, nil
}

// ---------------------------------------------------------------------------
// AndLink / 和家亲网页版协议
// ---------------------------------------------------------------------------

// 协议常量（网页版登录的 AES key/iv 等）。
var (
	waAESKey = []byte("m76jena4x5krcido")
	waAESIV  = []byte("z4lzz71sarqiog2q")
)

const (
	webauthBase = "https://hy.10086.cn/product/hjq"
	deviceBase  = "https://andlink.komect.com/espapi/v3/cloud/json/family/devices"
	apiKeyURL   = "https://andlink.komect.com/espapi/cloud/json/loginByApp?cloudName=CMCC&keyType=0"
	timeTaskURL = "https://andlink.komect.com/espapi/cloud/json/timeTask"
	ua          = "zhihuiguanjia/8.4.0 (iPhone; iOS 17.5.1; Scale/3.00);UniApp"
	webUA       = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 " +
		"(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
)

var readingKeys = map[string]bool{
	"power": true, "volts": true, "current": true, "powerConsumption": true,
	"firmware": true, "softVersion": true, "ipAddress": true,
}

func aesCBCPhone(phone string) string {
	ct, err := aesCBCEncrypt(waAESKey, waAESIV, []byte(phone))
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(ct)
}

func aesECBHex(text, keyStr string) string {
	ct, err := aesECBEncrypt([]byte(keyStr), []byte(text))
	if err != nil {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(ct))
}

// transport 发送请求并返回 (status, bodyText)。
type transport func(method, url string, headers map[string]string, body []byte) (int, string, error)

func defaultTransport(method, rawURL string, headers map[string]string, body []byte) (int, string, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, reader)
	if err != nil {
		return 0, "", errf("网络请求失败: %s", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept-Encoding", "gzip")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", errf("网络请求失败: %s", err)
	}
	defer resp.Body.Close()
	var r io.Reader = resp.Body
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Encoding")), "gzip") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return 0, "", errf("网络请求失败: %s", err)
		}
		defer gz.Close()
		r = gz
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return 0, "", errf("网络请求失败: %s", err)
	}
	return resp.StatusCode, string(raw), nil
}

type andlinkClient struct {
	transport transport
}

func newAndlinkClient(t transport) *andlinkClient {
	if t == nil {
		t = defaultTransport
	}
	return &andlinkClient{transport: t}
}

func (c *andlinkClient) httpJSON(method, rawURL string, headers map[string]string, bodyObj any) (map[string]any, error) {
	h := map[string]string{
		"User-Agent": ua, "Accept": "*/*", "Accept-Language": "zh-Hans_US",
	}
	for k, v := range headers {
		h[k] = v
	}
	var body []byte
	if bodyObj != nil {
		var err error
		body, err = json.Marshal(bodyObj)
		if err != nil {
			return nil, err
		}
		if _, ok := h["Content-Type"]; !ok {
			h["Content-Type"] = "application/json"
		}
	}
	_, text, err := c.transport(method, rawURL, h, body)
	if err != nil {
		return nil, err
	}
	return parseJSONObj(text)
}

func parseJSONObj(text string) (map[string]any, error) {
	t := strings.TrimSpace(text)
	if t == "" {
		return nil, errf("服务端返回空响应")
	}
	if t[0] != '{' && t[0] != '[' {
		if len(t) > 60 {
			t = t[:60]
		}
		return nil, errf("服务端返回非 JSON(%s)", t)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(t), &obj); err != nil {
		return nil, errf("JSON 解析失败(%s)", err)
	}
	if obj == nil {
		obj = map[string]any{}
	}
	return obj, nil
}

func checkResult(obj map[string]any, tag string) error {
	code := toInt(obj["resultCode"], -1)
	if code == 0 {
		return nil
	}
	desc := pyStr(obj["resultCodeDesc"])
	msg := pyStr(obj["resultCodeMessage"])
	shown := msg
	if shown == "" {
		shown = desc
	}
	if shown == "" {
		shown = fmt.Sprintf("resultCode=%d", code)
	}
	both := strings.ToLower(desc + " " + msg)
	if code == 2 || code == 401 || code == 403 ||
		strings.Contains(both, "api_key") || strings.Contains(both, "token") ||
		strings.Contains(both, "认证") || strings.Contains(both, "鉴权") ||
		strings.Contains(both, "过期") {
		return &authError{msg: fmt.Sprintf("%s: %s", tag, shown)}
	}
	return errf("%s: %s", tag, shown)
}

func checkWA(obj map[string]any) error {
	if pyStr(obj["code"]) != "1000000" {
		if m := pyStr(obj["message"]); m != "" {
			return errf("%s", m)
		}
		if m := pyStr(obj["msg"]); m != "" {
			return errf("%s", m)
		}
		return errf("code=%s", pyStr(obj["code"]))
	}
	return nil
}

func webauthHeaders(verifyToken string) map[string]string {
	h := map[string]string{
		"Origin":     "https://hy.10086.cn",
		"Referer":    "https://hy.10086.cn/hjqh5/webauth/",
		"User-Agent": webUA,
	}
	if verifyToken != "" {
		h["verifyToken"] = verifyToken
	}
	return h
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// sendSMS：滑块验证码自动求解 -> 发短信。最多重试 4 次。
func (c *andlinkClient) sendSMS(phone string) error {
	clientUID := newUUID()
	lastErr := "未知错误"
	for attempt := 0; attempt < 4; attempt++ {
		body := map[string]any{
			"clientUid": clientUID, "userId": phone,
			"projectCode": "webAuth", "captchaType": "blockPuzzle",
		}
		resp, err := c.httpJSON("POST", webauthBase+"/habase/captcha/get", webauthHeaders(""), body)
		if err != nil {
			return err
		}
		if err := checkWA(resp); err != nil {
			return err
		}
		data := asMap(resp["data"])
		if len(data) == 0 {
			return errf("图形验证码为空")
		}
		x, err := solveCaptchaX(pyStr(data["baseImageBase64"]), pyStr(data["sliderImageBase64"]))
		if err != nil {
			return err
		}
		checkBody := map[string]any{}
		for k, v := range body {
			checkBody[k] = v
		}
		checkBody["verificationCode"] = aesECBHex(
			fmt.Sprintf(`{"x":%d,"y":0}`, x), pyStr(data["secretKey"]))
		resp, err = c.httpJSON("POST", webauthBase+"/habase/captcha/check", webauthHeaders(""), checkBody)
		if err != nil {
			return err
		}
		if pyStr(resp["code"]) != "1000000" {
			lastErr = pyStr(resp["message"])
			if lastErr == "" {
				lastErr = pyStr(resp["msg"])
			}
			if lastErr == "" {
				lastErr = "校验失败"
			}
			continue
		}
		verifyToken := pyStr(resp["data"])
		if verifyToken == "" {
			return errf("图形验证码校验未返回凭证")
		}
		resp, err = c.httpJSON("POST", webauthBase+"/habase/oauth/msg/send/v2",
			webauthHeaders(verifyToken),
			map[string]any{"phoneNumber": aesCBCPhone(phone)})
		if err != nil {
			return err
		}
		if err := checkWA(resp); err != nil {
			return err
		}
		if data := asMap(resp["data"]); data != nil {
			if v, ok := data["isSend"]; ok && toInt(v, 0) != 1 {
				return errf("发送失败，请稍后重试")
			}
		}
		return nil
	}
	return errf("图形验证码校验失败: %s", lastErr)
}

// smsLogin 返回 (sessionId, passId)。sessionId 即后续 loginByApp 的 hjq_token。
func (c *andlinkClient) smsLogin(phone, code string) (string, string, error) {
	body := map[string]any{
		"phoneNumber": aesCBCPhone(phone), "loginType": 1, "validateCode": code,
	}
	resp, err := c.httpJSON("POST", webauthBase+"/habase/oauth/login/v3", webauthHeaders(""), body)
	if err != nil {
		return "", "", err
	}
	if err := checkWA(resp); err != nil {
		return "", "", err
	}
	info := asMap(asMap(resp["data"])["hjqInfo"])
	sessionID := pyStr(info["sessionId"])
	if sessionID == "" {
		return "", "", errf("登录未返回 sessionId")
	}
	return sessionID, pyStr(info["passId"]), nil
}

// loginByApp 用 sessionId 换 AndLink API_KEY。
func (c *andlinkClient) loginByApp(hjqToken string) (string, error) {
	headers := map[string]string{"API_KEY": hjqToken + ":010108:15"}
	resp, err := c.httpJSON("GET", apiKeyURL, headers, nil)
	if err != nil {
		return "", err
	}
	if toInt(resp["resultCode"], -1) != 0 {
		shown := pyStr(resp["resultCodeMessage"])
		if shown == "" {
			shown = pyStr(resp["resultCodeDesc"])
		}
		if shown == "" {
			shown = fmt.Sprintf("resultCode=%s", pyStr(resp["resultCode"]))
		}
		return "", &authError{msg: "换取 API_KEY 失败: " + shown}
	}
	key := pyStr(resp["key"])
	if key == "" {
		key = pyStr(asMap(resp["data"])["key"])
	}
	if key == "" {
		return "", errf("loginByApp 未返回 key")
	}
	return key, nil
}

func authHeader(apiKey string) map[string]string {
	return map[string]string{"API_KEY": apiKey}
}

func (c *andlinkClient) listDevicesRaw(apiKey string) ([]map[string]any, error) {
	resp, err := c.httpJSON("GET", deviceBase+"/list", authHeader(apiKey), nil)
	if err != nil {
		return nil, err
	}
	if err := checkResult(resp, "设备列表"); err != nil {
		return nil, err
	}
	for _, src := range []map[string]any{resp, asMap(resp["data"])} {
		if src == nil {
			continue
		}
		for _, k := range []string{"devices", "deviceList", "list"} {
			if arr, ok := src[k].([]any); ok {
				return asMapSlice(arr), nil
			}
		}
	}
	return nil, nil
}

func (c *andlinkClient) getDetail(apiKey, deviceID string) (map[string]any, error) {
	u := deviceBase + "/detail/get?checkConnected=true&deviceId=" + url.QueryEscape(deviceID)
	resp, err := c.httpJSON("GET", u, authHeader(apiKey), nil)
	if err != nil {
		return nil, err
	}
	if err := checkResult(resp, "设备详情"); err != nil {
		return nil, err
	}
	if dev := asMap(resp["device"]); dev != nil {
		return dev, nil
	}
	return resp, nil
}

func (c *andlinkClient) control(apiKey, deviceID, paramName string, index int, on bool) error {
	param := map[string]any{"name": paramName}
	if index > 0 { // index:0 时云端假成功但设备不执行，仅 index>0 才带 index
		idx := index
		if idx < 0 {
			idx = 0
		}
		param["index"] = idx
	}
	content := "0"; if on { content = "1" }; param["content"] = content // content 须为字符串，bool true 不生效
	body := map[string]any{
		"deviceId":   deviceID,
		"parameters": map[string]any{"param": []any{param}},
	}
	resp, err := c.httpJSON("POST", deviceBase+"/parameters/control", authHeader(apiKey), body)
	if err != nil {
		return err
	}
	return checkResult(resp, "控制")
}

func (c *andlinkClient) listTimeTasks(apiKey, deviceID string) ([]*timeTask, error) {
	u := timeTaskURL + "?deviceId=" + url.QueryEscape(deviceID)
	resp, err := c.httpJSON("GET", u, authHeader(apiKey), nil)
	if err != nil {
		return nil, err
	}
	if err := checkResult(resp, "定时列表"); err != nil {
		return nil, err
	}
	arr, _ := resp["timeTasks"].([]any)
	if arr == nil {
		arr, _ = asMap(resp["data"])["timeTasks"].([]any)
	}
	tasks := []*timeTask{}
	for _, t := range asMapSlice(arr) {
		tasks = append(tasks, parseTimeTask(t))
	}
	return tasks, nil
}

func (c *andlinkClient) createTimeTask(apiKey, deviceID, name, schedule, paramName string, on bool) (*timeTask, error) {
	if paramName == "" {
		paramName = "outletStatus"
	}
	value := "0"
	if on {
		value = "1"
	}
	body := map[string]any{
		"deviceId": deviceID, "name": name, "scheduleType": 1,
		"taskType": 1, "status": 1, "schedule": schedule,
		"parameters": []any{map[string]any{"name": paramName, "value": value}},
	}
	resp, err := c.httpJSON("POST", timeTaskURL, authHeader(apiKey), body)
	if err != nil {
		return nil, err
	}
	if err := checkResult(resp, "新建定时"); err != nil {
		return nil, err
	}
	task := asMap(resp["timeTask"])
	if task == nil {
		task = asMap(asMap(resp["data"])["timeTask"])
	}
	if task == nil {
		return nil, errf("新建定时: 服务端未返回任务")
	}
	return parseTimeTask(task), nil
}

func (c *andlinkClient) setTimeTaskStatus(apiKey, taskID string, status int) error {
	resp, err := c.httpJSON("PUT", fmt.Sprintf("%s/%s/attrs", timeTaskURL, taskID),
		authHeader(apiKey), map[string]any{"status": status})
	if err != nil {
		return err
	}
	return checkResult(resp, "定时状态")
}

func (c *andlinkClient) deleteTimeTask(apiKey, taskID string) error {
	resp, err := c.httpJSON("DELETE", fmt.Sprintf("%s/%s", timeTaskURL, taskID),
		authHeader(apiKey), nil)
	if err != nil {
		return err
	}
	return checkResult(resp, "删除定时")
}

// ---------------------------------------------------------------------------
// 通用 JSON 值辅助
// ---------------------------------------------------------------------------

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asMapSlice(arr []any) []map[string]any {
	out := []map[string]any{}
	for _, v := range arr {
		if m := asMap(v); m != nil {
			out = append(out, m)
		}
	}
	return out
}

// pyStr 把 JSON 值转成字符串（空值为空串，数字去掉无意义的 .0）。
func pyStr(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "True"
		}
		return "False"
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	default:
		return fmt.Sprintf("%v", t)
	}
}

func toInt(v any, def int) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return n
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(t), 64); err == nil {
			return int(f)
		}
	case bool:
		if t {
			return 1
		}
		return 0
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return int(n)
		}
	}
	return def
}

// pyBool 按宽松真值规则判断（非空字符串、非零数字、true 为真）。
func pyBool(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case float64:
		return t != 0
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	default:
		return true
	}
}

// ---------------------------------------------------------------------------
// 设备/定时数据整理
// ---------------------------------------------------------------------------

type channel struct {
	Name  string `json:"name"`
	Index int    `json:"index"`
	On    bool   `json:"on"`
	Label string `json:"label"`
}

type device struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Model     string            `json:"model"`
	Type      string            `json:"type"`
	Connected bool              `json:"connected"`
	Channels  []*channel        `json:"channels"`
	Readings  map[string]string `json:"readings"`
}

type timeTask struct {
	ID           any    `json:"id"`
	DeviceID     string `json:"deviceId"`
	Name         string `json:"name"`
	Schedule     string `json:"schedule"`
	ScheduleType any    `json:"scheduleType"`
	TaskType     any    `json:"taskType"`
	Status       any    `json:"status"`
	ParamName    string `json:"paramName"`
	ParamValue   string `json:"paramValue"`
	Enabled      bool   `json:"enabled"`
	On           bool   `json:"on"`
	Describe     string `json:"describe"`
}

func firstNonEmpty(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := obj[k]
		if !ok || v == nil {
			continue
		}
		s := pyStr(v)
		if s != "" && s != "null" {
			return s
		}
	}
	return ""
}

func parseOn(v any) bool {
	switch strings.ToLower(strings.TrimSpace(pyStr(v))) {
	case "1", "true", "on", "open":
		return true
	}
	return false
}

func summaryFromJSON(obj map[string]any) *device {
	dev := &device{
		ID:        firstNonEmpty(obj, "id", "deviceId"),
		Name:      firstNonEmpty(obj, "desc", "name", "deviceDesc", "deviceName", "title"),
		Model:     firstNonEmpty(obj, "deviceModel", "model", "productModel"),
		Type:      firstNonEmpty(obj, "type", "deviceType"),
		Connected: true,
		Channels:  []*channel{},
		Readings:  map[string]string{},
	}
	if dev.Name == "" {
		dev.Name = dev.ID
	}
	for _, k := range []string{"connected", "online", "isOnline"} {
		if v, ok := obj[k]; ok {
			dev.Connected = pyBool(v)
			break
		}
	}
	return dev
}

func applyDetail(dev *device, detail map[string]any) *device {
	if detail == nil {
		return dev
	}
	if name := firstNonEmpty(detail, "desc", "name", "deviceDesc", "deviceName", "title"); name != "" {
		dev.Name = name
	}
	if model := firstNonEmpty(detail, "deviceModel", "model", "productModel"); model != "" {
		dev.Model = model
	}
	for _, k := range []string{"connected", "online"} {
		if v, ok := detail[k]; ok {
			dev.Connected = pyBool(v)
			break
		}
	}
	var params []map[string]any
	switch p := detail["parameters"].(type) {
	case []any:
		params = asMapSlice(p)
	case map[string]any:
		keys := make([]string, 0, len(p))
		for k := range p {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			params = append(params, map[string]any{"name": k, "value": pyStr(p[k])})
		}
	}
	var outlets []*channel
	var powerSwitch *channel
	readings := map[string]string{}
	for _, p := range params {
		pname := pyStr(p["name"])
		value := p["value"]
		index := -1
		if v, ok := p["index"]; ok {
			index = toInt(v, -1)
		}
		switch {
		case pname == "outletStatus":
			idx := index
			if idx < 0 {
				idx = len(outlets)
			}
			outlets = append(outlets, &channel{Name: pname, Index: idx, On: parseOn(value)})
		case pname == "powerSwitch":
			if powerSwitch == nil {
				powerSwitch = &channel{Name: pname, Index: index, On: parseOn(value)}
			} else {
				powerSwitch.On = parseOn(value)
			}
		case readingKeys[pname]:
			readings[pname] = pyStr(value)
		}
	}
	var channels []*channel
	if len(outlets) > 0 {
		sort.SliceStable(outlets, func(i, j int) bool { return outlets[i].Index < outlets[j].Index })
		channels = outlets
	} else if powerSwitch != nil {
		channels = []*channel{powerSwitch}
	} else {
		channels = []*channel{}
	}
	for i, ch := range channels {
		switch {
		case len(channels) == 1:
			ch.Label = "电源"
		case ch.Index < 0:
			ch.Label = fmt.Sprintf("通道 %d", i+1)
		default:
			ch.Label = fmt.Sprintf("插孔 %d", ch.Index+1)
		}
	}
	dev.Channels = channels
	dev.Readings = readings
	return dev
}

func parseTimeTask(obj map[string]any) *timeTask {
	task := &timeTask{
		ID:           obj["id"],
		DeviceID:     pyStr(obj["deviceId"]),
		Name:         pyStr(obj["name"]),
		Schedule:     pyStr(obj["schedule"]),
		ScheduleType: obj["scheduleType"],
		TaskType:     obj["taskType"],
		Status:       obj["status"],
		ParamName:    "outletStatus",
		ParamValue:   "0",
	}
	if task.ScheduleType == nil {
		task.ScheduleType = 1
	}
	if task.TaskType == nil {
		task.TaskType = 1
	}
	if task.Status == nil {
		task.Status = 1
	}
	if params, ok := obj["parameters"].([]any); ok && len(params) > 0 {
		if p := asMap(params[0]); p != nil {
			if n := pyStr(p["name"]); n != "" {
				task.ParamName = n
			}
			task.ParamValue = pyStr(p["value"])
			if _, ok := p["value"]; !ok {
				task.ParamValue = "None"
			}
		}
	}
	task.Enabled = toInt(task.Status, 0) == 1 && pyStr(task.Status) != ""
	task.On = task.ParamValue == "1"
	task.Describe = describeCron(task.Schedule)
	return task
}

// ---------------------------------------------------------------------------
// cron（Quartz 风格: 秒 分 时 日 月 周 [年]，周 1=周日..7=周六）
// ---------------------------------------------------------------------------

func buildCron(hour, minute int, repeat string, dow []any, now time.Time) (string, error) {
	switch repeat {
	case "daily":
		return fmt.Sprintf("0 %d %d ? * * *", minute, hour), nil
	case "weekday":
		return fmt.Sprintf("0 %d %d ? * 2,3,4,5,6", minute, hour), nil
	case "weekend":
		return fmt.Sprintf("0 %d %d ? * 1,7", minute, hour), nil
	case "custom":
		if len(dow) == 0 {
			return "", errf("custom 重复需要 dow 列表(1=周日..7=周六)")
		}
		seen := map[int]bool{}
		var days []int
		for _, d := range dow {
			n := toInt(d, 0)
			if n < 1 || n > 7 {
				return "", errf("dow 取值应为 1..7(1=周日)")
			}
			if !seen[n] {
				seen[n] = true
				days = append(days, n)
			}
		}
		sort.Ints(days)
		parts := make([]string, len(days))
		for i, d := range days {
			parts[i] = strconv.Itoa(d)
		}
		return fmt.Sprintf("0 %d %d ? * %s", minute, hour, strings.Join(parts, ",")), nil
	case "once":
		target := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, now.Location())
		if !target.After(now) {
			target = target.AddDate(0, 0, 1)
		}
		return fmt.Sprintf("0 %d %d %d %d ? %d",
			minute, hour, target.Day(), int(target.Month()), target.Year()), nil
	}
	return "", errf("repeat 应为 daily/weekday/weekend/once/custom")
}

func cronAt(dt time.Time) string {
	return fmt.Sprintf("%d %d %d %d %d ? %d",
		dt.Second(), dt.Minute(), dt.Hour(), dt.Day(), int(dt.Month()), dt.Year())
}

var dowNames = []string{"", "周日", "周一", "周二", "周三", "周四", "周五", "周六"}

func describeCron(schedule string) string {
	parts := strings.Fields(schedule)
	if len(parts) < 6 {
		return schedule
	}
	hour, err1 := strconv.Atoi(parts[2])
	minute, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return schedule
	}
	dom, month, dow := parts[3], parts[4], parts[5]
	year := "*"
	if len(parts) > 6 {
		year = parts[6]
	}
	var repeat string
	switch {
	case dom == "?" && (dow == "*" || dow == "?"):
		repeat = "每天"
	case dom == "?":
		switch dow {
		case "2,3,4,5,6":
			repeat = "工作日"
		case "1,7":
			repeat = "周末"
		default:
			names := []string{}
			ok := true
			for _, d := range strings.Split(dow, ",") {
				n, err := strconv.Atoi(d)
				if err != nil || n < 1 || n > 7 {
					ok = false
					break
				}
				names = append(names, dowNames[n])
			}
			if ok {
				repeat = "每" + strings.Join(names, "、")
			} else {
				repeat = fmt.Sprintf("每周(%s)", dow)
			}
		}
	case dow == "*" || dow == "?":
		repeat = fmt.Sprintf("%s月%s日", month, dom)
		if year != "*" {
			repeat += fmt.Sprintf(" %s年", year)
		}
	default:
		repeat = "自定义"
	}
	return fmt.Sprintf("%02d:%02d %s", hour, minute, repeat)
}

// ---------------------------------------------------------------------------
// 凭据存储：AES-CTR + HMAC-SHA256（encrypt-then-mac），密钥由 API Key 派生，
// 文件权限 0600。换 API Key 后旧凭据无法解密，需重新短信登录（有意为之）。
// 与 Python 版 credentials.enc.json 格式兼容，可直接共用同一 data 目录。
// ---------------------------------------------------------------------------

type credentialStore struct {
	dir    string
	path   string
	apiKey string
	data   map[string]string
}

func newCredentialStore(dataDir, apiKey string) *credentialStore {
	s := &credentialStore{
		dir:    dataDir,
		path:   filepath.Join(dataDir, "credentials.enc.json"),
		apiKey: apiKey,
		data:   map[string]string{},
	}
	s.load()
	return s
}

func (s *credentialStore) keys(salt []byte) (encKey, macKey []byte) {
	dk := pbkdf2SHA256([]byte(s.apiKey), salt, 200_000, 64)
	return dk[:16], dk[32:]
}

func (s *credentialStore) load() {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var blob map[string]string
	if json.Unmarshal(raw, &blob) != nil {
		return
	}
	salt, err1 := base64.StdEncoding.DecodeString(blob["salt"])
	nonce, err2 := base64.StdEncoding.DecodeString(blob["nonce"])
	ct, err3 := base64.StdEncoding.DecodeString(blob["ct"])
	mac, err4 := base64.StdEncoding.DecodeString(blob["mac"])
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return
	}
	encKey, macKey := s.keys(salt)
	h := hmac.New(sha256.New, macKey)
	h.Write(salt)
	h.Write(nonce)
	h.Write(ct)
	if !hmac.Equal(mac, h.Sum(nil)) {
		return
	}
	plain, err := aesCTRCrypt(encKey, nonce, ct)
	if err != nil {
		return
	}
	var data map[string]string
	if json.Unmarshal(plain, &data) != nil {
		return
	}
	s.data = data
}

func (s *credentialStore) save() error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(s.dir, 0o700)
	salt := make([]byte, 16)
	nonce := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	encKey, macKey := s.keys(salt)
	plain, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	ct, err := aesCTRCrypt(encKey, nonce, plain)
	if err != nil {
		return err
	}
	h := hmac.New(sha256.New, macKey)
	h.Write(salt)
	h.Write(nonce)
	h.Write(ct)
	blob := map[string]string{
		"salt":  base64.StdEncoding.EncodeToString(salt),
		"nonce": base64.StdEncoding.EncodeToString(nonce),
		"ct":    base64.StdEncoding.EncodeToString(ct),
		"mac":   base64.StdEncoding.EncodeToString(h.Sum(nil)),
	}
	raw, err := json.Marshal(blob)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	_ = os.Chmod(s.path, 0o600)
	return nil
}

func (s *credentialStore) clear() {
	s.data = map[string]string{}
	_ = os.Remove(s.path)
}

// ---------------------------------------------------------------------------
// 会话：登录失效时自动重新换 key 的 relogin 逻辑
// （API_KEY 失效 -> 用保存的 sessionId 重新 loginByApp 换新 key，再重试一次）
// ---------------------------------------------------------------------------

type session struct {
	client *andlinkClient
	store  *credentialStore
	mu     sync.Mutex
}

func (s *session) loggedIn() bool { return s.store.data["api_key"] != "" }
func (s *session) phone() string  { return s.store.data["phone"] }

func (s *session) login(phone, code string) error {
	sessionID, _, err := s.client.smsLogin(phone, code)
	if err != nil {
		return err
	}
	apiKey, err := s.client.loginByApp(sessionID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store.data = map[string]string{
		"phone": phone, "hjq_token": sessionID, "api_key": apiKey,
	}
	return s.store.save()
}

func (s *session) logout() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store.clear()
}

func (s *session) relogin() (string, error) {
	token := s.store.data["hjq_token"]
	if token == "" {
		return "", &authError{msg: "登录已失效，请重新短信登录"}
	}
	apiKey, err := s.client.loginByApp(token)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store.data["api_key"] = apiKey
	_ = s.store.save()
	return apiKey, nil
}

func withAuth[T any](s *session, fn func(apiKey string) (T, error)) (T, error) {
	var zero T
	apiKey := s.store.data["api_key"]
	if apiKey == "" {
		var err error
		apiKey, err = s.relogin()
		if err != nil {
			return zero, err
		}
	}
	result, err := fn(apiKey)
	if err != nil && isAuthErr(err) {
		newKey, rerr := s.relogin()
		if rerr != nil {
			return zero, rerr
		}
		return fn(newKey)
	}
	return result, err
}

func (s *session) listSockets(includeAll bool) ([]*device, error) {
	return withAuth(s, func(apiKey string) ([]*device, error) {
		raws, err := s.client.listDevicesRaw(apiKey)
		if err != nil {
			return nil, err
		}
		devices := []*device{}
		for _, raw := range raws {
			dev := summaryFromJSON(raw)
			if dev.ID == "" {
				continue
			}
			detail, err := s.client.getDetail(apiKey, dev.ID)
			if err != nil {
				if isAuthErr(err) {
					return nil, err
				}
			} else {
				applyDetail(dev, detail)
			}
			if includeAll || len(dev.Channels) > 0 {
				devices = append(devices, dev)
			}
		}
		return devices, nil
	})
}

func (s *session) deviceDetail(deviceID string) (*device, error) {
	return withAuth(s, func(apiKey string) (*device, error) {
		dev := &device{
			ID: deviceID, Name: deviceID, Connected: true,
			Channels: []*channel{}, Readings: map[string]string{},
		}
		detail, err := s.client.getDetail(apiKey, deviceID)
		if err != nil {
			return nil, err
		}
		return applyDetail(dev, detail), nil
	})
}

// ---------------------------------------------------------------------------
// HTTP 服务
// ---------------------------------------------------------------------------

//go:embed index.html
var indexHTML string

type app struct {
	apiKey  string
	client  *andlinkClient
	store   *credentialStore
	session *session

	smsMu   sync.Mutex
	smsLast map[string]time.Time
}

func newApp(apiKey, dataDir string, client *andlinkClient) *app {
	if client == nil {
		client = newAndlinkClient(nil)
	}
	store := newCredentialStore(dataDir, apiKey)
	return &app{
		apiKey:  apiKey,
		client:  client,
		store:   store,
		session: &session{client: client, store: store},
		smsLast: map[string]time.Time{},
	}
}

func (a *app) checkAPIKey(provided string) bool {
	if provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(a.apiKey)) == 1
}

func (a *app) sendSMSGuarded(phone string) error {
	now := time.Now()
	a.smsMu.Lock()
	last, ok := a.smsLast[phone]
	if ok && now.Sub(last) < 60*time.Second {
		remain := int(60 - now.Sub(last).Seconds())
		a.smsMu.Unlock()
		return errf("发送太频繁，请 %d 秒后再试", remain)
	}
	a.smsLast[phone] = now
	a.smsMu.Unlock()
	return a.client.sendSMS(phone)
}

var phoneRe = regexp.MustCompile(`^1\d{10}$`)

type handler struct{ app *app }

func (h *handler) send(w http.ResponseWriter, code int, body []byte, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Server", "AijiaSocketWeb/1.0")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

func (h *handler) ok(w http.ResponseWriter, data any) {
	raw, _ := json.Marshal(map[string]any{"ok": true, "data": data})
	h.send(w, 200, raw, "application/json; charset=utf-8")
}

func (h *handler) errResp(w http.ResponseWriter, code int, message string) {
	raw, _ := json.Marshal(map[string]any{"ok": false, "error": message})
	h.send(w, code, raw, "application/json; charset=utf-8")
}

func readJSONBody(r *http.Request) (map[string]any, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 65537))
	if err != nil {
		return nil, errf("读取请求体失败: %s", err)
	}
	if len(raw) > 65536 {
		return nil, errf("请求体过大")
	}
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil || body == nil {
		return nil, errf("请求体不是合法 JSON")
	}
	return body, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimRight(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}
	method := r.Method
	if path == "/" && method == "GET" {
		h.send(w, 200, []byte(indexHTML), "text/html; charset=utf-8")
		return
	}
	if path == "/api/health" && method == "GET" {
		h.ok(w, map[string]any{
			"service": "aijia-socket-web", "loggedIn": h.app.session.loggedIn(),
		})
		return
	}
	if !strings.HasPrefix(path, "/api/") {
		h.errResp(w, 404, "not found")
		return
	}
	if !h.app.checkAPIKey(r.Header.Get("X-API-Key")) {
		h.errResp(w, 401, "未授权：请带正确的 X-API-Key 请求头")
		return
	}
	body := map[string]any{}
	if method == "POST" || method == "PUT" {
		var err error
		body, err = readJSONBody(r)
		if err != nil {
			h.handleErr(w, err)
			return
		}
	}
	if err := h.api(w, method, path, r.URL.Query(), body); err != nil {
		h.handleErr(w, err)
	}
}

func (h *handler) handleErr(w http.ResponseWriter, err error) {
	if isAuthErr(err) {
		h.errResp(w, 401, err.Error())
		return
	}
	var ae *apiError
	if errors.As(err, &ae) {
		h.errResp(w, 400, err.Error())
		return
	}
	h.errResp(w, 500, "内部错误: "+err.Error())
}

func (h *handler) api(w http.ResponseWriter, method, path string, query url.Values, body map[string]any) error {
	a := h.app
	s := a.session
	var seg []string
	for _, part := range strings.Split(path, "/") {
		if part == "" {
			continue
		}
		if un, err := url.PathUnescape(part); err == nil {
			part = un
		}
		seg = append(seg, part)
	}
	eq := func(parts ...string) bool {
		if len(seg) != len(parts) {
			return false
		}
		for i := range parts {
			if seg[i] != parts[i] {
				return false
			}
		}
		return true
	}

	switch {
	case eq("api", "auth", "status") && method == "GET":
		phone := s.phone()
		masked := phone
		if len(phone) == 11 {
			masked = phone[:3] + "****" + phone[7:]
		}
		h.ok(w, map[string]any{"loggedIn": s.loggedIn(), "phone": masked})
	case eq("api", "auth", "send-sms") && method == "POST":
		phone := strings.TrimSpace(pyStr(body["phone"]))
		if !phoneRe.MatchString(phone) {
			return errf("请输入 11 位手机号")
		}
		if err := a.sendSMSGuarded(phone); err != nil {
			return err
		}
		h.ok(w, map[string]any{"sent": true})
	case eq("api", "auth", "login") && method == "POST":
		phone := strings.TrimSpace(pyStr(body["phone"]))
		code := strings.TrimSpace(pyStr(body["code"]))
		if !phoneRe.MatchString(phone) {
			return errf("请输入 11 位手机号")
		}
		if code == "" {
			return errf("请输入短信验证码")
		}
		if err := s.login(phone, code); err != nil {
			return err
		}
		h.ok(w, map[string]any{"loggedIn": true})
	case eq("api", "auth", "logout") && method == "POST":
		s.logout()
		h.ok(w, map[string]any{"loggedIn": false})
	case eq("api", "devices") && method == "GET":
		includeAll := query.Get("all") == "1" || query.Get("all") == "true"
		devices, err := s.listSockets(includeAll)
		if err != nil {
			return err
		}
		h.ok(w, devices)
	case len(seg) == 3 && seg[1] == "devices" && method == "GET":
		dev, err := s.deviceDetail(seg[2])
		if err != nil {
			return err
		}
		h.ok(w, dev)
	case len(seg) == 4 && seg[1] == "devices" && seg[3] == "power" && method == "POST":
		onRaw, ok := body["on"]
		if !ok {
			return errf("缺少 on 字段(true/false)")
		}
		index := -1
		if v, ok := body["index"]; ok {
			index = toInt(v, -1)
		} else if v, ok := body["channelIndex"]; ok {
			index = toInt(v, -1)
		}
		param := pyStr(body["paramName"])
		if param == "" {
			param = "outletStatus"
		}
		on := pyBool(onRaw)
		_, err := withAuth(s, func(k string) (bool, error) {
			return true, a.client.control(k, seg[2], param, index, on)
		})
		if err != nil {
			return err
		}
		h.ok(w, map[string]any{"deviceId": seg[2], "on": on})
	case len(seg) == 4 && seg[1] == "devices" && seg[3] == "timers" && method == "GET":
		tasks, err := withAuth(s, func(k string) ([]*timeTask, error) {
			return a.client.listTimeTasks(k, seg[2])
		})
		if err != nil {
			return err
		}
		h.ok(w, tasks)
	case len(seg) == 4 && seg[1] == "devices" && seg[3] == "timers" && method == "POST":
		schedule := pyStr(body["schedule"])
		if schedule == "" {
			m := regexp.MustCompile(`^(\d{1,2}):(\d{2})$`).FindStringSubmatch(pyStr(body["time"]))
			if m == nil {
				return errf("time 应为 HH:MM，或直接给 schedule(cron)")
			}
			hour, _ := strconv.Atoi(m[1])
			minute, _ := strconv.Atoi(m[2])
			repeat := pyStr(body["repeat"])
			if repeat == "" {
				repeat = "daily"
			}
			var dow []any
			if arr, ok := body["dow"].([]any); ok {
				dow = arr
			}
			var err error
			schedule, err = buildCron(hour, minute, repeat, dow, time.Now())
			if err != nil {
				return err
			}
		}
		on := pyBool(body["on"])
		name := pyStr(body["name"])
		if name == "" {
			if on {
				name = "on"
			} else {
				name = "off"
			}
		}
		param := pyStr(body["paramName"])
		if param == "" {
			param = "outletStatus"
		}
		task, err := withAuth(s, func(k string) (*timeTask, error) {
			return a.client.createTimeTask(k, seg[2], name, schedule, param, on)
		})
		if err != nil {
			return err
		}
		h.ok(w, task)
	case len(seg) == 4 && seg[1] == "devices" && seg[3] == "countdown" && method == "POST":
		minutes := toInt(body["minutes"], 0)
		if minutes <= 0 {
			return errf("minutes 应大于 0")
		}
		on := pyBool(body["on"])
		schedule := cronAt(time.Now().Add(time.Duration(minutes) * time.Minute))
		name := "off"
		if on {
			name = "on"
		}
		param := pyStr(body["paramName"])
		if param == "" {
			param = "outletStatus"
		}
		task, err := withAuth(s, func(k string) (*timeTask, error) {
			return a.client.createTimeTask(k, seg[2], name, schedule, param, on)
		})
		if err != nil {
			return err
		}
		h.ok(w, task)
	case len(seg) == 4 && seg[1] == "timers" && seg[3] == "status" && method == "PUT":
		var status int
		if v, ok := body["status"]; ok && v != nil {
			status = toInt(v, 0)
		} else if v, ok := body["enabled"]; ok {
			if pyBool(v) {
				status = 1
			} else {
				status = 0
			}
		} else {
			return errf("缺少 enabled 或 status 字段")
		}
		_, err := withAuth(s, func(k string) (bool, error) {
			return true, a.client.setTimeTaskStatus(k, seg[2], status)
		})
		if err != nil {
			return err
		}
		h.ok(w, map[string]any{"id": seg[2], "status": status})
	case len(seg) == 3 && seg[1] == "timers" && method == "DELETE":
		_, err := withAuth(s, func(k string) (bool, error) {
			return true, a.client.deleteTimeTask(k, seg[2])
		})
		if err != nil {
			return err
		}
		h.ok(w, map[string]any{"deleted": seg[2]})
	default:
		h.errResp(w, 404, fmt.Sprintf("接口不存在: %s %s", method, path))
	}
	return nil
}

func loadOrCreateAPIKey(dataDir string) string {
	if envKey := strings.TrimSpace(os.Getenv("AIJIA_API_KEY")); envKey != "" {
		return envKey
	}
	_ = os.MkdirAll(dataDir, 0o700)
	path := filepath.Join(dataDir, "api_key.txt")
	if raw, err := os.ReadFile(path); err == nil {
		if key := strings.TrimSpace(string(raw)); key != "" {
			return key
		}
	}
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	key := base64.RawURLEncoding.EncodeToString(buf)
	_ = os.WriteFile(path, []byte(key+"\n"), 0o600)
	fmt.Printf("已生成 API Key 并保存到 %s\n", path)
	fmt.Printf("API Key: %s\n", key)
	return key
}

func main() {
	host := os.Getenv("HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8765"
	}
	dataDir := os.Getenv("AIJIA_DATA_DIR")
	if dataDir == "" {
		exe, err := os.Executable()
		if err == nil {
			dataDir = filepath.Join(filepath.Dir(exe), "data")
		} else {
			dataDir = "data"
		}
	}
	apiKey := loadOrCreateAPIKey(dataDir)
	a := newApp(apiKey, dataDir, nil)
	fmt.Printf("移动爱家插座网页版已启动: http://%s:%s/\n", host, port)
	fmt.Println("API 鉴权: 请求头 X-API-Key（见 README）")
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		fmt.Println("警告: 当前监听非本机地址，请确保前面有 HTTPS 反代或仅内网/VPN 可达，" +
			"不要裸 http 暴露公网。")
	}
	server := &http.Server{
		Addr:              host + ":" + port,
		Handler:           &handler{app: a},
		ReadHeaderTimeout: 15 * time.Second,
	}
	if err := server.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
