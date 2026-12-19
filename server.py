#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
移动爱家智能插座 - 网页版服务 + REST API

纯 Python 标准库实现，自部署运行。
只依赖 Python 3.9+ 标准库，无需 pip 安装任何包。

用法:
    AIJIA_API_KEY=你自己设的密钥 python3 server.py
    # 可选环境变量: HOST(默认127.0.0.1) PORT(默认8765) AIJIA_DATA_DIR(默认./data)
    # 不设 AIJIA_API_KEY 时会自动生成并保存在 data/api_key.txt (0600)

安全: 所有 /api/* 接口(health 除外)都要求请求头 X-API-Key 正确。
      请勿把本服务以裸 http 暴露公网，详见 README.md。
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------------------------------------------------------------------
# AES-128 纯 Python 实现（仅加密方向，ECB/CBC/CTR 共用）
# ---------------------------------------------------------------------------

def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p

def _gf_pow(a, e):
    r = 1
    while e:
        if e & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        e >>= 1
    return r

def _build_sbox():
    sbox = []
    for i in range(256):
        inv = 0 if i == 0 else _gf_pow(i, 254)
        s = inv
        for shift in (1, 2, 3, 4):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox.append((s ^ 0x63) & 0xFF)
    return sbox

_SBOX = _build_sbox()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]

class _AES:
    def __init__(self, key):
        if len(key) != 16:
            raise ValueError("only AES-128 supported")
        w = list(key)
        for i in range(4, 44):
            t = w[4 * (i - 1):4 * i]
            if i % 4 == 0:
                t = [_SBOX[t[1]] ^ _RCON[i // 4 - 1], _SBOX[t[2]],
                     _SBOX[t[3]], _SBOX[t[0]]]
            for j in range(4):
                w.append(w[4 * (i - 4) + j] ^ t[j])
        self._rk = [w[16 * r:16 * r + 16] for r in range(11)]

    def encrypt_block(self, block):
        # state 按列优先: state[col*4+row]
        s = [block[i] ^ self._rk[0][i] for i in range(16)]
        for rnd in range(1, 11):
            s = [_SBOX[b] for b in s]
            # ShiftRows
            s = [s[0], s[5], s[10], s[15],
                 s[4], s[9], s[14], s[3],
                 s[8], s[13], s[2], s[7],
                 s[12], s[1], s[6], s[11]]
            if rnd < 10:
                out = [0] * 16
                for c in range(4):
                    a = s[4 * c:4 * c + 4]
                    out[4 * c + 0] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
                    out[4 * c + 1] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
                    out[4 * c + 2] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
                    out[4 * c + 3] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)
                s = out
            s = [s[i] ^ self._rk[rnd][i] for i in range(16)]
        return bytes(s)

def _pkcs7_pad(data):
    n = 16 - (len(data) % 16)
    return data + bytes([n]) * n

def aes_ecb_encrypt(key, data):
    aes = _AES(key)
    data = _pkcs7_pad(data)
    return b"".join(aes.encrypt_block(data[i:i + 16]) for i in range(0, len(data), 16))

def aes_cbc_encrypt(key, iv, data):
    aes = _AES(key)
    data = _pkcs7_pad(data)
    out, prev = [], iv
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = aes.encrypt_block(blk)
        out.append(prev)
    return b"".join(out)

def aes_ctr_crypt(key, nonce, data):
    """nonce 16 字节，计数器为大端整数递增；加密解密同函数。"""
    aes = _AES(key)
    out = bytearray()
    counter = int.from_bytes(nonce, "big")
    for i in range(0, len(data), 16):
        ks = aes.encrypt_block(counter.to_bytes(16, "big"))
        chunk = data[i:i + 16]
        out.extend(a ^ b for a, b in zip(chunk, ks))
        counter = (counter + 1) % (1 << 128)
    return bytes(out)

# ---------------------------------------------------------------------------
# PNG 解码（滑块验证码图片用，支持 8/16 位、灰度/真彩/调色板/带 Alpha，非隔行）
# ---------------------------------------------------------------------------

class ApiError(Exception):
    pass

class AuthError(ApiError):
    pass

def decode_png_rgba(data):
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ApiError("验证码图片不是 PNG")
    pos, idat, plte, trns = 8, b"", None, None
    width = height = bit_depth = color_type = interlace = None
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + length]
        if ctype == b"IHDR":
            width, height, bit_depth, color_type, _c, _f, interlace = \
                struct.unpack(">IIBBBBB", chunk)
        elif ctype == b"PLTE":
            plte = chunk
        elif ctype == b"tRNS":
            trns = chunk
        elif ctype == b"IDAT":
            idat += chunk
        elif ctype == b"IEND":
            break
        pos += 12 + length
    if interlace:
        raise ApiError("验证码图片为隔行 PNG，暂不支持")
    if bit_depth not in (8, 16):
        raise ApiError("验证码图片位深不支持: %s" % bit_depth)
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type)
    if channels is None:
        raise ApiError("验证码图片颜色类型不支持: %s" % color_type)
    raw = zlib.decompress(idat)
    step = 2 if bit_depth == 16 else 1          # 每通道字节数
    bpp = channels * step                        # 每像素字节数（过滤用）
    stride = width * bpp
    px = bytearray(width * height * 4)
    prev = bytearray(stride)
    p = 0
    for y in range(height):
        ftype = raw[p]; p += 1
        line = bytearray(raw[p:p + stride]); p += stride
        if ftype == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                pp = a + b - c
                pa, pb, pc = abs(pp - a), abs(pp - b), abs(pp - c)
                pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pred) & 0xFF
        elif ftype != 0:
            raise ApiError("PNG 过滤类型不支持: %s" % ftype)
        prev = line
        base = y * width * 4
        for x in range(width):
            src = x * bpp
            dst = base + x * 4
            if color_type == 6:
                px[dst] = line[src]; px[dst + 1] = line[src + step]
                px[dst + 2] = line[src + 2 * step]; px[dst + 3] = line[src + 3 * step]
            elif color_type == 2:
                px[dst] = line[src]; px[dst + 1] = line[src + step]
                px[dst + 2] = line[src + 2 * step]; px[dst + 3] = 255
            elif color_type == 4:
                px[dst] = px[dst + 1] = px[dst + 2] = line[src]
                px[dst + 3] = line[src + step]
            elif color_type == 0:
                px[dst] = px[dst + 1] = px[dst + 2] = line[src]
                px[dst + 3] = 255
            elif color_type == 3:
                idx = line[src]
                px[dst] = plte[idx * 3]; px[dst + 1] = plte[idx * 3 + 1]
                px[dst + 2] = plte[idx * 3 + 2]
                px[dst + 3] = trns[idx] if (trns and idx < len(trns)) else 255
    return width, height, bytes(px)

def _decode_b64_image(s):
    if not s:
        raise ApiError("验证码图片为空")
    if "," in s:
        s = s.split(",", 1)[1]
    return decode_png_rgba(base64.b64decode(s))

def solve_captcha_x(base_b64, slider_b64):
    """滑块验证码求解：滑块不透明像素形状在底图上找最暗的匹配位置。"""
    bw, bh, bp = _decode_b64_image(base_b64)
    sw, sh, sp = _decode_b64_image(slider_b64)
    min_x, min_y, max_x, max_y = sw, sh, -1, -1
    for y in range(sh):
        row = y * sw * 4
        for x in range(sw):
            if sp[row + x * 4 + 3] > 50:
                if x < min_x: min_x = x
                if x > max_x: max_x = x
                if y < min_y: min_y = y
                if y > max_y: max_y = y
    if max_x < 0:
        raise ApiError("滑块图为空")
    shape_w, shape_h = max_x - min_x + 1, max_y - min_y + 1
    points = []
    for y in range(min_y, max_y + 1, 2):
        row = y * sw * 4
        for x in range(min_x, max_x + 1, 2):
            if sp[row + x * 4 + 3] > 50:
                points.append((x - min_x, y - min_y))
                if len(points) >= 2048:
                    break
        if len(points) >= 2048:
            break
    if not points:
        raise ApiError("滑块图为空")
    # 底图亮度（R+G+B）
    bright = [0] * (bw * bh)
    for i in range(bw * bh):
        o = i * 4
        bright[i] = bp[o] + bp[o + 1] + bp[o + 2]
    best_sum, best_x = None, 0
    for oy in range(0, bh - shape_h + 1):
        for ox in range(0, bw - shape_w + 1):
            total = 0
            for dx, dy in points:
                total += bright[(oy + dy) * bw + ox + dx]
                if best_sum is not None and total >= best_sum:
                    break
            if best_sum is None or total < best_sum:
                best_sum, best_x = total, ox
    return max(best_x - min_x, 0)

# ---------------------------------------------------------------------------
# AndLink / 和家亲网页版协议
# ---------------------------------------------------------------------------

# 协议常量（网页版登录的 AES key/iv 等）。
_WA_AES_KEY = b"m76jena4x5krcido"
_WA_AES_IV = b"z4lzz71sarqiog2q"
_WEBAUTH_BASE = "https://hy.10086.cn/product/hjq"
_DEVICE_BASE = "https://andlink.komect.com/espapi/v3/cloud/json/family/devices"
_API_KEY_URL = "https://andlink.komect.com/espapi/cloud/json/loginByApp?cloudName=CMCC&keyType=0"
_TIME_TASK_URL = "https://andlink.komect.com/espapi/cloud/json/timeTask"
_UA = "zhihuiguanjia/8.4.0 (iPhone; iOS 17.5.1; Scale/3.00);UniApp"
_WEB_UA = ("Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36")
_READING_KEYS = ("power", "volts", "current", "powerConsumption",
                 "firmware", "softVersion", "ipAddress")

def _aes_cbc_phone(phone):
    return base64.b64encode(
        aes_cbc_encrypt(_WA_AES_KEY, _WA_AES_IV, phone.encode())).decode()

def _aes_ecb_hex(text, key_str):
    return aes_ecb_encrypt(key_str.encode(), text.encode()).hex().upper()

def default_transport(method, url, headers, body):
    """返回 (status, body_text)。body 为 bytes 或 None。"""
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    req.add_header("Accept-Encoding", "gzip")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read()
            if resp.headers.get("Content-Encoding", "").lower().find("gzip") >= 0:
                import gzip as _gzip
                raw = _gzip.decompress(raw)
            return resp.status, raw.decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, raw.decode("utf-8", "replace")
    except Exception as e:
        raise ApiError("网络请求失败: %s" % e)

class AndlinkClient:
    def __init__(self, transport=None):
        self.transport = transport or default_transport

    # -- 基础 --
    def _http(self, method, url, headers=None, body_obj=None):
        h = {"User-Agent": _UA, "Accept": "*/*", "Accept-Language": "zh-Hans_US"}
        if headers:
            h.update(headers)
        body = None
        if body_obj is not None:
            body = json.dumps(body_obj, ensure_ascii=False,
                              separators=(",", ":")).encode()
            h.setdefault("Content-Type", "application/json")
        _code, text = self.transport(method, url, h, body)
        return self._parse(text)

    @staticmethod
    def _parse(text):
        if not text or not text.strip():
            raise ApiError("服务端返回空响应")
        t = text.strip()
        if t[0] not in "{[":
            raise ApiError("服务端返回非 JSON(%s)" % t[:60])
        try:
            return json.loads(t)
        except Exception as e:
            raise ApiError("JSON 解析失败(%s)" % e)

    @staticmethod
    def _check_result(obj, tag):
        code = obj.get("resultCode", -1)
        try:
            code = int(code)
        except Exception:
            code = -1
        if code == 0:
            return
        desc = obj.get("resultCodeDesc") or ""
        msg = obj.get("resultCodeMessage") or ""
        shown = msg or desc or ("resultCode=%s" % code)
        both = (desc + " " + msg).lower()
        if (code in (2, 401, 403) or "api_key" in both or "token" in both
                or "认证" in both or "鉴权" in both or "过期" in both):
            raise AuthError("%s: %s" % (tag, shown))
        raise ApiError("%s: %s" % (tag, shown))

    @staticmethod
    def _check_wa(obj):
        if str(obj.get("code")) != "1000000":
            raise ApiError(obj.get("message") or obj.get("msg")
                           or ("code=%s" % obj.get("code")))

    @staticmethod
    def _webauth_headers(verify_token=None):
        h = {"Origin": "https://hy.10086.cn",
             "Referer": "https://hy.10086.cn/hjqh5/webauth/",
             "User-Agent": _WEB_UA}
        if verify_token:
            h["verifyToken"] = verify_token
        return h

    # -- 网页版短信登录 --
    def send_sms(self, phone):
        """滑块验证码自动求解 -> 发短信。最多重试 4 次。"""
        client_uid = str(uuid.uuid4())
        last_err = "未知错误"
        for _attempt in range(4):
            body = {"clientUid": client_uid, "userId": phone,
                    "projectCode": "webAuth", "captchaType": "blockPuzzle"}
            resp = self._http("POST", _WEBAUTH_BASE + "/habase/captcha/get",
                              self._webauth_headers(), body)
            self._check_wa(resp)
            data = resp.get("data") or {}
            if not data:
                raise ApiError("图形验证码为空")
            x = solve_captcha_x(data.get("baseImageBase64"),
                                data.get("sliderImageBase64"))
            check_body = dict(body)
            check_body["verificationCode"] = _aes_ecb_hex(
                '{"x":%d,"y":0}' % x, data.get("secretKey") or "")
            resp = self._http("POST", _WEBAUTH_BASE + "/habase/captcha/check",
                              self._webauth_headers(), check_body)
            if str(resp.get("code")) != "1000000":
                last_err = resp.get("message") or resp.get("msg") or "校验失败"
                continue
            verify_token = resp.get("data") or ""
            if not verify_token:
                raise ApiError("图形验证码校验未返回凭证")
            resp = self._http("POST", _WEBAUTH_BASE + "/habase/oauth/msg/send/v2",
                              self._webauth_headers(verify_token),
                              {"phoneNumber": _aes_cbc_phone(phone)})
            self._check_wa(resp)
            data = resp.get("data") or {}
            if isinstance(data, dict) and "isSend" in data and int(data["isSend"]) != 1:
                raise ApiError("发送失败，请稍后重试")
            return
        raise ApiError("图形验证码校验失败: %s" % last_err)

    def sms_login(self, phone, code):
        """返回 (sessionId, passId)。sessionId 即后续 loginByApp 的 hjq_token。"""
        body = {"phoneNumber": _aes_cbc_phone(phone), "loginType": 1,
                "validateCode": code}
        resp = self._http("POST", _WEBAUTH_BASE + "/habase/oauth/login/v3",
                          self._webauth_headers(), body)
        self._check_wa(resp)
        info = ((resp.get("data") or {}).get("hjqInfo") or {})
        session_id = info.get("sessionId") or ""
        if not session_id:
            raise ApiError("登录未返回 sessionId")
        return session_id, info.get("passId") or ""

    def login_by_app(self, hjq_token):
        """用 sessionId 换 AndLink API_KEY。"""
        headers = {"API_KEY": hjq_token + ":010108:15"}
        resp = self._http("GET", _API_KEY_URL, headers)
        if int(resp.get("resultCode", -1)) != 0:
            shown = (resp.get("resultCodeMessage") or resp.get("resultCodeDesc")
                     or ("resultCode=%s" % resp.get("resultCode")))
            raise AuthError("换取 API_KEY 失败: %s" % shown)
        key = resp.get("key") or ((resp.get("data") or {}).get("key") or "")
        if not key:
            raise ApiError("loginByApp 未返回 key")
        return key

    # -- 设备 --
    @staticmethod
    def _auth(api_key):
        return {"API_KEY": api_key}

    def list_devices_raw(self, api_key):
        resp = self._http("GET", _DEVICE_BASE + "/list", self._auth(api_key))
        self._check_result(resp, "设备列表")
        arr = None
        for src in (resp, resp.get("data") or {}):
            if isinstance(src, dict):
                for k in ("devices", "deviceList", "list"):
                    if isinstance(src.get(k), list):
                        arr = src[k]
                        break
            if arr is not None:
                break
        return arr or []

    def get_detail(self, api_key, device_id):
        url = (_DEVICE_BASE + "/detail/get?checkConnected=true&deviceId="
               + urllib.parse.quote(str(device_id), safe=""))
        resp = self._http("GET", url, self._auth(api_key))
        self._check_result(resp, "设备详情")
        return resp.get("device") or resp

    def control(self, api_key, device_id, param_name, index, on):
        param = {"name": param_name}
        # index:0 会让云端返回成功但设备不执行，仅多插孔 index>0 时才发送。
        if index is not None and index > 0:
            param["index"] = index
        # content 必须用字符串 "1"/"0"，bool 的 true 不生效。
        param["content"] = "1" if on else "0"
        body = {"deviceId": device_id, "parameters": {"param": [param]}}
        resp = self._http("POST", _DEVICE_BASE + "/parameters/control",
                          self._auth(api_key), body)
        self._check_result(resp, "控制")

    # -- 云端定时 --
    def list_time_tasks(self, api_key, device_id):
        url = _TIME_TASK_URL + "?deviceId=" + urllib.parse.quote(str(device_id), safe="")
        resp = self._http("GET", url, self._auth(api_key))
        self._check_result(resp, "定时列表")
        arr = resp.get("timeTasks")
        if arr is None and isinstance(resp.get("data"), dict):
            arr = resp["data"].get("timeTasks")
        return [parse_time_task(t) for t in (arr or [])]

    def create_time_task(self, api_key, device_id, name, schedule, param_name, on):
        body = {"deviceId": device_id, "name": name or "", "scheduleType": 1,
                "taskType": 1, "status": 1, "schedule": schedule,
                "parameters": [{"name": param_name or "outletStatus",
                                "value": "1" if on else "0"}]}
        resp = self._http("POST", _TIME_TASK_URL, self._auth(api_key), body)
        self._check_result(resp, "新建定时")
        task = resp.get("timeTask")
        if task is None and isinstance(resp.get("data"), dict):
            task = resp["data"].get("timeTask")
        if not task:
            raise ApiError("新建定时: 服务端未返回任务")
        return parse_time_task(task)

    def set_time_task_status(self, api_key, task_id, status):
        resp = self._http("PUT", "%s/%s/attrs" % (_TIME_TASK_URL, task_id),
                          self._auth(api_key), {"status": int(status)})
        self._check_result(resp, "定时状态")

    def delete_time_task(self, api_key, task_id):
        resp = self._http("DELETE", "%s/%s" % (_TIME_TASK_URL, task_id),
                          self._auth(api_key))
        self._check_result(resp, "删除定时")

# -- 设备/定时数据整理 --

def _first_non_empty(obj, keys):
    for k in keys:
        v = obj.get(k)
        if v is not None and str(v) != "" and str(v) != "null":
            return str(v)
    return ""

def _parse_on(v):
    return str(v).strip().lower() in ("1", "true", "on", "open")

def summary_from_json(obj):
    dev = {"id": _first_non_empty(obj, ("id", "deviceId")),
           "name": "", "model": _first_non_empty(
               obj, ("desc", "name", "deviceDesc", "deviceName", "title")),
           "type": _first_non_empty(obj, ("type", "deviceType")),
           "connected": True, "channels": [], "readings": {}}
    # name 优先取 desc 等，model 单独取
    dev["model"] = _first_non_empty(obj, ("deviceModel", "model", "productModel"))
    if not dev["name"]:
        dev["name"] = dev["id"]
    for k in ("connected", "online", "isOnline"):
        if k in obj:
            dev["connected"] = bool(obj[k])
            break
    return dev

def apply_detail(dev, detail):
    if not detail:
        return dev
    name = _first_non_empty(detail, ("desc", "name", "deviceDesc", "deviceName", "title"))
    if name:
        dev["name"] = name
    model = _first_non_empty(detail, ("deviceModel", "model", "productModel"))
    if model:
        dev["model"] = model
    for k in ("connected", "online"):
        if k in detail:
            dev["connected"] = bool(detail[k])
            break
    params = detail.get("parameters")
    if isinstance(params, dict):
        params = [{"name": k, "value": str(v)} for k, v in params.items()]
    outlets, power_switch, readings = [], None, {}
    for p in (params or []):
        if not isinstance(p, dict):
            continue
        pname = p.get("name") or ""
        value = str(p.get("value", ""))
        index = p.get("index", -1)
        try:
            index = int(index)
        except Exception:
            index = -1
        if pname == "outletStatus":
            outlets.append({"name": pname,
                            "index": index if index >= 0 else len(outlets),
                            "on": _parse_on(value)})
        elif pname == "powerSwitch":
            if power_switch is None:
                power_switch = {"name": pname, "index": index, "on": _parse_on(value)}
            else:
                power_switch["on"] = _parse_on(value)
        elif pname in _READING_KEYS:
            readings[pname] = value
    channels = sorted(outlets, key=lambda c: c["index"]) if outlets else \
        ([power_switch] if power_switch else [])
    for i, ch in enumerate(channels):
        if len(channels) == 1:
            ch["label"] = "电源"
        elif ch["index"] < 0:
            ch["label"] = "通道 %d" % (i + 1)
        else:
            ch["label"] = "插孔 %d" % (ch["index"] + 1)
    dev["channels"] = channels
    dev["readings"] = readings
    return dev

def parse_time_task(obj):
    task = {"id": obj.get("id"), "deviceId": obj.get("deviceId") or "",
            "name": obj.get("name") or "", "schedule": obj.get("schedule") or "",
            "scheduleType": obj.get("scheduleType", 1),
            "taskType": obj.get("taskType", 1),
            "status": obj.get("status", 1),
            "paramName": "outletStatus", "paramValue": "0"}
    params = obj.get("parameters") or []
    if params and isinstance(params[0], dict):
        task["paramName"] = params[0].get("name") or task["paramName"]
        task["paramValue"] = str(params[0].get("value"))
    task["enabled"] = task["status"] == 1
    task["on"] = task["paramValue"] == "1"
    task["describe"] = describe_cron(task["schedule"])
    return task

# -- cron（Quartz 风格: 秒 分 时 日 月 周 [年]，周 1=周日..7=周六） --

def build_cron(hour, minute, repeat, dow=None, now=None):
    now = now or datetime.now()
    if repeat == "daily":
        return "0 %d %d ? * * *" % (minute, hour)
    if repeat == "weekday":
        return "0 %d %d ? * 2,3,4,5,6" % (minute, hour)
    if repeat == "weekend":
        return "0 %d %d ? * 1,7" % (minute, hour)
    if repeat == "custom":
        if not dow:
            raise ApiError("custom 重复需要 dow 列表(1=周日..7=周六)")
        days = sorted({int(d) for d in dow})
        if any(d < 1 or d > 7 for d in days):
            raise ApiError("dow 取值应为 1..7(1=周日)")
        return "0 %d %d ? * %s" % (minute, hour, ",".join(str(d) for d in days))
    if repeat == "once":
        target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if target <= now:
            target += timedelta(days=1)
        return "0 %d %d %d %d ? %d" % (minute, hour, target.day, target.month, target.year)
    raise ApiError("repeat 应为 daily/weekday/weekend/once/custom")

def cron_at(dt):
    return "%d %d %d %d %d ? %d" % (dt.second, dt.minute, dt.hour,
                                     dt.day, dt.month, dt.year)

_DOW_NAMES = ["", "周日", "周一", "周二", "周三", "周四", "周五", "周六"]

def describe_cron(schedule):
    parts = (schedule or "").strip().split()
    if len(parts) < 6:
        return schedule or ""
    try:
        hour, minute = int(parts[2]), int(parts[1])
    except Exception:
        return schedule
    dom, month, dow = parts[3], parts[4], parts[5]
    year = parts[6] if len(parts) > 6 else "*"
    if dom == "?" and dow in ("*", "?"):
        repeat = "每天"
    elif dom == "?":
        if dow == "2,3,4,5,6":
            repeat = "工作日"
        elif dow == "1,7":
            repeat = "周末"
        else:
            try:
                repeat = "每" + "、".join(_DOW_NAMES[int(d)] for d in dow.split(","))
            except Exception:
                repeat = "每周(%s)" % dow
    elif dow in ("*", "?"):
        repeat = "%s月%s日" % (month, dom)
        if year != "*":
            repeat += " %s年" % year
    else:
        repeat = "自定义"
    return "%02d:%02d %s" % (hour, minute, repeat)

# ---------------------------------------------------------------------------
# 凭据存储：AES-CTR + HMAC-SHA256（encrypt-then-mac），密钥由 API Key 派生，
# 文件权限 0600。换 API Key 后旧凭据无法解密，需重新短信登录（有意为之）。
# ---------------------------------------------------------------------------

class CredentialStore:
    def __init__(self, data_dir, api_key):
        self.dir = data_dir
        self.path = os.path.join(data_dir, "credentials.enc.json")
        self.api_key = api_key
        self.data = {}
        self._load()

    def _keys(self, salt):
        dk = hashlib.pbkdf2_hmac("sha256", self.api_key.encode(), salt,
                                 200_000, dklen=64)
        return dk[:16], dk[32:]

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                blob = json.load(f)
            salt = base64.b64decode(blob["salt"])
            nonce = base64.b64decode(blob["nonce"])
            ct = base64.b64decode(blob["ct"])
            mac = base64.b64decode(blob["mac"])
            enc_key, mac_key = self._keys(salt)
            expect = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
            if not hmac.compare_digest(mac, expect):
                self.data = {}
                return
            self.data = json.loads(aes_ctr_crypt(enc_key, nonce, ct).decode())
        except Exception:
            self.data = {}

    def save(self):
        os.makedirs(self.dir, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)
        except Exception:
            pass
        salt, nonce = os.urandom(16), os.urandom(16)
        enc_key, mac_key = self._keys(salt)
        ct = aes_ctr_crypt(enc_key, nonce,
                           json.dumps(self.data).encode())
        mac = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
        blob = {"salt": base64.b64encode(salt).decode(),
                "nonce": base64.b64encode(nonce).decode(),
                "ct": base64.b64encode(ct).decode(),
                "mac": base64.b64encode(mac).decode()}
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(blob, f)
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except Exception:
            pass

    def clear(self):
        self.data = {}
        try:
            os.remove(self.path)
        except Exception:
            pass

# ---------------------------------------------------------------------------
# 会话：登录失效时自动重新换 key 的 relogin 逻辑
# （API_KEY 失效 -> 用保存的 sessionId 重新 loginByApp 换新 key，再重试一次）
# ---------------------------------------------------------------------------

class Session:
    def __init__(self, client, store):
        self.client = client
        self.store = store
        self.lock = threading.Lock()

    @property
    def logged_in(self):
        return bool(self.store.data.get("api_key"))

    @property
    def phone(self):
        return self.store.data.get("phone", "")

    def login(self, phone, code):
        session_id, _pass_id = self.client.sms_login(phone, code)
        api_key = self.client.login_by_app(session_id)
        with self.lock:
            self.store.data = {"phone": phone, "hjq_token": session_id,
                               "api_key": api_key}
            self.store.save()

    def logout(self):
        with self.lock:
            self.store.clear()

    def _relogin(self):
        token = self.store.data.get("hjq_token", "")
        if not token:
            raise AuthError("登录已失效，请重新短信登录")
        api_key = self.client.login_by_app(token)
        with self.lock:
            self.store.data["api_key"] = api_key
            self.store.save()
        return api_key

    def with_auth(self, fn):
        api_key = self.store.data.get("api_key", "")
        if not api_key:
            api_key = self._relogin()
        try:
            return fn(api_key)
        except AuthError:
            return fn(self._relogin())

    def list_sockets(self, include_all=False):
        def run(api_key):
            devices = []
            for raw in self.client.list_devices_raw(api_key):
                dev = summary_from_json(raw)
                if not dev["id"]:
                    continue
                try:
                    apply_detail(dev, self.client.get_detail(api_key, dev["id"]))
                except AuthError:
                    raise
                except ApiError:
                    pass
                if include_all or dev["channels"]:
                    devices.append(dev)
            return devices
        return self.with_auth(run)

    def device_detail(self, device_id):
        def run(api_key):
            dev = {"id": device_id, "name": device_id, "model": "", "type": "",
                   "connected": True, "channels": [], "readings": {}}
            return apply_detail(dev, self.client.get_detail(api_key, device_id))
        return self.with_auth(run)


INDEX_HTML = '<!DOCTYPE html>\n<html lang="zh-CN">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>移动爱家 · 智能插座</title>\n<style>\n:root{--bg:#f4f6f8;--card:#fff;--text:#1c2430;--muted:#6b7686;--line:#e3e8ee;\n--accent:#0a7d4f;--accent2:#e7f4ee;--danger:#c0392b;--warn:#b7791f}\n@media(prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1b212b;--text:#e8edf3;\n--muted:#93a0b3;--line:#2a323f;--accent:#2fbf82;--accent2:#173327}}\n*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);\nfont:15px/1.55 -apple-system,"PingFang SC","Microsoft YaHei",sans-serif}\n.wrap{max-width:860px;margin:0 auto;padding:20px 16px 48px}\nh1{font-size:21px;margin:6px 0 2px}.sub{color:var(--muted);font-size:13px;margin-bottom:16px}\n.card{background:var(--card);border:1px solid var(--line);border-radius:14px;\npadding:16px;margin-bottom:14px}\nlabel{display:block;font-size:13px;color:var(--muted);margin:10px 0 4px}\ninput,select{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:10px;\nbackground:var(--bg);color:var(--text);font-size:15px}\n.row{display:flex;gap:10px}.row>*{flex:1}\nbutton{border:0;border-radius:10px;padding:10px 16px;font-size:15px;cursor:pointer;\nbackground:var(--accent2);color:var(--accent);font-weight:600}\nbutton.primary{background:var(--accent);color:#fff}\nbutton.ghost{background:transparent;color:var(--muted);border:1px solid var(--line)}\nbutton.danger{background:transparent;color:var(--danger);border:1px solid var(--line)}\nbutton:disabled{opacity:.45;cursor:default}\n.btns{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap}\n.msg{margin-top:12px;font-size:14px;min-height:1.2em}\n.msg.err{color:var(--danger)}.msg.ok{color:var(--accent)}\n.dev-head{display:flex;justify-content:space-between;align-items:baseline;gap:10px}\n.dev-name{font-size:17px;font-weight:700}\n.badge{font-size:12px;padding:2px 9px;border-radius:99px;background:var(--accent2);color:var(--accent)}\n.badge.off{background:var(--bg);color:var(--muted)}\n.readings{color:var(--muted);font-size:13px;margin:6px 0 2px}\n.chan{display:flex;justify-content:space-between;align-items:center;padding:10px 0;\nborder-top:1px solid var(--line)}\n.switch{position:relative;width:56px;height:32px;border-radius:99px;background:var(--line);\nborder:0;padding:0;flex:none}\n.switch::after{content:"";position:absolute;top:3px;left:3px;width:26px;height:26px;\nborder-radius:50%;background:#fff;transition:.18s;box-shadow:0 1px 3px rgba(0,0,0,.25)}\n.switch.on{background:var(--accent)}.switch.on::after{left:27px}\n.timer{display:flex;justify-content:space-between;align-items:center;gap:8px;\npadding:8px 0;border-top:1px solid var(--line);font-size:14px}\n.timer .ops{display:flex;gap:8px}.timer button{padding:5px 12px;font-size:13px}\ndetails{margin-top:8px}summary{cursor:pointer;color:var(--accent);font-size:14px;padding:6px 0}\n.hidden{display:none}.topbar{display:flex;justify-content:space-between;align-items:center}\n</style>\n</head>\n<body>\n<div class="wrap">\n  <h1>移动爱家 · 智能插座</h1>\n  <div class="sub">网页版控制与 API 服务 · 登录凭证只保存在本机服务器（加密存储）</div>\n\n  <div class="card" id="keyCard">\n    <div style="font-weight:700">第一步：输入本服务的 API Key</div>\n    <label>API Key（启动时设置或自动生成的那个，不是移动账号密码）</label>\n    <input id="apiKey" type="password" autocomplete="off" placeholder="X-API-Key">\n    <div class="btns"><button class="primary" id="btnKey">确认</button></div>\n    <div class="msg" id="keyMsg"></div>\n  </div>\n\n  <div class="card hidden" id="loginCard">\n    <div style="font-weight:700">第二步：移动爱家账号短信登录</div>\n    <label>手机号</label>\n    <input id="phone" inputmode="numeric" maxlength="11" placeholder="移动爱家账号手机号">\n    <label>短信验证码</label>\n    <div class="row">\n      <input id="code" inputmode="numeric" placeholder="验证码">\n      <button id="btnSend" style="flex:0 0 132px">获取验证码</button>\n    </div>\n    <div class="btns"><button class="primary" id="btnLogin">登录</button></div>\n    <div class="msg" id="loginMsg"></div>\n  </div>\n\n  <div id="mainArea" class="hidden">\n    <div class="card topbar">\n      <div id="accountInfo">已登录</div>\n      <div class="btns" style="margin:0">\n        <button id="btnRefresh">刷新</button>\n        <button class="ghost" id="btnLogout">退出账号</button>\n      </div>\n    </div>\n    <div class="msg" id="mainMsg"></div>\n    <div id="devices"></div>\n  </div>\n  <div style="text-align:right;margin-top:4px">\n    <button class="ghost hidden" id="btnClearKey" style="padding:4px 10px;font-size:12px">清除本机保存的 Key</button>\n  </div>\n</div>\n\n<script>\nconst $=id=>document.getElementById(id);\nlet apiKey=\'\';\ntry{apiKey=localStorage.getItem(\'aijia_api_key\')||\'\';\n  if(!apiKey){apiKey=sessionStorage.getItem(\'aijia_api_key\')||\'\';\n    if(apiKey)localStorage.setItem(\'aijia_api_key\',apiKey);}\n  sessionStorage.removeItem(\'aijia_api_key\');\n}catch(e){}\nif(apiKey){$(\'apiKey\').value=apiKey;$(\'btnClearKey\').classList.remove(\'hidden\');}\n\nasync function api(method,path,body){\n  const r=await fetch(path,{method,headers:{\'Content-Type\':\'application/json\',\'X-API-Key\':apiKey},\n    body:body===undefined?undefined:JSON.stringify(body)});\n  const j=await r.json().catch(()=>({ok:false,error:\'响应解析失败\'}));\n  if(!j.ok)throw new Error(j.error||(\'HTTP \'+r.status));\n  return j.data;\n}\nfunction setMsg(id,text,ok){const e=$(id);e.textContent=text||\'\';\n  e.className=\'msg \'+(text?(ok?\'ok\':\'err\'):\'\');}\nfunction esc(s){return String(s??\'\').replace(/[&<>"\']/g,c=>(\n  {\'&\':\'&amp;\',\'<\':\'&lt;\',\'>\':\'&gt;\',\'"\':\'&quot;\',"\'":\'&#39;\'}[c]));}\n\nasync function afterKey(){\n  const st=await api(\'GET\',\'/api/auth/status\');\n  $(\'keyCard\').classList.add(\'hidden\');\n  if(st.loggedIn){$(\'loginCard\').classList.add(\'hidden\');\n    $(\'mainArea\').classList.remove(\'hidden\');\n    $(\'accountInfo\').textContent=\'已登录：\'+st.phone;\n    loadDevices();\n  }else{$(\'loginCard\').classList.remove(\'hidden\');}\n}\n$(\'btnKey\').onclick=async()=>{\n  apiKey=$(\'apiKey\').value.trim();\n  if(!apiKey)return setMsg(\'keyMsg\',\'请输入 API Key\');\n  try{await api(\'GET\',\'/api/auth/status\');\n    try{localStorage.setItem(\'aijia_api_key\',apiKey);\n      sessionStorage.removeItem(\'aijia_api_key\');}catch(e){}\n    $(\'btnClearKey\').classList.remove(\'hidden\');setMsg(\'keyMsg\',\'\');\n    afterKey();\n  }catch(e){setMsg(\'keyMsg\',e.message);}\n};\nlet countdown=0;\n$(\'btnSend\').onclick=async()=>{\n  const phone=$(\'phone\').value.trim();\n  $(\'btnSend\').disabled=true;setMsg(\'loginMsg\',\'正在通过网页版验证并发送验证码…\',true);\n  try{await api(\'POST\',\'/api/auth/send-sms\',{phone});\n    setMsg(\'loginMsg\',\'验证码已发送到 \'+phone,true);\n    countdown=60;const t=setInterval(()=>{countdown--;\n      $(\'btnSend\').textContent=countdown>0?(\'重新发送(\'+countdown+\')\'):\'获取验证码\';\n      if(countdown<=0){clearInterval(t);$(\'btnSend\').disabled=false;}},1000);\n  }catch(e){setMsg(\'loginMsg\',e.message);$(\'btnSend\').disabled=false;}\n};\n$(\'btnLogin\').onclick=async()=>{\n  $(\'btnLogin\').disabled=true;setMsg(\'loginMsg\',\'正在登录…\',true);\n  try{await api(\'POST\',\'/api/auth/login\',\n      {phone:$(\'phone\').value.trim(),code:$(\'code\').value.trim()});\n    setMsg(\'loginMsg\',\'登录成功\',true);afterKey();\n  }catch(e){setMsg(\'loginMsg\',e.message);}\n  $(\'btnLogin\').disabled=false;\n};\n$(\'btnLogout\').onclick=async()=>{\n  if(!confirm(\'退出后将清除服务器保存的登录凭证，下次需要重新短信登录。确定退出吗？\'))return;\n  await api(\'POST\',\'/api/auth/logout\',{});\n  $(\'mainArea\').classList.add(\'hidden\');$(\'loginCard\').classList.remove(\'hidden\');\n};\n$(\'btnRefresh\').onclick=()=>loadDevices();\n$(\'btnClearKey\').onclick=()=>{\n  try{localStorage.removeItem(\'aijia_api_key\');\n    sessionStorage.removeItem(\'aijia_api_key\');}catch(e){}\n  apiKey=\'\';$(\'apiKey\').value=\'\';\n  $(\'btnClearKey\').classList.add(\'hidden\');\n  $(\'mainArea\').classList.add(\'hidden\');\n  $(\'loginCard\').classList.add(\'hidden\');\n  $(\'keyCard\').classList.remove(\'hidden\');\n  setMsg(\'keyMsg\',\'已清除本机保存的 Key\',true);\n};\n\nconst READINGS=[[\'volts\',\'电压\',\'V\'],[\'current\',\'电流\',\'A\'],\n  [\'power\',\'功率\',\'W\'],[\'powerConsumption\',\'用电\',\'kWh\']];\n\nasync function loadDevices(){\n  setMsg(\'mainMsg\',\'加载中…\',true);\n  try{\n    const devs=await api(\'GET\',\'/api/devices\');\n    setMsg(\'mainMsg\',devs.length?\'\':\'没有找到智能插座，请确认账号下已绑定 AndLink 插座\');\n    $(\'devices\').innerHTML=devs.map(devHtml).join(\'\');\n    devs.forEach(d=>{bindDevice(d);loadTimers(d.id);});\n  }catch(e){setMsg(\'mainMsg\',e.message);}\n}\nfunction devHtml(d){\n  const r=READINGS.filter(([k])=>d.readings&&d.readings[k]!==undefined)\n    .map(([k,label,u])=>label+\' \'+esc(d.readings[k])+u).join(\' · \');\n  const chans=(d.channels||[]).map(c=>\n    \'<div class="chan"><span>\'+esc(c.label)+\n    \' <span style="color:var(--muted)">\'+(c.on?\'已开启\':\'已关闭\')+\'</span></span>\'+\n    \'<button class="switch\'+(c.on?\' on\':\'\')+\'" data-dev="\'+esc(d.id)+\n    \'" data-name="\'+esc(c.name)+\'" data-index="\'+c.index+\n    \'" data-on="\'+(c.on?\'1\':\'0\')+\'" \'+(d.connected?\'\':\'disabled\')+\n    \' aria-label="开关"></button></div>\').join(\'\');\n  return \'<div class="card"><div class="dev-head"><span class="dev-name">\'+\n    esc(d.name)+\'</span><span class="badge\'+(d.connected?\'\':\' off\')+\'">\'+\n    (d.connected?\'● 在线\':\'○ 离线\')+\'</span></div>\'+\n    (r?\'<div class="readings">\'+r+\'</div>\':\'\')+\n    (d.model?\'<div class="readings">型号 \'+esc(d.model)+\'</div>\':\'\')+\n    chans+\n    \'<details><summary>定时与倒计时</summary>\'+\n    \'<div id="timers-\'+esc(d.id)+\'">加载中…</div>\'+\n    \'<label>新增定时</label><div class="row">\'+\n    \'<input type="time" id="t-time-\'+esc(d.id)+\'">\'+\n    \'<select id="t-repeat-\'+esc(d.id)+\'"><option value="daily">每天</option>\'+\n    \'<option value="weekday">工作日</option><option value="weekend">周末</option>\'+\n    \'<option value="once">仅一次</option></select>\'+\n    \'<select id="t-on-\'+esc(d.id)+\'"><option value="1">到点开启</option>\'+\n    \'<option value="0">到点关闭</option></select></div>\'+\n    \'<div class="btns"><button data-addtimer="\'+esc(d.id)+\'">添加定时</button></div>\'+\n    \'<label>倒计时（分钟后）</label><div class="row">\'+\n    \'<input type="number" min="1" id="cd-min-\'+esc(d.id)+\'" placeholder="例如 30">\'+\n    \'<select id="cd-on-\'+esc(d.id)+\'"><option value="0">到点关闭</option>\'+\n    \'<option value="1">到点开启</option></select></div>\'+\n    \'<div class="btns"><button data-countdown="\'+esc(d.id)+\'">开始倒计时</button></div>\'+\n    \'<div class="readings">定时保存在移动爱家云端，与官方 App 同步，手机关机也会按点执行。</div>\'+\n    \'</details></div>\';\n}\nfunction bindDevice(d){\n  document.querySelectorAll(\'.switch[data-dev="\'+CSS.escape(d.id)+\'"]\')\n    .forEach(btn=>btn.onclick=async()=>{\n      btn.disabled=true;\n      try{await api(\'POST\',\'/api/devices/\'+encodeURIComponent(d.id)+\'/power\',\n        {on:btn.dataset.on!==\'1\',paramName:btn.dataset.name,\n         index:Number(btn.dataset.index)});\n        setTimeout(loadDevices,600);\n      }catch(e){setMsg(\'mainMsg\',e.message);btn.disabled=false;}\n    });\n  const add=document.querySelector(\'[data-addtimer="\'+CSS.escape(d.id)+\'"]\');\n  if(add)add.onclick=async()=>{\n    const time=$(\'t-time-\'+d.id).value;\n    if(!time)return setMsg(\'mainMsg\',\'请先选时间\');\n    try{await api(\'POST\',\'/api/devices/\'+encodeURIComponent(d.id)+\'/timers\',\n      {time,repeat:$(\'t-repeat-\'+d.id).value,on:$(\'t-on-\'+d.id).value===\'1\'});\n      loadTimers(d.id);setMsg(\'mainMsg\',\'定时已创建\',true);\n    }catch(e){setMsg(\'mainMsg\',e.message);}\n  };\n  const cd=document.querySelector(\'[data-countdown="\'+CSS.escape(d.id)+\'"]\');\n  if(cd)cd.onclick=async()=>{\n    const minutes=Number($(\'cd-min-\'+d.id).value);\n    if(!minutes||minutes<=0)return setMsg(\'mainMsg\',\'请输入大于 0 的分钟数\');\n    try{await api(\'POST\',\'/api/devices/\'+encodeURIComponent(d.id)+\'/countdown\',\n      {minutes,on:$(\'cd-on-\'+d.id).value===\'1\'});\n      loadTimers(d.id);setMsg(\'mainMsg\',\'倒计时已保存到云端定时\',true);\n    }catch(e){setMsg(\'mainMsg\',e.message);}\n  };\n}\nasync function loadTimers(devId){\n  const box=$(\'timers-\'+devId);if(!box)return;\n  try{\n    const tasks=await api(\'GET\',\'/api/devices/\'+encodeURIComponent(devId)+\'/timers\');\n    box.innerHTML=tasks.length?tasks.map(t=>\n      \'<div class="timer"><span>\'+esc(t.describe)+\' · \'+(t.on?\'开启\':\'关闭\')+\n      (t.enabled?\'\':\'（已停用）\')+\'</span><span class="ops">\'+\n      \'<button data-toggle="\'+t.id+\'" data-en="\'+(t.enabled?\'1\':\'0\')+\'">\'+\n      (t.enabled?\'停用\':\'启用\')+\'</button>\'+\n      \'<button class="danger" data-del="\'+t.id+\'">删除</button></span></div>\'\n    ).join(\'\'):\'<div class="readings">还没有定时任务</div>\';\n    box.querySelectorAll(\'[data-toggle]\').forEach(b=>b.onclick=async()=>{\n      try{await api(\'PUT\',\'/api/timers/\'+b.dataset.toggle+\'/status\',\n        {enabled:b.dataset.en!==\'1\'});loadTimers(devId);}\n      catch(e){setMsg(\'mainMsg\',e.message);}});\n    box.querySelectorAll(\'[data-del]\').forEach(b=>b.onclick=async()=>{\n      if(!confirm(\'确认删除这个定时？\'))return;\n      try{await api(\'DELETE\',\'/api/timers/\'+b.dataset.del);loadTimers(devId);}\n      catch(e){setMsg(\'mainMsg\',e.message);}});\n  }catch(e){box.innerHTML=\'<div class="readings">定时加载失败：\'+esc(e.message)+\'</div>\';}\n}\nif(apiKey){afterKey().catch(()=>{});}\n</script>\n</body>\n</html>\n'

# ---------------------------------------------------------------------------
# HTTP 服务
# ---------------------------------------------------------------------------

class App:
    def __init__(self, api_key, data_dir, client=None):
        self.api_key = api_key
        self.client = client or AndlinkClient()
        self.store = CredentialStore(data_dir, api_key)
        self.session = Session(self.client, self.store)
        self._sms_last = {}
        self._sms_lock = threading.Lock()

    def check_api_key(self, provided):
        return bool(provided) and hmac.compare_digest(provided, self.api_key)

    def send_sms_guarded(self, phone):
        now = time.time()
        with self._sms_lock:
            last = self._sms_last.get(phone, 0)
            if now - last < 60:
                raise ApiError("发送太频繁，请 %d 秒后再试" % int(60 - (now - last)))
            self._sms_last[phone] = now
        self.client.send_sms(phone)

_PHONE_RE = re.compile(r"^1\d{10}$")

def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "AijiaSocketWeb/1.0"

        def log_message(self, fmt, *args):
            pass

        # -- 工具 --
        def _send(self, code, body, content_type="application/json; charset=utf-8"):
            if isinstance(body, (dict, list)):
                body = json.dumps(body, ensure_ascii=False).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _ok(self, data=None):
            self._send(200, {"ok": True, "data": data})

        def _err(self, code, message):
            self._send(code, {"ok": False, "error": message})

        def _read_json(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > 65536:
                raise ApiError("请求体过大")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            try:
                return json.loads(raw.decode("utf-8"))
            except Exception:
                raise ApiError("请求体不是合法 JSON")

        def _authed(self):
            return app.check_api_key(self.headers.get("X-API-Key", ""))

        # -- 路由 --
        def do_GET(self):
            self._route("GET")

        def do_POST(self):
            self._route("POST")

        def do_PUT(self):
            self._route("PUT")

        def do_DELETE(self):
            self._route("DELETE")

        def _route(self, method):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            query = urllib.parse.parse_qs(parsed.query)
            try:
                if path == "/" and method == "GET":
                    return self._send(200, INDEX_HTML, "text/html; charset=utf-8")
                if path == "/api/health" and method == "GET":
                    return self._ok({"service": "aijia-socket-web",
                                     "loggedIn": app.session.logged_in})
                if not path.startswith("/api/"):
                    return self._err(404, "not found")
                if not self._authed():
                    return self._err(401, "未授权：请带正确的 X-API-Key 请求头")
                body = self._read_json() if method in ("POST", "PUT") else {}
                self._api(method, path, query, body)
            except AuthError as e:
                self._err(401, str(e))
            except ApiError as e:
                self._err(400, str(e))
            except BrokenPipeError:
                pass
            except Exception as e:
                self._err(500, "内部错误: %s" % e)

        def _api(self, method, path, query, body):
            s = app.session
            seg = [urllib.parse.unquote(x) for x in path.split("/") if x]
            # seg[0] == 'api'
            if seg == ["api", "auth", "status"] and method == "GET":
                phone = s.phone
                masked = (phone[:3] + "****" + phone[-4:]) if len(phone) == 11 else phone
                return self._ok({"loggedIn": s.logged_in, "phone": masked})
            if seg == ["api", "auth", "send-sms"] and method == "POST":
                phone = str(body.get("phone", "")).strip()
                if not _PHONE_RE.match(phone):
                    raise ApiError("请输入 11 位手机号")
                app.send_sms_guarded(phone)
                return self._ok({"sent": True})
            if seg == ["api", "auth", "login"] and method == "POST":
                phone = str(body.get("phone", "")).strip()
                code = str(body.get("code", "")).strip()
                if not _PHONE_RE.match(phone):
                    raise ApiError("请输入 11 位手机号")
                if not code:
                    raise ApiError("请输入短信验证码")
                s.login(phone, code)
                return self._ok({"loggedIn": True})
            if seg == ["api", "auth", "logout"] and method == "POST":
                s.logout()
                return self._ok({"loggedIn": False})
            if seg == ["api", "devices"] and method == "GET":
                include_all = query.get("all", ["0"])[0] in ("1", "true")
                return self._ok(s.list_sockets(include_all=include_all))
            if len(seg) == 3 and seg[1] == "devices" and method == "GET":
                return self._ok(s.device_detail(seg[2]))
            if len(seg) == 4 and seg[1] == "devices" and seg[3] == "power" \
                    and method == "POST":
                if "on" not in body:
                    raise ApiError("缺少 on 字段(true/false)")
                index = body.get("index", body.get("channelIndex", -1))
                param = body.get("paramName") or "outletStatus"
                s.with_auth(lambda k: app.client.control(
                    k, seg[2], param, int(index), bool(body["on"])))
                return self._ok({"deviceId": seg[2], "on": bool(body["on"])})
            if len(seg) == 4 and seg[1] == "devices" and seg[3] == "timers":
                if method == "GET":
                    return self._ok(s.with_auth(
                        lambda k: app.client.list_time_tasks(k, seg[2])))
                if method == "POST":
                    schedule = body.get("schedule")
                    if not schedule:
                        t = str(body.get("time", ""))
                        m = re.match(r"^(\d{1,2}):(\d{2})$", t)
                        if not m:
                            raise ApiError("time 应为 HH:MM，或直接给 schedule(cron)")
                        schedule = build_cron(int(m.group(1)), int(m.group(2)),
                                              body.get("repeat", "daily"),
                                              body.get("dow"))
                    name = body.get("name") or ("on" if body.get("on") else "off")
                    task = s.with_auth(lambda k: app.client.create_time_task(
                        k, seg[2], name, schedule,
                        body.get("paramName") or "outletStatus",
                        bool(body.get("on"))))
                    return self._ok(task)
            if len(seg) == 4 and seg[1] == "devices" and seg[3] == "countdown" \
                    and method == "POST":
                minutes = int(body.get("minutes", 0))
                if minutes <= 0:
                    raise ApiError("minutes 应大于 0")
                on = bool(body.get("on"))
                schedule = cron_at(datetime.now() + timedelta(minutes=minutes))
                task = s.with_auth(lambda k: app.client.create_time_task(
                    k, seg[2], "on" if on else "off", schedule,
                    body.get("paramName") or "outletStatus", on))
                return self._ok(task)
            if len(seg) == 4 and seg[1] == "timers" and seg[3] == "status" \
                    and method == "PUT":
                enabled = body.get("enabled")
                status = body.get("status")
                if status is None:
                    if enabled is None:
                        raise ApiError("缺少 enabled 或 status 字段")
                    status = 1 if enabled else 0
                s.with_auth(lambda k: app.client.set_time_task_status(
                    k, seg[2], int(status)))
                return self._ok({"id": seg[2], "status": int(status)})
            if len(seg) == 3 and seg[1] == "timers" and method == "DELETE":
                s.with_auth(lambda k: app.client.delete_time_task(k, seg[2]))
                return self._ok({"deleted": seg[2]})
            return self._err(404, "接口不存在: %s %s" % (method, path))

    return Handler

def load_or_create_api_key(data_dir):
    env_key = os.environ.get("AIJIA_API_KEY", "").strip()
    if env_key:
        return env_key
    os.makedirs(data_dir, exist_ok=True)
    path = os.path.join(data_dir, "api_key.txt")
    try:
        with open(path, "r", encoding="utf-8") as f:
            key = f.read().strip()
            if key:
                return key
    except Exception:
        pass
    key = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key + "\n")
    print("已生成 API Key 并保存到 %s" % path)
    print("API Key: %s" % key)
    return key

def main():
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8765"))
    data_dir = os.environ.get(
        "AIJIA_DATA_DIR",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
    api_key = load_or_create_api_key(data_dir)
    app = App(api_key, data_dir)
    server = ThreadingHTTPServer((host, port), make_handler(app))
    print("移动爱家插座网页版已启动: http://%s:%d/" % (host, port))
    print("API 鉴权: 请求头 X-API-Key（见 README）")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("警告: 当前监听非本机地址，请确保前面有 HTTPS 反代或仅内网/VPN 可达，"
              "不要裸 http 暴露公网。")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
