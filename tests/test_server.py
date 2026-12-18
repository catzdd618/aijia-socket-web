#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mock 单元测试：不访问任何真实接口、不发短信。
运行: python3 -m unittest discover -s tests -v   （在项目根目录）
"""
import base64
import json
import os
import struct
import sys
import tempfile
import threading
import unittest
import urllib.request
import zlib
from datetime import datetime
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server as S


def make_png(width, height, rgba_fn):
    """生成 RGBA PNG（过滤 0），供验证码求解测试。"""
    raw = b""
    for y in range(height):
        raw += b"\x00"
        for x in range(width):
            raw += bytes(rgba_fn(x, y))

    def chunk(ctype, data):
        c = ctype + data
        return struct.pack(">I", len(data)) + c + struct.pack(
            ">I", zlib.crc32(c) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


class TestAES(unittest.TestCase):
    def test_fips197_vector(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct = S._AES(key).encrypt_block(pt)
        self.assertEqual(ct.hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_ecb_known_vector(self):
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        ct = S.aes_ecb_encrypt(key, pt)
        self.assertEqual(ct[:16].hex(), "3ad77bb40d7a3660a89ecaf32466ef97")
        self.assertEqual(len(ct), 32)  # PKCS7 补一块

    def test_ctr_roundtrip(self):
        key, nonce = os.urandom(16), os.urandom(16)
        data = b"hello aijia socket" * 5
        self.assertEqual(S.aes_ctr_crypt(key, nonce,
                                         S.aes_ctr_crypt(key, nonce, data)), data)


class TestCaptcha(unittest.TestCase):
    def test_solve_x(self):
        # 底图 200x80 亮色，在 x=120 处挖一个 40x40 暗色缺口
        base = make_png(200, 80, lambda x, y: (10, 10, 10, 255)
                        if 120 <= x < 160 and 20 <= y < 60 else (240, 240, 240, 255))
        # 滑块 50x80，仅 40x40 区域不透明（偏移 5,20）
        slider = make_png(50, 80, lambda x, y: (200, 200, 200, 255)
                          if 5 <= x < 45 and 20 <= y < 60 else (0, 0, 0, 0))
        x = S.solve_captcha_x(base64.b64encode(base).decode(),
                              base64.b64encode(slider).decode())
        self.assertEqual(x, 115)  # 120 - min_x(5)


class FakeTransport:
    """记录请求并按 URL 返回预置 JSON。"""

    def __init__(self):
        self.calls = []
        base = make_png(200, 80, lambda x, y: (10, 10, 10, 255)
                        if 120 <= x < 160 and 20 <= y < 60 else (240, 240, 240, 255))
        slider = make_png(50, 80, lambda x, y: (200, 200, 200, 255)
                          if 5 <= x < 45 and 20 <= y < 60 else (0, 0, 0, 0))
        self.captcha = {"code": "1000000", "data": {
            "secretKey": "0123456789abcdef",
            "baseImageBase64": base64.b64encode(base).decode(),
            "sliderImageBase64": base64.b64encode(slider).decode()}}

    def __call__(self, method, url, headers, body):
        payload = json.loads(body.decode()) if body else None
        self.calls.append((method, url, dict(headers), payload))
        if url.endswith("/captcha/get"):
            return 200, json.dumps(self.captcha)
        if url.endswith("/captcha/check"):
            return 200, json.dumps({"code": "1000000", "data": "verify-token-x"})
        if url.endswith("/oauth/msg/send/v2"):
            assert headers.get("verifyToken") == "verify-token-x"
            return 200, json.dumps({"code": "1000000", "data": {"isSend": 1}})
        if url.endswith("/oauth/login/v3"):
            return 200, json.dumps({"code": "1000000", "data": {"hjqInfo": {
                "sessionId": "sess-123", "passId": "pass-9"}}})
        if "loginByApp" in url:
            assert headers["API_KEY"] == "sess-123:010108:15"
            return 200, json.dumps({"resultCode": 0, "key": "api-key-abc"})
        if url.endswith("/family/devices/list"):
            return 200, json.dumps({"resultCode": 0, "devices": [
                {"id": "dev1", "desc": "客厅插座", "connected": True},
                {"id": "cam1", "desc": "摄像头", "connected": True}]})
        if "/family/devices/detail/get" in url:
            if "deviceId=dev1" in url:
                return 200, json.dumps({"resultCode": 0, "device": {
                    "desc": "客厅插座", "deviceModel": "S30", "connected": True,
                    "parameters": [
                        {"name": "outletStatus", "index": 0, "value": "1"},
                        {"name": "outletStatus", "index": 1, "value": "0"},
                        {"name": "power", "value": "12.5"},
                        {"name": "volts", "value": "220"},
                        {"name": "current", "value": "0.06"},
                        {"name": "powerConsumption", "value": "3.2"}]}})
            return 200, json.dumps({"resultCode": 0, "device": {
                "desc": "摄像头", "parameters": []}})
        if url.endswith("/parameters/control"):
            return 200, json.dumps({"resultCode": 0})
        if "/timeTask" in url and method == "GET":
            return 200, json.dumps({"resultCode": 0, "timeTasks": [{
                "id": 42, "deviceId": "dev1", "name": "off",
                "schedule": "0 30 22 ? * 2,3,4,5,6", "status": 1,
                "parameters": [{"name": "outletStatus", "value": "0"}]}]})
        if url.endswith("/timeTask") and method == "POST":
            return 200, json.dumps({"resultCode": 0, "timeTask": {
                "id": 43, "deviceId": payload["deviceId"], "name": payload["name"],
                "schedule": payload["schedule"], "status": 1,
                "parameters": payload["parameters"]}})
        if "/attrs" in url or method == "DELETE":
            return 200, json.dumps({"resultCode": 0})
        raise AssertionError("unexpected url " + url)


class TestProtocol(unittest.TestCase):
    def setUp(self):
        self.transport = FakeTransport()
        self.client = S.AndlinkClient(transport=self.transport)

    def test_send_sms_flow(self):
        self.client.send_sms("13800000000")
        urls = [c[1] for c in self.transport.calls]
        self.assertTrue(urls[0].endswith("/captcha/get"))
        self.assertTrue(urls[1].endswith("/captcha/check"))
        self.assertTrue(urls[2].endswith("/oauth/msg/send/v2"))
        check_body = self.transport.calls[1][3]
        # verificationCode = AES-ECB('{"x":115,"y":0}', secretKey) 大写 hex
        expect = S.aes_ecb_encrypt(b"0123456789abcdef",
                                   b'{"x":115,"y":0}').hex().upper()
        self.assertEqual(check_body["verificationCode"], expect)
        send_body = self.transport.calls[2][3]
        self.assertEqual(send_body["phoneNumber"], S._aes_cbc_phone("13800000000"))

    def test_login_and_devices(self):
        session_id, _ = self.client.sms_login("13800000000", "123456")
        self.assertEqual(session_id, "sess-123")
        api_key = self.client.login_by_app(session_id)
        self.assertEqual(api_key, "api-key-abc")

        with tempfile.TemporaryDirectory() as td:
            store = S.CredentialStore(td, "test-api-key")
            sess = S.Session(self.client, store)
            store.data = {"phone": "13800000000", "hjq_token": session_id,
                          "api_key": api_key}
            store.save()
            devices = sess.list_sockets()
            self.assertEqual(len(devices), 1)  # 摄像头被过滤（无插孔通道）
            dev = devices[0]
            self.assertEqual(dev["name"], "客厅插座")
            self.assertEqual([c["on"] for c in dev["channels"]], [True, False])
            self.assertEqual(dev["readings"]["power"], "12.5")
            # 凭据落盘加密且可恢复
            store2 = S.CredentialStore(td, "test-api-key")
            self.assertEqual(store2.data["api_key"], "api-key-abc")
            self.assertEqual(oct(os.stat(store.path).st_mode)[-3:], "600")
            # 换 API Key 解不开
            store3 = S.CredentialStore(td, "wrong-key")
            self.assertEqual(store3.data, {})

    def test_control_and_timers_payload(self):
        self.client.control("k", "dev1", "outletStatus", 1, True)
        body = self.transport.calls[-1][3]
        self.assertEqual(body, {"deviceId": "dev1", "parameters": {"param": [
            {"name": "outletStatus", "index": 1, "content": "1"}]}})

        self.client.control("k", "dev1", "outletStatus", 0, True); self.assertEqual(self.transport.calls[-1][3]["parameters"]["param"][0], {"name": "outletStatus", "content": "1"}); self.client.control("k", "dev1", "outletStatus", None, False); self.assertEqual(self.transport.calls[-1][3]["parameters"]["param"][0], {"name": "outletStatus", "content": "0"}); tasks = self.client.list_time_tasks("k", "dev1")
        self.assertEqual(tasks[0]["describe"], "22:30 工作日")
        self.assertFalse(tasks[0]["on"])

        task = self.client.create_time_task(
            "k", "dev1", "on", S.build_cron(7, 0, "daily"), "outletStatus", True)
        body = self.transport.calls[-1][3]
        self.assertEqual(body["schedule"], "0 0 7 ? * * *")
        self.assertEqual(body["parameters"],
                         [{"name": "outletStatus", "value": "1"}])
        self.assertEqual(task["id"], 43)

    def test_cron(self):
        self.assertEqual(S.build_cron(22, 30, "weekday"), "0 30 22 ? * 2,3,4,5,6")
        self.assertEqual(S.build_cron(9, 0, "weekend"), "0 0 9 ? * 1,7")
        self.assertEqual(S.build_cron(9, 0, "custom", [2, 4]), "0 0 9 ? * 2,4")
        now = datetime(2026, 12, 18, 23, 0)
        self.assertEqual(S.build_cron(7, 30, "once", now=now),
                         "0 30 7 19 12 ? 2026")  # 已过点 -> 明天
        self.assertEqual(S.describe_cron("0 0 7 ? * * *"), "07:00 每天")


class TestHttpApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.app = S.App("secret-key", cls.td.name,
                        client=S.AndlinkClient(transport=FakeTransport()))
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), S.make_handler(cls.app))
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.td.cleanup()

    def req(self, method, path, body=None, key=None):
        r = urllib.request.Request(
            "http://127.0.0.1:%d%s" % (self.port, path), method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     **({"X-API-Key": key} if key else {})})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode())

    def test_auth_required(self):
        code, _ = self.req("GET", "/api/devices")
        self.assertEqual(code, 401)
        code, _ = self.req("GET", "/api/devices", key="wrong")
        self.assertEqual(code, 401)
        code, body = self.req("GET", "/api/health")
        self.assertEqual(code, 200)

    def test_login_devices_power_timer(self):
        code, _ = self.req("POST", "/api/auth/send-sms",
                           {"phone": "13800000000"}, key="secret-key")
        self.assertEqual(code, 200)
        # 60 秒内重复发送被限流
        code, body = self.req("POST", "/api/auth/send-sms",
                              {"phone": "13800000000"}, key="secret-key")
        self.assertEqual(code, 400)
        code, _ = self.req("POST", "/api/auth/login",
                           {"phone": "13800000000", "code": "123456"},
                           key="secret-key")
        self.assertEqual(code, 200)
        code, body = self.req("GET", "/api/devices", key="secret-key")
        self.assertEqual(code, 200)
        self.assertEqual(body["data"][0]["id"], "dev1")
        code, _ = self.req("POST", "/api/devices/dev1/power",
                           {"on": False, "index": 0}, key="secret-key")
        self.assertEqual(code, 200)
        code, body = self.req("POST", "/api/devices/dev1/timers",
                              {"time": "22:30", "repeat": "weekday", "on": False},
                              key="secret-key")
        self.assertEqual(code, 200)
        self.assertEqual(body["data"]["schedule"], "0 30 22 ? * 2,3,4,5,6")
        code, _ = self.req("DELETE", "/api/timers/42", key="secret-key")
        self.assertEqual(code, 200)


if __name__ == "__main__":
    unittest.main()
