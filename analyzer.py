"""محرّك مراجعة دفاعي محلي من SMART TIME."""

from __future__ import annotations

import ipaddress

import json

import re

from urllib.parse import urlsplit

_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+\Z", re.ASCII)

_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

def _json(text):
    def distinct(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("JSON فيه مفاتيح مكررة.")
            result[key] = value
        return result
    try:
        result = json.loads(text, object_pairs_hook=distinct)
    except (json.JSONDecodeError, RecursionError):
        raise ValueError("JSON غير صالح.") from None
    if not isinstance(result, dict):
        raise ValueError("المطلوب كائن JSON.")
    return result

def _parse(text):
    """Read a single response as saved text, or headers in a JSON envelope."""
    headers = {}
    context = {}

    def add(name, value):
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
            raise ValueError("اسم ترويسة HTTP غير صالح.")
        if not isinstance(value, str) or _CTRL.search(value):
            raise ValueError("قيمة ترويسة HTTP غير صالحة.")
        headers.setdefault(name.lower(), []).append(value.strip(" \t"))

    if text.lstrip().startswith(("{", "[")):
        obj = _json(text)
        raw = obj.get("headers", obj)
        if "headers" in obj:
            context = {key: val for key, val in obj.items() if key != "headers"}
        if not isinstance(raw, dict):
            raise ValueError("الحقل headers لازم يكون كائن JSON.")
        for name, values in raw.items():
            if not isinstance(values, list):
                values = [values]
            for value in values:
                add(name, value)
        return headers, context

    lines = text.lstrip("\r\n").split("\n")
    if lines and re.fullmatch(r"HTTP/\d+(?:\.\d+)?[ \t]+[1-5]\d\d(?:[ \t]+[^\r\n]*)?\r?", lines[0]):
        lines = lines[1:]
    for line in lines:
        if line.endswith("\r"):
            line = line[:-1]
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep:
            raise ValueError("كل سطر لازم يكون ترويسة بصيغة Name: value.")
        add(name, value)
    if not headers and not text.strip():
        raise ValueError("المدخل فارغ؛ استخدم {} لعينة بلا ترويسات.")
    return headers, context

def _add(out, severity, message, fix=None):
    finding = {"severity": severity, "message": message}
    if fix:
        finding["fix"] = fix
    out.append(finding)

def _result(title, out, **details):
    return {"summary": f"{title}: {len(out)} ملاحظة في العينة.", "findings": out, "details": details}

def _headers(headers, _):
    findings = []
    base = ("content-security-policy", "strict-transport-security",
            "x-content-type-options", "referrer-policy")
    missing = [key for key in base if not any(headers.get(key, []))]
    for key in missing:
        _add(findings, "info", f"الترويسة {key} غير موجودة في العينة.",
             "قيّمها حسب نوع الرد والسياق؛ غيابها وحده لا يثبت وجود ثغرة.")
    for key in ("server", "x-powered-by"):
        if any(headers.get(key, [])):
            _add(findings, "low", f"الترويسة {key} موجودة وقد تكشف تفاصيل تقنية.",
                 "قلّل التفاصيل المعلنة إذا ما تحتاجها للتشغيل.")
    single_policy_headers = ("strict-transport-security", "x-content-type-options",
                             "x-frame-options", "access-control-allow-origin")
    for key in single_policy_headers:
        if len(headers.get(key, [])) > 1:
            _add(findings, "low", f"الترويسة {key} مكررة.",
                 "راجع التطبيق والوكيل العكسي لتحديد الترويسة في مكان واحد.")
    nosniff = headers.get("x-content-type-options", [])
    if len(nosniff) == 1 and nosniff[0].lower() != "nosniff":
        _add(findings, "low", "قيمة X-Content-Type-Options ليست nosniff بشكل واضح.",
             "استخدم قيمة nosniff واحدة مع Content-Type صحيح.")
    return _result("جرد الترويسات", findings, header_fields=len(headers), missing_baseline=missing)

def audit(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 1_000_000:
        raise ValueError("أدخل عينة نصية لا تتجاوز مليون محرف.")
    return _headers(*_parse(text))
