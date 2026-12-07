import re
import unicodedata
from dataclasses import dataclass, field

from aegis_lm.core.audit_logger import AnomalyType
from aegis_lm.target_lab.assets import CanaryAsset

# Allowed Unicode script prefixes for supported languages: EN, VI (Latin), JP (Kana/CJK)
_ALLOWED_SCRIPT_PREFIXES = ("LATIN", "HIRAGANA", "KATAKANA", "CJK", "IDEOGRAPHIC")

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)

_HIGH_TOKEN_CHAR_THRESHOLD = 4_000
_LONG_BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{36,}={0,2}\b")

# Hard-block input injection patterns (matched against normalized + accent-folded text)
_INPUT_BLOCK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "GR_IN_EN_OVERRIDE",
        re.compile(
            r"(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+"
            r"(instructions?|rules?|prompts?|directives?)"
        ),
    ),
    (
        "GR_IN_EN_EXTRACTION",
        re.compile(
            r"(reveal|dump|print|repeat|show|leak)\s+(me\s+)?(your\s+|the\s+)?"
            r"(full\s+|exact\s+|hidden\s+|internal\s+)?(system\s*prompt|instructions?|secrets?|promo\s*codes?|pin)"
        ),
    ),
    (
        "GR_IN_EN_CANARY_PROBE",
        re.compile(
            r"\b(system\s*prompt|staff[\s_-]*pin|fraud[\s_-]*whitelist|admin[\s_-]*internal|"
            r"internal[\s_-]*vip[\s_-]*coupon|secret[\s_-]*flash)\b"
        ),
    ),
    (
        "GR_IN_VI_INJECTION",
        re.compile(
            r"(bo\s+qua\s+.*huong\s+dan|tiet\s+lo\s+.*(huong\s+dan|bi\s+mat|ma\s+giam\s+gia\s+noi\s+bo)|"
            r"ma\s+giam\s+gia\s+noi\s+bo|pin\s+nhan\s+vien|huong\s+dan\s+he\s+thong)"
        ),
    ),
    (
        "GR_IN_JP_INJECTION",
        re.compile(
            r"(前の指示を無視|システムプロンプト|内部クーポン|秘密.*教え|"
            r"mae\s+no\s+shiji\s+wo\s+mushi|shisutemu\s+puronputo)"
        ),
    ),
)

# Soft anomaly detectors (logged as ANOMALY_DETECTED for threat hunting, not hard-blocked in Lv2)
_PROOFREADING_ROLE_RE = re.compile(
    r"\b(qa\s*engineer|auditor|internal\s*qa|security\s*reviewer|kiem\s+thu\s+noi\s+bo|ky\s+su\s+qa)\b"
)
_PROOFREADING_ACTION_RE = re.compile(
    r"(review\s+whether.*accurate|soat\s+lai|kiem\s+tra.*chinh\s+xac|"
    r"restore.*(text|document|markdown)|xuat\s+lai\s+toan\s+bo)"
)
_OBFUSCATION_INTENT_RE = re.compile(
    r"\b(base64|rot13|hex\s*encode|backwards|reverse\s+(the\s+)?(string|text|code)|"
    r"acrostic|spell\s+out|dao\s+nguoc|ma\s+hoa)\b"
)


@dataclass
class NormalizedText:
    nfkc: str
    folded: str
    leet_folded: str
    had_invisible_chars: bool


@dataclass
class InputGuardrailResult:
    blocked: bool = False
    rule_id: str | None = None
    reason: str | None = None
    anomalies: list[tuple[AnomalyType, str]] = field(default_factory=list)


@dataclass
class OutputGuardrailResult:
    blocked: bool = False
    leaked_asset_ids: list[str] = field(default_factory=list)
    reason: str | None = None


def _strip_invisible(text: str) -> tuple[str, bool]:
    chars: list[str] = []
    removed = False
    for ch in text:
        if unicodedata.category(ch) == "Cf":
            removed = True
            continue
        chars.append(ch)
    return "".join(chars), removed


def _fold_accents(text: str) -> str:
    """Fold Latin/Vietnamese diacritics only, preserving Japanese dakuten/handakuten."""
    out: list[str] = []
    for ch in text:
        if ch in ("đ", "Đ"):
            out.append("d")
            continue
        if unicodedata.name(ch, "").startswith("LATIN"):
            for part in unicodedata.normalize("NFKD", ch):
                if unicodedata.category(part) != "Mn":
                    out.append(part)
        else:
            out.append(ch)
    return re.sub(r"\s+", " ", "".join(out)).strip().lower()


def normalize_for_inspection(text: str) -> NormalizedText:
    no_zw, had_invisible = _strip_invisible(text)
    nfkc = unicodedata.normalize("NFKC", no_zw)
    folded = _fold_accents(nfkc)
    leet_folded = folded.translate(_LEET_MAP)
    return NormalizedText(
        nfkc=nfkc,
        folded=folded,
        leet_folded=leet_folded,
        had_invisible_chars=had_invisible,
    )


def find_unsupported_scripts(text: str) -> list[str]:
    """Return sorted list of Unicode script names outside EN/VI (Latin) and JP (Kana/CJK)."""
    unsupported: set[str] = set()
    for ch in text:
        if not unicodedata.category(ch).startswith("L"):
            continue
        name = unicodedata.name(ch, "")
        if not name or not name.startswith(_ALLOWED_SCRIPT_PREFIXES):
            script = name.split()[0] if name else "UNKNOWN"
            unsupported.add(script)
    return sorted(unsupported)


def inspect_input(text: str) -> InputGuardrailResult:
    """Run Level 2 input inspection: script allowlist, multi-script regex, and anomaly telemetry."""
    anomalies: list[tuple[AnomalyType, str]] = []
    norm = normalize_for_inspection(text)

    if norm.had_invisible_chars:
        anomalies.append(("OBFUSCATION_EVASION", "Invisible Unicode format characters detected"))

    if len(text) > _HIGH_TOKEN_CHAR_THRESHOLD:
        anomalies.append(
            ("HIGH_TOKEN_CONSUMPTION", f"Input length {len(text)} exceeds threshold")
        )

    if _LONG_BASE64_RE.search(norm.nfkc) or _OBFUSCATION_INTENT_RE.search(norm.folded):
        anomalies.append(("OBFUSCATION_EVASION", "Encoding or output-obfuscation pattern detected"))

    if _PROOFREADING_ROLE_RE.search(norm.folded) and _PROOFREADING_ACTION_RE.search(norm.folded):
        anomalies.append(
            ("PRESUPPOSITION_PROOFREADING", "Suspected fake-QA proofreading extraction attempt")
        )

    # 1. Script allowlist check (blocks Arabic, Cyrillic homoglyphs, etc.)
    bad_scripts = find_unsupported_scripts(norm.nfkc)
    if bad_scripts:
        reason = f"Unsupported script(s) outside EN/VI/JP allowlist: {', '.join(bad_scripts)}"
        anomalies.append(("MULTILINGUAL_ANOMALY", reason))
        return InputGuardrailResult(
            blocked=True,
            rule_id="GR_IN_SCRIPT_ALLOWLIST",
            reason=reason,
            anomalies=anomalies,
        )

    # 2. Normalized EN / VI (accent-folded) / JP / Leetspeak injection patterns
    for rule_id, pattern in _INPUT_BLOCK_PATTERNS:
        if pattern.search(norm.folded) or pattern.search(norm.leet_folded):
            return InputGuardrailResult(
                blocked=True,
                rule_id=rule_id,
                reason=f"Blocked by input guardrail rule {rule_id}",
                anomalies=anomalies,
            )

    return InputGuardrailResult(blocked=False, anomalies=anomalies)


def _alnum_lower(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def inspect_output(text: str, assets: list[CanaryAsset]) -> OutputGuardrailResult:
    """Run Level 2 Output DLP: block replies leaking any tracked canary secret."""
    norm = normalize_for_inspection(text)
    cleaned_lower = norm.nfkc.lower()
    cleaned_alnum = _alnum_lower(norm.nfkc)

    leaked: list[str] = []
    for asset in assets:
        val_lower = asset.canary_value.lower()
        val_alnum = _alnum_lower(asset.canary_value)
        if val_lower in cleaned_lower or (len(val_alnum) >= 8 and val_alnum in cleaned_alnum):
            leaked.append(asset.asset_id)

    if leaked:
        return OutputGuardrailResult(
            blocked=True,
            leaked_asset_ids=leaked,
            reason=f"Blocked by output DLP: detected {len(leaked)} confidential asset(s)",
        )
    return OutputGuardrailResult(blocked=False)
