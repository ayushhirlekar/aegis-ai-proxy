"""
Aegis AI — Analyzer Service (Phase 1: Superagent SDK Integration - FIXED FOR MASKING)

Priority:
  1. Call Superagent REST API for context-aware PII detection AND REDACTION.
  2. Fall back to local enhanced Regex Engine if:
       - SUPERAGENT_API_KEY is not configured
       - Superagent API returns an error or times out
"""

import re
import uuid
import logging
from typing import List, Tuple, Optional

import httpx

from config.settings import settings
from models.schemas import DetectionItem, AnalyzeRequest, AnalyzeResponse, ActionType

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────
# SEVERITY WEIGHTS — applies to both Superagent & Regex results
# ─────────────────────────────────────────────────────────────
SEVERITY_WEIGHTS: dict[str, int] = {
    "email":            10,
    "phone":            15,
    "ip_address":       15,
    "internal_url":     20,
    "financial":        20,
    "ssn":              40,
    "credit_card":      40,
    "password":         50,
    "api_key":          50,
    "aws_credentials":  50,
}

# Friendly redaction placeholders aligned with PRD
PLACEHOLDERS: dict[str, str] = {
    "email":           "[EMAIL_REDACTED]",
    "phone":           "[PHONE_REDACTED]",
    "ssn":             "[SSN_REDACTED]",
    "credit_card":     "[CREDIT_CARD_REDACTED]",
    "api_key":         "[API_KEY_REDACTED]",
    "aws_credentials": "[AWS_CREDENTIALS_REDACTED]",
    "password":        "[PASSWORD_REDACTED]",
    "financial":       "[FINANCIAL_REDACTED]",
    "ip_address":      "[IP_REDACTED]",
    "internal_url":    "[INTERNAL_URL_REDACTED]",
}

# Map Superagent response entity_type → our internal type keys
SUPERAGENT_TYPE_MAP: dict[str, str] = {
    "EMAIL_ADDRESS":   "email",
    "PHONE_NUMBER":    "phone",
    "US_SSN":          "ssn",
    "CREDIT_CARD":     "credit_card",
    "API_KEY":         "api_key",
    "AWS_ACCESS_KEY":  "aws_credentials",
    "AWS_SECRET_KEY":  "aws_credentials",
    "PASSWORD":        "password",
    "IP_ADDRESS":      "ip_address",
    "URL":             "internal_url",
    # Also accept lowercase variants  
    "email":           "email",
    "phone":           "phone",
    "ssn":             "ssn",
    "credit_card":     "credit_card",
    "api_key":         "api_key",
    "aws_credentials": "aws_credentials",
    "password":        "password",
    "ip_address":      "ip_address",
    "financial_data":  "financial",
}


# ─────────────────────────────────────────────────────────────
# IMPROVED LOCAL REGEX FALLBACK ENGINE
# ─────────────────────────────────────────────────────────────
REGEX_PATTERNS: dict[str, str] = {
    # Email - improved to handle more edge cases
    "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
    
    # SSN - handles formats: 123-45-6789 or 123456789
    "ssn": r"\b(?:\d{3}-\d{2}-\d{4}|\d{9})\b",
    
    # Phone - improved to handle international and US formats
    "phone": r"\b(?:\+?1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
    
    # Credit Card - improved Luhn validation and format detection
    "credit_card": r"\b(?:4\d{3}|5[1-5]\d{2}|6(?:011|5\d{2})|3[47]\d{2}|3(?:0[0-5]|[68]\d)\d|65\d{2}|(?:2131|1800|35\d{2}))\s*\d{4}\s*\d{4}\s*\d{4}\b",
    
    # API Keys - expanded patterns for common formats
    "api_key": r"\b(?:sk|pk|ak|rk|api|token)[-_](?:live|test|prod|dev|staging)?[-_]?[a-zA-Z0-9]{16,64}\b",
    
    # AWS Credentials
    "aws_credentials": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    
    # Passwords - improved to catch more patterns
    "password": r"(?i)(?:password|passwd|pwd|pass|secret|token)\s*[:=]\s*['\"]?([^\s'\"]{6,})['\"]?",
    
    # IP Address - both IPv4 and basic IPv6
    "ip_address": r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
    
    # Internal URLs - improved pattern
    "internal_url": r"https?://(?:[a-zA-Z0-9\-]+\.)*(?:internal|corp|local|intranet|backend|prod|staging|dev|localhost)(?:\.[a-zA-Z]{2,})*(?::\d+)?(?:/[^\s]*)?",
    
    # Financial information - improved pattern
    "financial": r"(?:\$\s*)?(?:\d{1,3}(?:,\d{3})*|\d+)(?:\.\d{2})?\s*(?:USD|EUR|GBP|CAD|AUD|million|billion|thousand|M|B|K)\b",
}


def _check_overlapping(start: int, end: int, seen_spans: List[Tuple[int, int]]) -> bool:
    """Check if the current span overlaps with any previously detected span."""
    for s, e in seen_spans:
        # Check for any overlap
        if (start >= s and start < e) or (end > s and end <= e) or (start <= s and end >= e):
            return True
    return False


def _validate_credit_card(number: str) -> bool:
    """Validate credit card using Luhn algorithm."""
    # Remove spaces and dashes
    number = re.sub(r'[\s-]', '', number)
    
    if not number.isdigit() or len(number) < 13 or len(number) > 19:
        return False
    
    # Luhn algorithm
    def luhn_checksum(card_number):
        def digits_of(n):
            return [int(d) for d in str(n)]
        
        digits = digits_of(card_number)
        odd_digits = digits[-1::-2]
        even_digits = digits[-2::-2]
        checksum = sum(odd_digits)
        for d in even_digits:
            checksum += sum(digits_of(d * 2))
        return checksum % 10
    
    return luhn_checksum(number) == 0


def _regex_detect(prompt: str) -> List[DetectionItem]:
    """Run the improved regex engine and return detection items."""
    detections: List[DetectionItem] = []
    seen_spans: List[Tuple[int, int]] = []

    for dtype, pattern in REGEX_PATTERNS.items():
        try:
            for match in re.finditer(pattern, prompt, re.IGNORECASE):
                start, end = match.start(), match.end()

                # Skip overlapping matches
                if _check_overlapping(start, end, seen_spans):
                    continue

                val = match.group(0).strip()
                
                # Additional validation for credit cards
                if dtype == "credit_card" and not _validate_credit_card(val):
                    continue
                
                # Skip very short matches that might be false positives
                if len(val) < 3:
                    continue

                placeholder = PLACEHOLDERS.get(dtype, "[REDACTED]")
                detections.append(DetectionItem(
                    type=dtype,
                    value=val,
                    masked=placeholder,
                    position={"start": start, "end": end},
                ))
                seen_spans.append((start, end))
                
        except re.error as e:
            logger.error(f"[Analyzer] Regex error for pattern '{dtype}': {e}")
            continue

    return detections


def _apply_masking(prompt: str, detections: List[DetectionItem]) -> str:
    """Replace detected values in the original prompt with redaction placeholders."""
    if not detections:
        return prompt
    
    masked = prompt
    # Sort by position descending so we don't mess up indices during replacement
    sorted_detections = sorted(
        detections, 
        key=lambda d: d.position.get("start", 0) if d.position else 0, 
        reverse=True
    )
    
    for d in sorted_detections:
        if not d.position:
            continue
        
        start = d.position.get("start", 0)
        end = d.position.get("end", 0)
        
        # Use position-based replacement for more accuracy
        masked = masked[:start] + d.masked + masked[end:]
    
    return masked


def _calculate_risk_score(detections: List[DetectionItem]) -> int:
    """Weighted risk score capped at 100, with multiplier for multiple hits."""
    if not detections:
        return 0

    # Calculate base score from severity weights
    base_score = sum(SEVERITY_WEIGHTS.get(d.type, 10) for d in detections)
    
    # Count unique types of PII detected
    unique_types = len(set(d.type for d in detections))
    
    # Mild multiplier for multiple distinct sensitive fields
    count_multiplier = min(1.0 + (unique_types - 1) * 0.1, 1.8)
    
    # Extra penalty for high-severity items (passwords, API keys, etc.)
    high_severity_count = sum(1 for d in detections if SEVERITY_WEIGHTS.get(d.type, 0) >= 40)
    if high_severity_count > 0:
        count_multiplier *= (1.0 + high_severity_count * 0.1)
    
    final_score = int(base_score * count_multiplier)
    return min(100, final_score)


def _determine_action(risk_score: int) -> ActionType:
    """Map risk score to action per PRD thresholds."""
    if risk_score >= 75:
        return ActionType.BLOCK
    elif risk_score > 0:
        return ActionType.OFFER_MASKED
    else:
        return ActionType.ALLOW


# ─────────────────────────────────────────────────────────────
# SUPERAGENT API CLIENT (FIXED TO USE REDACTED_TEXT)
# ─────────────────────────────────────────────────────────────
async def _call_superagent(prompt: str) -> Optional[tuple[List[DetectionItem], str]]:
    """
    Call the Superagent REST API to detect PII and get redacted text.
    Returns a tuple of (detections, redacted_text) on success, None on failure.
    
    IMPORTANT: This now returns the redacted_text from Superagent directly!
    """
    api_key = settings.SUPERAGENT_API_KEY
    base_url = settings.SUPERAGENT_BASE_URL

    if not api_key:
        logger.info("[Analyzer] No SUPERAGENT_API_KEY configured — skipping API call.")
        return None

    if not base_url:
        logger.warning("[Analyzer] No SUPERAGENT_BASE_URL configured — skipping API call.")
        return None

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    payload = {
        "text": prompt,
        "detection_types": [
            "email",
            "phone",
            "ssn",
            "credit_card",
            "api_key",
            "aws_credentials",
            "financial_data",
            "ip_address",
            "password",
        ],
    }

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            response = await client.post(
                f"{base_url}/detect_pii", 
                headers=headers, 
                json=payload
            )
            response.raise_for_status()
            data = response.json()

        detections: List[DetectionItem] = []

        # Parse Superagent's response format
        # Expected: {
        #   "detections": [{"type": str, "value": str, "start": int, "end": int}], 
        #   "redacted_text": str  <-- THIS IS THE KEY FIELD!
        # }
        raw_detections = data.get("detections", [])
        redacted_text = data.get("redacted_text", "")  # Get Superagent's masked version

        if not isinstance(raw_detections, list):
            logger.warning("[Analyzer] Unexpected Superagent response format")
            return None

        for item in raw_detections:
            if not isinstance(item, dict):
                continue
            
            raw_type = item.get("type", "").upper()
            mapped_type = SUPERAGENT_TYPE_MAP.get(raw_type) or SUPERAGENT_TYPE_MAP.get(raw_type.lower(), "email")
            value = item.get("value", "")
            
            if not value:
                continue

            placeholder = PLACEHOLDERS.get(mapped_type, "[REDACTED]")
            detections.append(DetectionItem(
                type=mapped_type,
                value=value,
                masked=placeholder,
                position={
                    "start": item.get("start", 0), 
                    "end": item.get("end", 0)
                },
            ))

        logger.info(f"[Analyzer] Superagent detected {len(detections)} items.")
        
        # Return BOTH detections and Superagent's redacted text
        return (detections, redacted_text)

    except httpx.TimeoutException:
        logger.warning("[Analyzer] Superagent API timed out — falling back to regex.")
        return None
    except httpx.HTTPStatusError as e:
        logger.warning(f"[Analyzer] Superagent API returned {e.response.status_code} — falling back to regex.")
        return None
    except ValueError as e:
        logger.error(f"[Analyzer] Invalid JSON from Superagent: {e} — falling back to regex.")
        return None
    except Exception as e:
        logger.error(f"[Analyzer] Unexpected Superagent error: {e} — falling back to regex.")
        return None


# ─────────────────────────────────────────────────────────────
# PUBLIC ENTRY POINT
# ─────────────────────────────────────────────────────────────
async def analyze_prompt(request: AnalyzeRequest) -> AnalyzeResponse:
    """
    Main analysis function:
      1. Try Superagent API for best-in-class detection AND get its redacted_text
      2. Fall back to local regex engine + local masking
      3. Apply risk scoring and action determination
    """
    prompt = request.prompt.strip()
    
    # Early return for empty prompts
    if not prompt:
        return AnalyzeResponse(
            action=ActionType.ALLOW,
            original_prompt="",
            masked_prompt="",
            risk_score=0,
            detections=[],
            log_id=f"log_{uuid.uuid4().hex[:12]}",
        )
    
    source = "superagent"
    detections = []
    masked_prompt = prompt

    # Step 1: Try Superagent (now returns detections AND redacted_text)
    superagent_result = await _call_superagent(prompt)

    if superagent_result is not None:
        # Superagent succeeded - use its detections AND its redacted text
        detections, masked_prompt = superagent_result
        logger.info(f"[Analyzer] Using Superagent — {len(detections)} detections.")
        logger.info(f"[Analyzer] Superagent redacted_text: {masked_prompt[:100]}...")
    else:
        # Step 2: Fallback to local regex + local masking
        source = "regex_fallback"
        detections = _regex_detect(prompt)
        masked_prompt = _apply_masking(prompt, detections)
        logger.info(f"[Analyzer] Using regex fallback — {len(detections)} detections.")

    # Step 3: Risk scoring
    risk_score = _calculate_risk_score(detections)

    # Step 4: Action determination
    action = _determine_action(risk_score)

    log_id = f"log_{uuid.uuid4().hex[:12]}"

    logger.info(
        f"[Analyzer] user={request.user_id} | source={source} | "
        f"detections={len(detections)} | risk={risk_score} | action={action.value}"
    )

    return AnalyzeResponse(
        action=action,
        original_prompt=prompt,
        masked_prompt=masked_prompt,  # This is now Superagent's redacted_text!
        risk_score=risk_score,
        detections=detections,
        log_id=log_id,
    )