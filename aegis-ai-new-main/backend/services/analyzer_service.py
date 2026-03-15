"""
Aegis AI — Analyzer Service (Using Microsoft Presidio with SMALL model)

Priority:
  1. Use Microsoft Presidio for local, ML-powered PII detection
  2. Uses small spaCy model (12MB) instead of large (400MB)
"""

import re
import uuid
import logging
from typing import List, Tuple, Optional

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

from config.settings import settings
from models.schemas import DetectionItem, AnalyzeRequest, AnalyzeResponse, ActionType

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────
# PRESIDIO SETUP (USING SMALL MODEL)
# ─────────────────────────────────────────────────────────────

# Initialize Presidio engines (singleton pattern)
_analyzer_engine = None
_anonymizer_engine = None

def _get_presidio_engines():
    """Lazy load Presidio engines."""
    global _analyzer_engine, _anonymizer_engine
    
    if _analyzer_engine is None:
        logger.info("[Presidio] Initializing Presidio Analyzer Engine...")
        
        # Create NLP engine configuration with SMALL model
        configuration = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],  # SMALL model
        }
        
        # Create NLP engine
        provider = NlpEngineProvider(nlp_configuration=configuration)
        nlp_engine = provider.create_engine()
        
        # Create analyzer with all built-in recognizers
        _analyzer_engine = AnalyzerEngine(nlp_engine=nlp_engine)
        _anonymizer_engine = AnonymizerEngine()
        
        logger.info("[Presidio] ✅ Presidio engines initialized successfully")
    
    return _analyzer_engine, _anonymizer_engine


# ─────────────────────────────────────────────────────────────
# SEVERITY WEIGHTS
# ─────────────────────────────────────────────────────────────
SEVERITY_WEIGHTS: dict[str, int] = {
    "PERSON": 5,
    "EMAIL_ADDRESS": 10,
    "PHONE_NUMBER": 15,
    "IP_ADDRESS": 15,
    "URL": 20,
    "LOCATION": 5,
    "DATE_TIME": 3,
    "US_SSN": 40,
    "CREDIT_CARD": 40,
    "US_PASSPORT": 40,
    "US_DRIVER_LICENSE": 35,
    "CRYPTO": 50,
    "IBAN_CODE": 40,
    "US_BANK_NUMBER": 40,
    "MEDICAL_LICENSE": 30,
    "NRP": 30,
    "API_KEY": 50,
    "AWS_ACCESS_KEY": 50,
    "PASSWORD": 50,
}

# Map Presidio entity types to friendly names
ENTITY_TYPE_MAP: dict[str, str] = {
    "PERSON": "name",
    "EMAIL_ADDRESS": "email",
    "PHONE_NUMBER": "phone",
    "IP_ADDRESS": "ip_address",
    "URL": "url",
    "LOCATION": "location",
    "DATE_TIME": "date",
    "US_SSN": "ssn",
    "CREDIT_CARD": "credit_card",
    "US_PASSPORT": "passport",
    "US_DRIVER_LICENSE": "drivers_license",
    "CRYPTO": "crypto_wallet",
    "IBAN_CODE": "bank_account",
    "US_BANK_NUMBER": "bank_account",
    "MEDICAL_LICENSE": "medical_id",
    "NRP": "medical_id",
    "API_KEY": "api_key",
    "AWS_ACCESS_KEY": "aws_credentials",
    "PASSWORD": "password",
}

# Friendly placeholders
PLACEHOLDERS: dict[str, str] = {
    "name": "[NAME_REDACTED]",
    "email": "[EMAIL_REDACTED]",
    "phone": "[PHONE_REDACTED]",
    "ip_address": "[IP_REDACTED]",
    "url": "[URL_REDACTED]",
    "location": "[LOCATION_REDACTED]",
    "date": "[DATE_REDACTED]",
    "ssn": "[SSN_REDACTED]",
    "credit_card": "[CREDIT_CARD_REDACTED]",
    "passport": "[PASSPORT_REDACTED]",
    "drivers_license": "[LICENSE_REDACTED]",
    "crypto_wallet": "[CRYPTO_REDACTED]",
    "bank_account": "[ACCOUNT_REDACTED]",
    "medical_id": "[MEDICAL_ID_REDACTED]",
    "api_key": "[API_KEY_REDACTED]",
    "aws_credentials": "[AWS_CREDENTIALS_REDACTED]",
    "password": "[PASSWORD_REDACTED]",
}


# ─────────────────────────────────────────────────────────────
# CUSTOM RECOGNIZERS FOR API KEYS, ETC.
# ─────────────────────────────────────────────────────────────
from presidio_analyzer import Pattern, PatternRecognizer

def _add_custom_recognizers(analyzer_engine):
    """Add custom recognizers for API keys, passwords, etc."""
    
    # API Key recognizer
    api_key_patterns = [
        Pattern(
            name="common_api_key",
            regex=r"\b(?:sk|pk|ak|rk|sa|xai|openai|api|key|token)[-_](?:live|test|prod|dev|staging)?[-_]?[a-zA-Z0-9]{16,}\b",
            score=0.9
        ),
    ]
    api_key_recognizer = PatternRecognizer(
        supported_entity="API_KEY",
        patterns=api_key_patterns
    )
    analyzer_engine.registry.add_recognizer(api_key_recognizer)
    
    # AWS Access Key recognizer
    aws_patterns = [
        Pattern(
            name="aws_access_key",
            regex=r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            score=0.95
        ),
    ]
    aws_recognizer = PatternRecognizer(
        supported_entity="AWS_ACCESS_KEY",
        patterns=aws_patterns
    )
    analyzer_engine.registry.add_recognizer(aws_recognizer)
    
    # Password recognizer (key-value pairs)
    password_patterns = [
        Pattern(
            name="password_assignment",
            regex=r"(?i)(?:password|passwd|pwd|pass|secret)\s*[:=]\s*['\"]?([^\s'\"]{6,})['\"]?",
            score=0.8
        ),
    ]
    password_recognizer = PatternRecognizer(
        supported_entity="PASSWORD",
        patterns=password_patterns
    )
    analyzer_engine.registry.add_recognizer(password_recognizer)
    
    logger.info("[Presidio] ✅ Custom recognizers added (API_KEY, AWS_ACCESS_KEY, PASSWORD)")


# ─────────────────────────────────────────────────────────────
# PRESIDIO DETECTION
# ─────────────────────────────────────────────────────────────
def _presidio_detect(prompt: str) -> tuple[List[DetectionItem], str]:
    """
    Use Presidio to detect PII and generate masked text.
    Returns (detections, masked_prompt).
    """
    try:
        analyzer, anonymizer = _get_presidio_engines()
        
        # Add custom recognizers if not already added
        if not hasattr(analyzer.registry, '_custom_added'):
            _add_custom_recognizers(analyzer)
            analyzer.registry._custom_added = True
        
        # Analyze the text
        results = analyzer.analyze(
            text=prompt,
            language="en",
            score_threshold=0.3
        )
        
        logger.info(f"[Presidio] Raw results: {len(results)} entities found")
        
        # Convert to our DetectionItem format
        detections: List[DetectionItem] = []
        for result in results:
            entity_type = result.entity_type
            mapped_type = ENTITY_TYPE_MAP.get(entity_type, entity_type.lower())
            
            # Extract the actual value
            value = prompt[result.start:result.end]
            
            # Get placeholder
            placeholder = PLACEHOLDERS.get(mapped_type, f"[{entity_type}_REDACTED]")
            
            detections.append(DetectionItem(
                type=mapped_type,
                value=value,
                masked=placeholder,
                position={"start": result.start, "end": result.end},
            ))
        
        # Use Presidio's anonymizer to generate masked text
        anonymizer_config = {}
        
        # Add Presidio's native types
        for entity_type in ENTITY_TYPE_MAP.keys():
            mapped = ENTITY_TYPE_MAP[entity_type]
            placeholder = PLACEHOLDERS.get(mapped, f"[{entity_type}_REDACTED]")
            anonymizer_config[entity_type] = OperatorConfig("replace", {"new_value": placeholder})
        
        anonymized_result = anonymizer.anonymize(
            text=prompt,
            analyzer_results=results,
            operators=anonymizer_config
        )
        
        masked_prompt = anonymized_result.text
        
        logger.info(f"[Presidio] ✅ Detected {len(detections)} items")
        logger.info(f"[Presidio] ✅ Masked preview: {masked_prompt[:100]}...")
        
        return detections, masked_prompt
        
    except Exception as e:
        logger.error(f"[Presidio] ❌ Error: {e}")
        raise


# ─────────────────────────────────────────────────────────────
# RISK SCORING & ACTION DETERMINATION
# ─────────────────────────────────────────────────────────────
def _calculate_risk_score(detections: List[DetectionItem]) -> int:
    """Weighted risk score capped at 100."""
    if not detections:
        return 0

    # Calculate base score
    base_score = sum(SEVERITY_WEIGHTS.get(d.type.upper(), 5) for d in detections)
    
    # Count unique types
    unique_types = len(set(d.type for d in detections))
    
    # Multiplier for multiple distinct fields
    count_multiplier = min(1.0 + (unique_types - 1) * 0.1, 1.8)
    
    # Extra penalty for high-severity items
    high_severity_count = sum(
        1 for d in detections 
        if SEVERITY_WEIGHTS.get(d.type.upper(), 0) >= 40
    )
    if high_severity_count > 0:
        count_multiplier *= (1.0 + high_severity_count * 0.1)
    
    final_score = int(base_score * count_multiplier)
    return min(100, final_score)


def _determine_action(risk_score: int) -> ActionType:
    """Map risk score to action."""
    if risk_score >= 75:
        return ActionType.BLOCK
    elif risk_score > 0:
        return ActionType.OFFER_MASKED
    else:
        return ActionType.ALLOW


# ─────────────────────────────────────────────────────────────
# PUBLIC ENTRY POINT
# ─────────────────────────────────────────────────────────────
async def analyze_prompt(request: AnalyzeRequest) -> AnalyzeResponse:
    """
    Main analysis function using Presidio.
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
    
    # Use Presidio for detection and masking
    detections, masked_prompt = _presidio_detect(prompt)
    
    # Risk scoring
    risk_score = _calculate_risk_score(detections)
    
    # Action determination
    action = _determine_action(risk_score)
    
    log_id = f"log_{uuid.uuid4().hex[:12]}"
    
    logger.info(
        f"[Analyzer] 📊 user={request.user_id} | source=presidio | "
        f"detections={len(detections)} | risk={risk_score} | action={action.value}"
    )
    
    return AnalyzeResponse(
        action=action,
        original_prompt=prompt,
        masked_prompt=masked_prompt,
        risk_score=risk_score,
        detections=detections,
        log_id=log_id,
    )