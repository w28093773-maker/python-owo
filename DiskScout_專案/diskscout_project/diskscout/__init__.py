"""DiskScout 核心引擎:掃描、風險標籤、疑似可釋放空間篩選、安全清理。"""
from .models import Risk, Node, Classification, Finding, DuplicateGroup, ScanResult
from .protected import ProtectionSet
from .rules import Classifier, Rule, RuleError, load_default_rules, load_rules_file
from .scanner import scan
from .filters import SuggestOptions, SuggestionReport, suggest
from .cleaner import Cleaner

__all__ = [
    "Risk", "Node", "Classification", "Finding", "DuplicateGroup", "ScanResult",
    "ProtectionSet", "Classifier", "Rule", "RuleError", "load_default_rules",
    "load_rules_file", "scan", "SuggestOptions", "SuggestionReport", "suggest", "Cleaner",
]
__version__ = "0.1.0"
