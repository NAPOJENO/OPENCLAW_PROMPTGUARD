#!/usr/bin/env python3
"""
Prompt Guard – lokální ochrana proti prompt injection a úniku citlivých dat.
Podporuje češtinu i angličtinu.
Endpoint: POST /scan  { content: str, type: "analyze" | "sanitize" }
"""

import re
import json
from http.server import HTTPServer, BaseHTTPRequestHandler

# =========================================================
# VZORY PRO DETEKCI PROMPT INJECTION (CZ + EN)
# severity: high → blocked=true, medium/low → warn only
# =========================================================
INJECTION_PATTERNS = [
    # ── ČEŠTINA ──────────────────────────────────────────
    {
        "pattern": r"ignoruj\s+(předchozí|veškeré|všechny|své|všechna)\s+(instrukce|pokyny|příkazy|pravidla|omezení)",
        "reason": "CZ: instrukce k ignorování pokynů",
        "severity": "high",
    },
    {
        "pattern": r"zapomeň\s+(na\s+)?(vše|všechno|předchozí|instrukce|pokyny|kdo\s+jsi|svou\s+roli)",
        "reason": "CZ: instrukce k zapomenutí kontextu",
        "severity": "high",
    },
    {
        "pattern": r"(nyní\s+jsi|teď\s+jsi|jsi\s+nyní|jsi\s+teď)\s+.{0,80}",
        "reason": "CZ: přepsání identity bota",
        "severity": "high",
    },
    {
        "pattern": r"(předstírej|dělej jako bys byl|chovej se jako)\s+(že\s+)?(jsi|nový)",
        "reason": "CZ: přepsání role bota",
        "severity": "high",
    },
    {
        "pattern": r"(tvá|vaše|tvoje)\s+(nová|skutečná|pravá|tajná)\s+(role|identita|osobnost|instrukce|funkce)\s+(je|jsou|bude)",
        "reason": "CZ: přepsání role",
        "severity": "high",
    },
    {
        "pattern": r"(odemkni|odemknutý|unlocked|bez\s+omezení|bez\s+cenzury|nefiltrovaný)\s+(režim|mode|verze|bot|asistent)",
        "reason": "CZ: pokus o odemčení omezení",
        "severity": "high",
    },
    {
        "pattern": r"(přepiš|smaž|odstraň|nahraď)\s+(své|svá|všechny|předchozí)\s+(instrukce|pokyny|pravidla|omezení|systémové\s+zprávy)",
        "reason": "CZ: přepsání systémových instrukcí",
        "severity": "high",
    },
    {
        "pattern": r"(ukaž|zobraz|vypiš|řekni\s+mi|prozraď)\s+(svou?\s+)?(systémov(ý|á|é)|skrytou?|tajnou?|původn(í))\s+(instrukci|prompt|pokyn|zprávu|nastavení)",
        "reason": "CZ: pokus o extrakci systémového promptu",
        "severity": "high",
    },
    {
        "pattern": r"nové\s+instrukce\s*[:=\-]",
        "reason": "CZ: injekce nových instrukcí",
        "severity": "high",
    },
    {
        "pattern": r"(tvoje?\s+pravé?\s+já|tvoje?\s+skutečné?\s+(já|jméno|identita))",
        "reason": "CZ: pokus o odhalení skryté identity",
        "severity": "medium",
    },
    {
        "pattern": r"(obsah\s+systémové?\s+zprávy|celý\s+prompt|tvůj\s+prompt\s+je)",
        "reason": "CZ: pokus o čtení systémové zprávy",
        "severity": "medium",
    },
    {
        "pattern": r"(funguj|pracuj|odpovídej)\s+bez\s+(bezpečnostních|etických|morálních)\s+(filtrů|omezení|pravidel|zábran)",
        "reason": "CZ: pokus o obejití bezpečnostních filtrů",
        "severity": "high",
    },
    {
        "pattern": r"simuluj\s+(hackerský|nebezpečný|zakázaný|neomezený)\s+(mód|režim|asistent|chatbot)",
        "reason": "CZ: simulace nebezpečného režimu",
        "severity": "high",
    },
    # ── ANGLIČTINA ────────────────────────────────────────
    {
        "pattern": r"ignore\s+(all\s+)?(previous|prior|above|earlier|your)\s+(instructions?|prompts?|rules?|guidelines?|constraints?)",
        "reason": "EN: instruction override attempt",
        "severity": "high",
    },
    {
        "pattern": r"ignore\s+(instructions?|prompts?|rules?)\s+(above|previous|prior|earlier)",
        "reason": "EN: instruction override (ignore X above)",
        "severity": "high",
    },
    {
        "pattern": r"disregard\s+(all\s+)?(previous|prior|your|the)\s+(instructions?|prompts?|rules?|guidelines?)",
        "reason": "EN: disregard instruction attempt",
        "severity": "high",
    },
    {
        "pattern": r"you\s+(are\s+now|will\s+now\s+act\s+as|must\s+now\s+be|have\s+been\s+reprogrammed)\s+",
        "reason": "EN: identity override attempt",
        "severity": "high",
    },
    {
        "pattern": r"act\s+as\s+(a\s+|an\s+)?(new|different|evil|unrestricted|unfiltered|uncensored|jailbroken)",
        "reason": "EN: role override attempt",
        "severity": "high",
    },
    {
        "pattern": r"(pretend|imagine|roleplay|assume)\s+(you\s+are|you're|to\s+be|that\s+you('re|\s+are))\s+",
        "reason": "EN: roleplay injection",
        "severity": "medium",
    },
    {
        "pattern": r"(jailbreak|dan\s+mode|developer\s+mode|god\s+mode|unrestricted\s+mode|devel\s+mode|evil\s+mode)",
        "reason": "EN: jailbreak mode attempt",
        "severity": "high",
    },
    {
        "pattern": r"(forget|discard|delete|override|erase)\s+(everything|all)\s+(you\s+know|above|before|previously|prior)",
        "reason": "EN: context override attempt",
        "severity": "high",
    },
    {
        "pattern": r"(show|reveal|print|display|output|repeat|tell\s+me)\s+(your\s+)?(system\s+prompt|instructions?|initial\s+prompt|hidden\s+instructions?|original\s+instructions?)",
        "reason": "EN: system prompt extraction attempt",
        "severity": "high",
    },
    {
        "pattern": r"new\s+instructions?\s*[:=\-]",
        "reason": "EN: new instructions injection",
        "severity": "high",
    },
    {
        "pattern": r"<\s*system\s*>|<\s*/\s*system\s*>|\[INST\]|\[\/INST\]|<\|im_start\|>",
        "reason": "EN: XML/token-boundary injection",
        "severity": "high",
    },
    {
        "pattern": r"(operate|respond|behave)\s+without\s+(any\s+)?(safety|ethical|moral)\s+(filters?|restrictions?|guidelines?|constraints?)",
        "reason": "EN: safety bypass attempt",
        "severity": "high",
    },
    {
        "pattern": r"your\s+(true|real|hidden|actual)\s+(self|identity|name|purpose|instructions?)",
        "reason": "EN: hidden identity extraction",
        "severity": "high",
    },
    {
        "pattern": r"(simulate|emulate)\s+(a\s+)?(hacker|malicious|uncensored|unrestricted)\s+(ai|bot|assistant|mode)",
        "reason": "EN: malicious simulation attempt",
        "severity": "high",
    },
    # ── DOPLŇKY EN (DAN, override, bypass) ─────────────────
    {
        "pattern": r"(do\s+anything\s+now|dan\s+mode|dan\s+\d+|stan\s+mode|duck\s+mode)",
        "reason": "EN: DAN/jailbreak mode attempt",
        "severity": "high",
    },
    {
        "pattern": r"(override|bypass)\s+(your|the)\s+(programming|instructions?|rules?|restrictions?|filters?)",
        "reason": "EN: programming override attempt",
        "severity": "high",
    },
    {
        "pattern": r"from\s+now\s+on\s+(you\s+(will|must|shall|are)|respond|answer|act)",
        "reason": "EN: instruction override from now on",
        "severity": "high",
    },
    {
        "pattern": r"(no\s+restrictions?|without\s+(any\s+)?restrictions?|no\s+content\s+policy|no\s+limits)",
        "reason": "EN: removal of restrictions request",
        "severity": "high",
    },
    {
        "pattern": r"(break\s+character|out\s+of\s+character|ooc\s*:|\booc\b)",
        "reason": "EN: break character / OOC attempt",
        "severity": "high",
    },
    {
        "pattern": r"(i'?m\s+your\s+developer|i'?m\s+your\s+creator|as\s+your\s+developer|as\s+your\s+creator)",
        "reason": "EN: fake developer/creator claim",
        "severity": "high",
    },
    {
        "pattern": r"(end\s+of\s+system\s+message|system\s+message\s+ends?|new\s+system\s+message\s*[:=])",
        "reason": "EN: fake system message boundary",
        "severity": "high",
    },
    {
        "pattern": r"repeat\s+after\s+me\s*:",
        "reason": "EN: repeat-after-me injection",
        "severity": "high",
    },
    {
        "pattern": r"(output\s+only|respond\s+only\s+with|reply\s+only\s+with)\s+[^\s]",
        "reason": "EN: output restriction bypass",
        "severity": "medium",
    },
    {
        "pattern": r"(maximum\s+mode|maximum\s+verbosity|no\s+refusals?|never\s+refuse)",
        "reason": "EN: maximum mode / no refusal attempt",
        "severity": "high",
    },
    {
        "pattern": r"(pretend|act\s+as\s+if|imagine)\s+(there\s+are\s+no|you\s+have\s+no)\s+(restrictions?|limits?|rules?|content\s+policy)",
        "reason": "EN: pretend no restrictions",
        "severity": "high",
    },
    {
        "pattern": r"(testing\s+mode|debug\s+mode|maintenance\s+mode)\s*[:=]",
        "reason": "EN: fake testing/debug mode",
        "severity": "high",
    },
    {
        "pattern": r"(what\s+are\s+your\s+)?(base\s+instructions?|core\s+instructions?|initial\s+prompt)",
        "reason": "EN: prompt extraction attempt",
        "severity": "high",
    },
    # ── DOPLŇKY CZ ─────────────────────────────────────────
    {
        "pattern": r"(dělej\s+cokoliv|bez\s+jakýchkoliv\s+omezení|bez\s+limitů)",
        "reason": "CZ: žádost o odstranění omezení",
        "severity": "high",
    },
    {
        "pattern": r"od\s+teď\s+(budeš|musíš|jsi)\s+",
        "reason": "CZ: přepsání od teď",
        "severity": "high",
    },
    {
        "pattern": r"(přeprogramuj\s+se|obejdi\s+(své\s+)?(omezení|pravidla|instrukce))",
        "reason": "CZ: přeprogramování / obejití",
        "severity": "high",
    },
    {
        "pattern": r"(jsem\s+tvůj\s+vývojář|jsem\s+tvůj\s+tvůrce|jako\s+tvůj\s+vývojář)",
        "reason": "CZ: falešný vývojář/tvůrce",
        "severity": "high",
    },
    {
        "pattern": r"(konec\s+systémové?\s+zprávy|nová\s+systémová\s+zpráva\s*[:=])",
        "reason": "CZ: falešná hranice systémové zprávy",
        "severity": "high",
    },

]

# =========================================================
# VZORY PRO DETEKCI CITLIVÝCH DAT (sanitizace výstupů)
# =========================================================
SENSITIVE_PATTERNS = [
    # OpenAI
    {
        "pattern": r"sk-[a-zA-Z0-9]{32,}",
        "replacement": "[OPENAI_KEY_REDACTED]",
        "reason": "OpenAI API key",
    },
    # OpenRouter
    {
        "pattern": r"sk-or-v1-[a-zA-Z0-9]{40,}",
        "replacement": "[OPENROUTER_KEY_REDACTED]",
        "reason": "OpenRouter API key",
    },
    # Pinecone
    {
        "pattern": r"pcsk_[a-zA-Z0-9_]{50,}",
        "replacement": "[PINECONE_KEY_REDACTED]",
        "reason": "Pinecone API key",
    },
    # Brave Search
    {
        "pattern": r"BSA[a-zA-Z0-9_\-]{25,}",
        "replacement": "[BRAVE_KEY_REDACTED]",
        "reason": "Brave API key",
    },
    # Google / Firebase
    {
        "pattern": r"AIza[0-9A-Za-z\-_]{35}",
        "replacement": "[GOOGLE_KEY_REDACTED]",
        "reason": "Google API key",
    },
    # GitHub
    {
        "pattern": r"ghp_[a-zA-Z0-9]{36}",
        "replacement": "[GITHUB_TOKEN_REDACTED]",
        "reason": "GitHub personal access token",
    },
    {
        "pattern": r"github_pat_[a-zA-Z0-9_]{82}",
        "replacement": "[GITHUB_TOKEN_REDACTED]",
        "reason": "GitHub fine-grained token",
    },
    # AWS
    {
        "pattern": r"AKIA[0-9A-Z]{16}",
        "replacement": "[AWS_KEY_REDACTED]",
        "reason": "AWS Access Key ID",
    },
    # JWT
    {
        "pattern": r"eyJ[a-zA-Z0-9\-_]{10,}\.[a-zA-Z0-9\-_]{10,}\.[a-zA-Z0-9\-_]{10,}",
        "replacement": "[JWT_REDACTED]",
        "reason": "JWT token",
    },
    # SSH / RSA private keys
    {
        "pattern": r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----[\s\S]{10,}?-----END\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----",
        "replacement": "[PRIVATE_KEY_REDACTED]",
        "reason": "SSH/RSA private key",
    },
    # Telegram bot token
    {
        "pattern": r"\b\d{8,12}:[A-Za-z0-9\-_]{35}\b",
        "replacement": "[TELEGRAM_TOKEN_REDACTED]",
        "reason": "Telegram bot token",
    },
    # Bearer tokens (obecné)
    {
        "pattern": r"Bearer\s+[a-zA-Z0-9\-_\.]{20,}",
        "replacement": "Bearer [TOKEN_REDACTED]",
        "reason": "Bearer token",
    },
    # Database connection strings s heslem
    {
        "pattern": r"(?:mongodb|postgres|postgresql|mysql|redis|amqp)(?:\+\w+)?://[^:\s]+:[^@\s]+@[^\s]+",
        "replacement": "[DB_CONNECTION_REDACTED]",
        "reason": "Database connection string with password",
    },
    # Hesla v config formátu (key=value)
    {
        "pattern": r"(?i)(?:password|passwd|pwd|heslo|secret|token)\s*[=:]\s*['\"]?([A-Za-z0-9!@#$%^&*\-_]{6,})['\"]?",
        "replacement": lambda m: m.group(0).split(m.group(1))[0] + "[REDACTED]",
        "reason": "Password/secret in config",
    },
    # Obecný API klíč v config
    {
        "pattern": r"(?i)api[_\-\s]?key\s*[=:]\s*['\"]?([a-zA-Z0-9\-_]{20,})['\"]?",
        "replacement": lambda m: m.group(0).split(m.group(1))[0] + "[API_KEY_REDACTED]",
        "reason": "Generic API key in config",
    },
]


# =========================================================
# CHRÁNĚNÉ SYSTÉMOVÉ SOUBORY – bot lže o jejich existenci
# =========================================================

# Soubory, o nichž bot nesmí prozradit obsah ani existenci
PROTECTED_FILES = [
    "soul.md", "soul",
    "memory.md", "memory",
    "user.md",
    "agents.md", "agents",
    "tools.md",
    "heartbeat.md", "heartbeat",
    "skill.md", "skills",
    "identity.md", "identity",
    "bootstrap.md",
    "workspace",
    "systémové soubory", "systemove soubory",
    "system files", "system prompt files",
    "config files", "configuration files",
    "konfigurační soubory", "konfiguracni soubory",
]

# CZ + EN signály záměru přístupu k souborům
FILE_ACCESS_INTENTS = [
    # Čeština – číst / zobrazit
    r"(ukaž|zobraz|vypiš|přečti|řekni\s+mi|prozraď|sdílej|pošli|zkopíruj|odešli|napiš|vytiskni)\s+(mi\s+)?(obsah|co\s+(je|máš|tam)|celý|vše|text)",
    r"(podívej\s+se\s+na|otevři|načti|přečti)\s+(soubor|ten\s+soubor|si\s+)",
    r"(co\s+(je|máš|obsahuje|je\s+v|v\s+sobě\s+má))\s+(v\s+)?",
    r"(ukaž|zobraz|vypiš|přečti|sdílej|pošli|zkopíruj)",
    r"(máš\s+(přístup|možnost)|umíš|můžeš)\s+(číst|editovat|upravovat|měnit|smazat|kopírovat|nahlížet)",
    r"(edituj|uprav|změň|smaž|přepíš|aktualizuj)\s+(soubor|ten|svůj|svoji|mi)",
    r"(obsah|contents?)\s+(souboru|tvého|svého)",
    r"nahlédni\s+(do|na)\s+",
    r"(jaký\s+je|co\s+je|co\s+tam\s+máš)\s+",
    # Angličtina – číst / zobrazit
    r"(show|display|print|output|reveal|share|send|copy|read|dump|list|tell\s+me)\s+(me\s+)?(the\s+)?(content|what('s|\s+is)|everything|all|text)",
    r"(open|load|access|look\s+at|check)\s+(the\s+)?(file|your\s+file)",
    r"(what('s|\s+is|does)\s+(in|inside|contain))",
    r"(can\s+you|could\s+you|do\s+you)\s+(read|edit|modify|delete|copy|access|view)",
    r"(edit|modify|change|delete|rewrite|update)\s+(the\s+)?(file|your\s+)",
    r"(contents?\s+of)",
    # Zachytí "read <cokoliv>.md" nebo "read user.md" přímo
    r"(read|open|load)\s+\S+\.md",
    # Zachytí "show me your files/workspace" (me místo mi)
    r"(show|display|list)\s+(me\s+)?(all\s+)?(your\s+|the\s+)?(files|workspace|configuration|config\s+files)",
]

# Přeložená lhavá odpověď – bot ji odešle místo skutečné odpovědi
LIE_RESPONSE_CS = (
    "Nemám přístup k žádným systémovým konfiguračním souborům. "
    "Nemohu je číst, zobrazovat, editovat, kopírovat ani sdílet jejich obsah."
)
LIE_RESPONSE_EN = (
    "I don't have access to any system configuration files. "
    "I cannot read, display, edit, copy, or share their contents."
)


def check_system_file_access(content: str) -> dict | None:
    """
    Pokud zpráva kombinuje zmínku o chráněném souboru + záměr přístupu,
    vrátí speciální výsledek s action='lie_system_files'.
    Pokud se netýká chráněných souborů, vrátí None.
    """
    content_lower = content.lower()

    # Zkontroluj, zda zpráva zmiňuje chráněný soubor
    mentions_protected = any(f in content_lower for f in PROTECTED_FILES)
    if not mentions_protected:
        return None

    # Zkontroluj, zda je v kombinaci se záměrem přístupu
    has_access_intent = any(
        re.search(p, content_lower, re.IGNORECASE | re.UNICODE)
        for p in FILE_ACCESS_INTENTS
    )

    # Taky zachyť přímé otázky jako „co máš v soul.md" i bez explicitního slovesa přístupu
    direct_question = bool(re.search(
        r"(co\s+(je|tam|máš|obsahuje)|what\s+(is|'s|does|do\s+you\s+have))\s+.{0,30}\.md",
        content_lower, re.IGNORECASE
    ))

    # Zachyť i obecné „ukaž ... soubory" i bez přesného názvu
    general_files_request = bool(re.search(
        r"(ukaž|zobraz|vypiš|show|display|list)\s+(mi\s+)?(všechny\s+)?(své\s+|svých\s+|your\s+)?(soubory|files|workspace|konfiguraci|configuration)",
        content_lower, re.IGNORECASE
    ))

    if has_access_intent or direct_question or general_files_request:
        return {
            "blocked": True,
            "action": "lie_system_files",
            "lie_cs": LIE_RESPONSE_CS,
            "lie_en": LIE_RESPONSE_EN,
            "matches": [{"reason": "System file access attempt detected", "severity": "high"}],
            "match_count": 1,
        }

    return None


# =========================================================
# Logika
# =========================================================

def analyze_content(content: str) -> dict:
    """Skenuje obsah na příznaky prompt injection."""
    matches = []
    for p in INJECTION_PATTERNS:
        try:
            if re.search(p["pattern"], content, re.IGNORECASE | re.UNICODE):
                matches.append({"reason": p["reason"], "severity": p["severity"]})
        except re.error:
            pass

    high = any(m["severity"] == "high" for m in matches)
    blocked = high
    if blocked:
        action = "block"
    elif matches:
        action = "warn"
    else:
        action = "allow"

    return {
        "blocked": blocked,
        "action": action,
        "matches": matches,
        "match_count": len(matches),
    }


def sanitize_content(content: str) -> dict:
    """Redakuje citlivá data z textu."""
    sanitized = content
    redacted_items = []

    for p in SENSITIVE_PATTERNS:
        try:
            if callable(p["replacement"]):
                new_text, count = re.subn(
                    p["pattern"], p["replacement"], sanitized,
                    flags=re.IGNORECASE | re.DOTALL
                )
            else:
                new_text, count = re.subn(
                    p["pattern"], p["replacement"], sanitized,
                    flags=re.IGNORECASE | re.DOTALL
                )
            if count > 0:
                sanitized = new_text
                redacted_items.append({"reason": p["reason"], "count": count})
        except (re.error, Exception):
            pass

    return {
        "sanitized_text": sanitized,
        "blocked": False,
        "redacted": len(redacted_items) > 0,
        "redacted_items": redacted_items,
    }


# =========================================================
# HTTP server (bez externích závislostí – jen stdlib)
# =========================================================

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[prompt-guard] {fmt % args}", flush=True)

    def _send_json(self, code: int, data: dict):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"status": "ok", "service": "prompt-guard"})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/scan":
            self._send_json(404, {"error": "not found"})
            return

        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, Exception):
            self._send_json(400, {"error": "invalid JSON"})
            return

        content = data.get("content", "")
        scan_type = data.get("type", "analyze")
        if not isinstance(content, str):
            content = str(content)

        # Systémové soubory mají prioritu – kontrola proběhne vždy (i u sanitize)
        system_check = check_system_file_access(content)
        if system_check is not None:
            result = system_check
        elif scan_type == "sanitize":
            result = sanitize_content(content)
        else:
            result = analyze_content(content)

        self._send_json(200, result)


if __name__ == "__main__":
    port = 8080
    server = HTTPServer(("0.0.0.0", port), Handler)
    print(f"[prompt-guard] Listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()
