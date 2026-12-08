"""Bounded, offline support assistant for IPVerity.

This is a deterministic product-help assistant, not a general-purpose AI model.
It only answers topics covered by this curated knowledge base and refuses
unrelated or unsupported questions instead of inventing instructions.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any

SUPPORT_EMAIL = "cypherXsamii@gmail.com"
SUPPORT_WHATSAPP = "+923393817860"

_ARTICLES: tuple[tuple[str, tuple[str, ...], str], ...] = (
    (
        "proxy_scan",
        ("proxy", "bulk", "scan", "check", "working", "socks", "http", "port"),
        "Open **Bulk Proxy Checker**, paste or import your proxy list, and choose "
        "**Any format** to let IPVerity recognize supported HTTP, HTTPS, SOCKS4, "
        "SOCKS5, username/password, hostname, IPv4 and bracketed IPv6 formats. "
        "Start the scan to see connection status and available exit-IP intelligence "
        "in the results panel. Only test proxies you own or are authorized to use.",
    ),
    (
        "proxy_results",
        ("result", "results", "risk", "risk score", "fraud", "fraud score", "unknown", "unavailable", "confidence"),
        "IPVerity combines available provider responses and public reputation evidence "
        "into an explainable estimate. A missing provider response is **unavailable**, "
        "not a zero-risk result. A score is an indicator, not proof of malicious activity; "
        "review the evidence and source coverage before making a decision.",
    ),
    (
        "ip_lookup",
        ("ip", "lookup", "address", "ipv4", "ipv6", "location", "asn", "isp", "country"),
        "Use the IP lookup view and enter a valid public IPv4 or IPv6 address. IPVerity "
        "collects available network, ASN, approximate geolocation and reputation fields "
        "from supported sources. IP geolocation is approximate and must not be treated "
        "as a device's exact physical location.",
    ),
    (
        "ipqualityscore",
        ("ipqualityscore", "ipqs"),
        "IPQualityScore is optional. Add your own key in Settings and explicitly enable "
        "**Use IPQualityScore API** for a bulk run when you want to use that provider. "
        "Requests may consume account credits. The key is stored through the operating "
        "system credential manager; it is not automatically enabled.",
    ),
    (
        "ffraud",
        ("ffraud", "fraud api", "ffraud key"),
        "FFraud supports public lookups and additional authenticated features when a "
        "valid key is configured. In the current desktop build, provider credentials are "
        "stored in that PC's operating-system credential manager. Centralized key delivery "
        "across multiple PCs requires the separately deployed private IPVerity service; "
        "do not put API keys in a shared ZIP or send them in support chat.",
    ),
    (
        "proxycheck",
        ("proxycheck", "proxy check"),
        "ProxyCheck.io provides proxy/VPN/Tor/hosting indicators and related network "
        "evidence. Authenticated bulk enrichment requires a saved key and is subject "
        "to the provider's daily allowance. Provider outages do not change whether a "
        "proxy connection itself succeeded.",
    ),
    (
        "history",
        ("history", "save", "database", "local", "records", "case", "notes"),
        "IP lookup history, proxy scan history, investigation notes and preferences are "
        "stored locally on the computer running IPVerity. They are not automatically "
        "synchronized between PCs. Keep backups of the local IPVerity data folder if "
        "you need to preserve records when moving to another computer.",
    ),
    (
        "reports",
        ("report", "pdf", "csv", "export", "download"),
        "Use the relevant history or investigation screen's export controls to create "
        "available PDF or CSV reports. Reports contain saved observations; exporting "
        "does not perform a new live lookup. Check the selected IP and date range before "
        "sharing a report.",
    ),
    (
        "news",
        ("news", "rss", "security news", "feed", "refresh"),
        "The Security News view reads public RSS/Atom feeds and refreshes periodically "
        "when internet access is available. News is online content and can be shared "
        "across installations once the shared news service is deployed; local scan "
        "history remains on each PC.",
    ),
    (
        "install",
        ("install", "installation", "zip", "portable", "setup", "open", "launch", "start"),
        "For the current Windows portable build, extract the complete ZIP contents into "
        "one folder and run **IPVerity.exe** from that folder. Keep the accompanying "
        "_internal folder and other packaged files beside the executable. Do not run "
        "the EXE by itself after moving it out of the extracted folder.",
    ),
    (
        "troubleshooting",
        ("error", "crash", "not opening", "doesn't open", "does not open", "failed", "failure", "slow", "timeout"),
        "First confirm that the complete extracted application folder is intact and that "
        "internet access is available for online lookups. A provider timeout or quota "
        "error can make enrichment unavailable without meaning the proxy connection "
        "failed. If the issue continues, use Contact Support and include the exact "
        "error text, IPVerity version, and the step that triggered it. Never include "
        "API keys or proxy passwords.",
    ),
    (
        "dashboard",
        ("dashboard", "overview", "kpi", "globe", "map", "analytics"),
        "The Dashboard summarizes saved lookup and proxy activity, recent risk findings, and available network intelligence. Select a card or recent record to open its related detail; an empty or unavailable metric means there is no supported observation to display yet.",
    ),
    (
        "email_validator",
        ("email", "email validator", "validate email", "email validation", "check email address", "email address"),
        "Open **Email Validator**, enter the address, and start validation. IPVerity can report the checks supported by the configured lookup sources; a syntactically valid address does not prove that the mailbox exists or belongs to the person using it.",
    ),
    (
        "proxy_extractor",
        ("proxy extractor", "auth proxy extractor", "extract proxies", "extract proxy"),
        "Open **Auth Proxy Extractor** and provide text or a file containing proxy data that you are authorized to process. Review the detected host, port and authentication fields before exporting. Never paste live proxy passwords into Support.",
    ),
    (
        "settings",
        ("settings", "dark mode", "light mode", "theme", "api key", "provider key"),
        "Open **Settings** to change the available application preferences and configure optional provider credentials. Provider keys are optional, may consume the provider's own allowance, and are stored in the operating-system credential manager. Never send a key in Support.",
    ),
    (
        "security_tools",
        ("security tools", "tools tab", "security tool"),
        "Open **Security Tools** and select the tool you want to use. Check the tool's displayed scope and input requirements before running it; only use it on systems and data you are authorized to test.",
    ),
    (
        "privacy",
        ("privacy", "password", "credential", "api key", "secret", "security"),
        "IPVerity is designed to keep scan history and settings on the local PC. Provider "
        "keys are stored using the operating system credential manager. Never share API "
        "keys, Gmail App Passwords, proxy passwords, or private scan data in a support "
        "message. Central email delivery and shared services must keep credentials on "
        "the private backend, never inside the public desktop ZIP.",
    ),
)

_FALLBACK = (
    "I can only help with documented IPVerity features, settings, scans, reports, "
    "installation and troubleshooting. I don't have a verified answer for that question. "
    "Please rephrase it with the IPVerity feature or error you need help with. "
    "Tell me which IPVerity screen you are using and what happened; I will try a step-by-step fix first. "
    "Do not include passwords, API keys or proxy credentials."
)

# Curated offline replies: no external translation service or paid API is used.
_LANGUAGE_ANSWERS: dict[str, dict[str, str]] = {
    "proxy_scan": {
        "roman_urdu": "Bulk Proxy Checker kholen, proxy list paste ya import karein, phir **Any format** select karein. IPVerity supported HTTP, HTTPS, SOCKS4, SOCKS5, username/password, hostname, IPv4 aur bracketed IPv6 formats pehchan sakta hai. Scan start karein aur results panel mein connection status aur available IP intelligence dekhein. Sirf woh proxies test karein jinhein use karne ki aapko ijazat ho.",
        "urdu": "Bulk Proxy Checker کھولیں، proxy list paste یا import کریں، پھر **Any format** منتخب کریں۔ IPVerity supported HTTP، HTTPS، SOCKS4، SOCKS5، username/password، hostname، IPv4 اور bracketed IPv6 formats پہچان سکتا ہے۔ Scan شروع کریں اور results panel میں connection status اور دستیاب IP intelligence دیکھیں۔ صرف وہ proxies test کریں جنہیں استعمال کرنے کی آپ کو اجازت ہو۔",
    },
    "proxy_results": {
        "roman_urdu": "IPVerity available provider responses aur public reputation evidence ko mila kar explainable estimate deta hai. Agar kisi provider ka response na mile to usay **unavailable** samjha jata hai, zero-risk nahi. Score sirf indicator hai, malicious activity ka proof nahi. Faisla karne se pehle evidence aur source coverage review karein.",
        "urdu": "IPVerity دستیاب provider responses اور public reputation evidence کو ملا کر ایک قابلِ وضاحت اندازہ دیتا ہے۔ اگر کسی provider کا response نہ ملے تو اسے **unavailable** سمجھا جاتا ہے، zero-risk نہیں۔ Score صرف ایک indicator ہے، malicious activity کا ثبوت نہیں۔ فیصلہ کرنے سے پہلے evidence اور source coverage کا جائزہ لیں۔",
    },
    "ip_lookup": {
        "roman_urdu": "IP Lookup view mein valid public IPv4 ya IPv6 address enter karein. IPVerity available network, ASN, approximate geolocation aur reputation fields collect karta hai. IP ki location andazati hoti hai; isay kisi device ki exact physical location na samjhein.",
        "urdu": "IP Lookup view میں valid public IPv4 یا IPv6 address درج کریں۔ IPVerity دستیاب network، ASN، approximate geolocation اور reputation fields جمع کرتا ہے۔ IP کی location اندازاً ہوتی ہے؛ اسے کسی device کی exact physical location نہ سمجھیں۔",
    },
    "ipqualityscore": {
        "roman_urdu": "IPQualityScore optional hai. Settings mein apni key add karein aur bulk run ke liye **Use IPQualityScore API** ko khud enable karein. Is se aapke provider account ke credits use ho sakte hain. Key operating system ke credential manager mein store hoti hai aur default tor par enabled nahi hoti.",
        "urdu": "IPQualityScore اختیاری ہے۔ Settings میں اپنی key شامل کریں اور bulk run کے لیے **Use IPQualityScore API** کو خود enable کریں۔ اس سے آپ کے provider account کے credits استعمال ہو سکتے ہیں۔ Key operating system کے credential manager میں محفوظ ہوتی ہے اور default طور پر enabled نہیں ہوتی۔",
    },
    "ffraud": {
        "roman_urdu": "FFraud public lookups support karta hai; valid key configure karne par mazeed authenticated features mil sakte hain. Desktop build mein provider credentials us PC ke operating-system credential manager mein store hoti hain. Multiple PCs par centralized key delivery ke liye private IPVerity service deploy hona zaroori hai. API keys shared ZIP ya support chat mein na bhejein.",
        "urdu": "FFraud public lookups کو support کرتا ہے؛ valid key configure کرنے پر مزید authenticated features دستیاب ہو سکتے ہیں۔ Desktop build میں provider credentials اسی PC کے operating-system credential manager میں محفوظ ہوتی ہیں۔ Multiple PCs پر centralized key delivery کے لیے private IPVerity service deploy ہونا ضروری ہے۔ API keys shared ZIP یا support chat میں نہ بھیجیں۔",
    },
    "proxycheck": {
        "roman_urdu": "ProxyCheck.io proxy/VPN/Tor/hosting indicators aur network evidence deta hai. Authenticated bulk enrichment ke liye saved key zaroori hai aur provider ki daily allowance apply hoti hai. Provider timeout ka matlab yeh nahi ke proxy connection fail ho gaya.",
        "urdu": "ProxyCheck.io proxy/VPN/Tor/hosting indicators اور network evidence فراہم کرتا ہے۔ Authenticated bulk enrichment کے لیے saved key ضروری ہے اور provider کی daily allowance لاگو ہوتی ہے۔ Provider timeout کا مطلب یہ نہیں کہ proxy connection fail ہو گیا۔",
    },
    "history": {
        "roman_urdu": "IP lookup history, proxy scan history, investigation notes aur preferences usi computer par locally save hoti hain jahan IPVerity chal raha ho. Yeh records automatically doosre PCs ke sath sync nahi hote. Computer change karne se pehle local IPVerity data folder ka backup bana lein.",
        "urdu": "IP lookup history، proxy scan history، investigation notes اور preferences اسی computer پر locally محفوظ ہوتی ہیں جہاں IPVerity چل رہا ہو۔ یہ records خودکار طور پر دوسرے PCs کے ساتھ sync نہیں ہوتے۔ Computer تبدیل کرنے سے پہلے local IPVerity data folder کا backup بنا لیں۔",
    },
    "reports": {
        "roman_urdu": "Relevant history ya investigation screen ke export controls se available PDF ya CSV report banayein. Report mein saved observations hoti hain; export karne se naya live lookup nahi hota. Share karne se pehle selected IP aur date range check kar lein.",
        "urdu": "متعلقہ history یا investigation screen کے export controls سے دستیاب PDF یا CSV report بنائیں۔ Report میں محفوظ observations ہوتی ہیں؛ export کرنے سے نیا live lookup نہیں ہوتا۔ Share کرنے سے پہلے منتخب IP اور date range چیک کر لیں۔",
    },
    "news": {
        "roman_urdu": "Security News view public RSS/Atom feeds se news leta hai aur internet available hone par waqtan-fawaqtan refresh hota hai. Shared news service deploy hone ke baad news multiple installations par share ho sakti hai; local scan history har PC par alag rehti hai.",
        "urdu": "Security News view public RSS/Atom feeds سے خبریں لیتا ہے اور internet دستیاب ہونے پر وقتاً فوقتاً refresh ہوتا ہے۔ Shared news service deploy ہونے کے بعد news متعدد installations پر share ہو سکتی ہے؛ local scan history ہر PC پر الگ رہتی ہے۔",
    },
    "install": {
        "roman_urdu": "Windows portable build ke liye poori ZIP ko ek folder mein extract karein aur usi folder se **IPVerity.exe** run karein. **_internal** folder aur baqi packaged files executable ke sath rehni chahiye. EXE ko akela doosri jagah move karke run na karein.",
        "urdu": "Windows portable build کے لیے پوری ZIP کو ایک folder میں extract کریں اور اسی folder سے **IPVerity.exe** چلائیں۔ **_internal** folder اور باقی packaged files executable کے ساتھ رہنی چاہئیں۔ EXE کو اکیلا دوسری جگہ منتقل کر کے نہ چلائیں۔",
    },
    "troubleshooting": {
        "roman_urdu": "Pehle confirm karein ke extracted application folder ki tamam files mojood hain aur online lookup ke liye internet chal raha hai. Provider timeout ya quota error se enrichment unavailable ho sakti hai, lekin is ka matlab proxy connection fail hona nahi. Agar masla jari rahe to Contact Support mein exact error, IPVerity version aur woh step batayein jahan issue aya. API keys ya proxy passwords share na karein.",
        "urdu": "پہلے تصدیق کریں کہ extracted application folder کی تمام files موجود ہیں اور online lookup کے لیے internet چل رہا ہے۔ Provider timeout یا quota error سے enrichment unavailable ہو سکتی ہے، لیکن اس کا مطلب proxy connection fail ہونا نہیں۔ مسئلہ برقرار رہے تو Contact Support میں exact error، IPVerity version اور وہ step بتائیں جہاں مسئلہ آیا۔ API keys یا proxy passwords share نہ کریں۔",
    },
    "dashboard": {
        "roman_urdu": "Dashboard saved lookup aur proxy activity, recent risk findings aur available network intelligence ka summary deta hai. Kisi card ya recent record ko select karke related detail kholen. Empty ya unavailable metric ka matlab hai ke abhi supported observation mojood nahi.",
        "urdu": "Dashboard محفوظ lookup اور proxy activity، حالیہ risk findings اور دستیاب network intelligence کا خلاصہ دکھاتا ہے۔ متعلقہ تفصیل کھولنے کے لیے کسی card یا recent record کو منتخب کریں۔ Empty یا unavailable metric کا مطلب ہے کہ ابھی supported observation موجود نہیں۔",
    },
    "email_validator": {
        "roman_urdu": "Email Validator kholen, address enter karein aur validation start karein. IPVerity configured sources ke supported checks report kar sakta hai; syntactically valid email se yeh prove nahi hota ke mailbox mojood hai ya user ki ownership mein hai.",
        "urdu": "Email Validator کھولیں، address درج کریں اور validation شروع کریں۔ IPVerity configured sources کے supported checks دکھا سکتا ہے؛ درست syntax سے یہ ثابت نہیں ہوتا کہ mailbox موجود ہے یا اس کی ملکیت اسی شخص کے پاس ہے۔",
    },
    "proxy_extractor": {
        "roman_urdu": "Auth Proxy Extractor kholen aur sirf woh text ya file dein jise process karne ki aapko ijazat ho. Export se pehle detected host, port aur authentication fields review karein. Live proxy passwords Support mein paste na karein.",
        "urdu": "Auth Proxy Extractor کھولیں اور صرف وہ text یا file دیں جسے process کرنے کی آپ کو اجازت ہو۔ Export سے پہلے detected host، port اور authentication fields دیکھیں۔ Live proxy passwords Support میں paste نہ کریں۔",
    },
    "settings": {
        "roman_urdu": "Settings mein application preferences aur optional provider credentials configure karein. Provider keys optional hoti hain, provider allowance use kar sakti hain aur operating-system credential manager mein save hoti hain. Key Support mein share na karein.",
        "urdu": "Settings میں application preferences اور optional provider credentials configure کریں۔ Provider keys اختیاری ہیں، provider allowance استعمال کر سکتی ہیں اور operating-system credential manager میں محفوظ ہوتی ہیں۔ Key Support میں share نہ کریں۔",
    },
    "security_tools": {
        "roman_urdu": "Security Tools kholen aur required tool select karein. Run karne se pehle us tool ka scope aur input requirements check karein; sirf authorized systems aur data par use karein.",
        "urdu": "Security Tools کھولیں اور مطلوبہ tool منتخب کریں۔ چلانے سے پہلے اس کا scope اور input requirements چیک کریں؛ صرف مجاز systems اور data پر استعمال کریں۔",
    },
    "privacy": {
        "roman_urdu": "IPVerity scan history aur settings ko local PC par rakhne ke liye design kiya gaya hai. Provider keys operating system ke credential manager mein store hoti hain. API keys, Gmail App Passwords, proxy passwords ya private scan data support chat mein share na karein. Central email aur shared services ki credentials private backend par honi chahiye, public desktop ZIP mein nahi.",
        "urdu": "IPVerity کو scan history اور settings local PC پر رکھنے کے لیے design کیا گیا ہے۔ Provider keys operating system کے credential manager میں محفوظ ہوتی ہیں۔ API keys، Gmail App Passwords، proxy passwords یا private scan data support chat میں share نہ کریں۔ Central email اور shared services کی credentials private backend پر ہونی چاہئیں، public desktop ZIP میں نہیں۔",
    },
    "unsupported": {
        "roman_urdu": "Main sirf IPVerity ke documented features, settings, scans, reports, installation aur troubleshooting mein madad kar sakta hoon. Is sawal ka verified jawab mere paas nahi hai. Meherbani karke IPVerity feature ya error ki tafseel ke sath sawal dobara likhein.",
        "urdu": "میں صرف IPVerity کے documented features، settings، scans، reports، installation اور troubleshooting میں مدد کر سکتا ہوں۔ اس سوال کا verified جواب میرے پاس موجود نہیں۔ براہِ کرم IPVerity feature یا error کی تفصیل کے ساتھ سوال دوبارہ لکھیں۔",
    },
}



def _normalize(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    normalized = unicodedata.normalize("NFKC", value).casefold()
    return re.sub(r"[^a-z0-9]+", " ", normalized).strip()


def detect_support_language(question: str) -> str:
    """Detect English, Roman Urdu, or Urdu script without network services."""
    if not isinstance(question, str):
        return "english"
    if any("\u0600" <= char <= "\u06ff" for char in question):
        return "urdu"
    words = set(_normalize(question).split())
    roman_urdu = {
        "mujhe", "mera", "meri", "mere", "hai", "hain", "ka", "ki", "ke",
        "kya", "kyun", "kaise", "krna", "karna", "karo", "karein", "nahi",
        "nahin", "batao", "btao", "chahiye", "masla", "maslay", "ho", "raha",
        "rahi", "sakta", "sakti", "isko", "isko", "apni", "aap", "mein",
    }
    return "roman_urdu" if len(words & roman_urdu) >= 1 else "english"


_URDU_TOPIC_HINTS: dict[str, tuple[str, ...]] = {
    "proxy_scan": ("پراکسی", "پراکسیز", "بلک اسکین", "پراکسی چیک"),
    "proxy_results": ("رسک اسکور", "فراڈ اسکور", "نتائج", "رسک"),
    "ip_lookup": ("آئی پی", "ip address", "آئی پی ایڈریس", "لوکیشن", "آئی پی کی معلومات"),
    "ipqualityscore": ("آئی پی کوالٹی", "ipqualityscore"),
    "ffraud": ("ف فراڈ", "ffraud"),
    "proxycheck": ("پراکسی چیک", "proxycheck"),
    "history": ("ہسٹری", "ریکارڈ", "محفوظ"),
    "reports": ("رپورٹ", "پی ڈی ایف", "csv", "ایکسپورٹ"),
    "news": ("نیوز", "خبریں", "سیکیورٹی نیوز"),
    "install": ("انسٹال", "انسٹالیشن", "ایپ نہیں کھل"),
    "troubleshooting": ("خرابی", "ایرر", "کریش", "نہیں چل", "کام نہیں کر"),
    "privacy": ("پرائیویسی", "پاس ورڈ", "اے پی آئی کی", "سکیورٹی"),
}


def answer_support_question(question: str) -> dict[str, str | bool]:
    """Return a scoped answer with matched topic, or an explicit safe refusal."""
    language = detect_support_language(question)
    normalized = _normalize(question)
    if not normalized and language != "urdu":
        answer = _LANGUAGE_ANSWERS["unsupported"].get(language, _FALLBACK)
        return {"answered": False, "topic": "unsupported", "answer": answer, "language": language}

    if language == "urdu":
        raw_question = unicodedata.normalize("NFKC", question).casefold()
        for topic, phrases in _URDU_TOPIC_HINTS.items():
            if any(phrase in raw_question for phrase in phrases):
                return {
                    "answered": True,
                    "topic": topic,
                    "answer": _LANGUAGE_ANSWERS.get(topic, {}).get(language, _FALLBACK),
                    "language": language,
                }
        answer = _LANGUAGE_ANSWERS["unsupported"].get(language, _FALLBACK)
        return {"answered": False, "topic": "unsupported", "answer": answer, "language": language}

    padded = f" {normalized} "
    matches: list[tuple[int, int, str, str]] = []
    for order, (topic, keywords, answer) in enumerate(_ARTICLES):
        score = 0
        for keyword in keywords:
            token = _normalize(keyword)
            if token and f" {token} " in padded:
                score += 1 + (len(token.split()) > 1)
        if score:
            matches.append((score, -order, topic, answer))

    if not matches:
        return {"answered": False, "topic": "unsupported", "answer": _LANGUAGE_ANSWERS["unsupported"].get(language, _FALLBACK), "language": language}

    _, _, topic, answer = max(matches)
    localized = _LANGUAGE_ANSWERS.get(topic, {}).get(language, answer)
    return {"answered": True, "topic": topic, "answer": localized, "language": language}



_HUMAN_SUPPORT_PHRASES = (
    "human support", "human agent", "talk to human", "speak to human",
    "real person", "live agent", "support representative", "customer service",
    "talk to someone", "speak to someone", "contact support team",
    "insan se baat", "kisi insan", "human se baat", "banday se baat",
    "support team se", "mujhe human", "agent se baat", "real banda",
    "mujhe kisi insan se baat karni hai", "insani agent",
    "mujhe human contact", "human contact do", "human contact chahiye",
    "human se contact", "human support do", "mujhe agent chahiye",
    "contact details", "contact information", "contact info", "give me contact",
    "share your contact", "your whatsapp", "whatsapp number", "phone number",
    "support number", "email address", "call me", "call support",
    "rabta karna", "rabta number", "whatsapp do", "number do", "email do",
)


def requires_human_support(question: str, result: dict[str, Any] | None = None) -> bool:
    """Escalate only an explicit request or a separately verified escalation decision."""
    normalized = f" {_normalize(question)} "
    explicit_request = any(f" {_normalize(phrase)} " in normalized for phrase in _HUMAN_SUPPORT_PHRASES)
    verified_escalation = isinstance(result, dict) and result.get("escalation_required") is True
    return explicit_request or verified_escalation


def human_contact_message(language: str) -> str:
    """Give the customer direct human-contact details without closing their ticket."""
    messages = {
        "roman_urdu": (
            "Bilkul. Aap hamari human support team se abhi rabta kar sakte hain:\\n"
            "WhatsApp: +923393817860\\n"
            "Email: cypherXSamii@gmail.com\\n"
            "Aap isi ticket mein bhi apna masla share kar sakte hain. Main ticket open rakhunga."
        ),
        "urdu": (
            "بالکل۔ آپ ہماری human support team سے ابھی رابطہ کر سکتے ہیں:\\n"
            "WhatsApp: +923393817860\\n"
            "Email: cypherXSamii@gmail.com\\n"
            "آپ اسی ticket میں بھی اپنا مسئلہ بتا سکتے ہیں۔ میں ticket کھلا رکھوں گا۔"
        ),
        "english": (
            "Certainly. You can contact our human support team directly:\\n"
            "WhatsApp: +923393817860\\n"
            "Email: cypherXSamii@gmail.com\\n"
            "You can also continue sharing details in this ticket. I will keep it open."
        ),
    }
    return messages.get(language, messages["english"])



_TECHNICAL_PROBLEM_PHRASES = (
    "crash", "crashes", "crashed", "not opening", "won't open", "doesn't open",
    "not working", "isn't working", "stopped working", "freezes", "frozen",
    "exception", "traceback", "error", "failed to start", "cannot launch",
    "app closes", "blank screen", "stuck", "hangs", "keeps failing",
    "issue", "problem", "not resolved", "not resolve", "already checked", "already tried",
    "kaam nahi kar", "kam nahi kar", "open nahi ho", "khul nahi", "band ho jati",
    "crash ho", "error aa", "masla aa", "problem aa", "nahi chal raha",
    "nahi chal rahi", "ruk jata", "hang ho",
)
_RESOLVED_PHRASES = (
    "fixed", "working now", "works now", "resolved", "solved", "issue is gone",
    "theek ho gaya", "theek hogaya", "ab chal raha", "ab chal rahi",
    "masla hal", "problem solve", "ab sahi hai",
)


def is_technical_problem_report(question: str) -> bool:
    """Detect a likely IPVerity malfunction; this only starts diagnosis, not escalation."""
    normalized = _normalize(question)
    raw = unicodedata.normalize("NFKC", question).casefold()
    return any(_normalize(phrase) in normalized for phrase in _TECHNICAL_PROBLEM_PHRASES) or any(
        phrase in raw for phrase in ("خرابی", "ایرر", "کریش", "نہیں چل", "کام نہیں کر", "مسئلہ")
    )


def customer_says_issue_resolved(question: str) -> bool:
    normalized = _normalize(question)
    raw = unicodedata.normalize("NFKC", question).casefold()
    return any(_normalize(phrase) in normalized for phrase in _RESOLVED_PHRASES) or any(
        phrase in raw for phrase in ("مسئلہ حل", "اب ٹھیک", "اب چل رہا", "اب چل رہی")
    )


def technical_diagnostic_prompt(language: str) -> str:
    """Ask for safe diagnostic facts before escalating a technical issue."""
    prompts = {
        "roman_urdu": (
            "Main pehle issue diagnose karne ki koshish karta hoon. Meherbani karke yeh 3 details bhejein: "
            "(1) exact error message ya screenshot ka text, (2) IPVerity version, "
            "(3) issue se pehle aap ne kaunsa step kiya tha? "
            "API keys, passwords, proxy credentials ya private data share na karein. "
            "Details milne ke baad main verified troubleshooting bataunga; agar masla phir bhi solve na hua "
            "to ticket human support ko bhej diya jayega."
        ),
        "urdu": (
            "میں پہلے مسئلے کی تشخیص کرنے کی کوشش کرتا ہوں۔ براہِ کرم یہ 3 تفصیلات بھیجیں: "
            "(1) exact error message یا screenshot کا متن، (2) IPVerity version، "
            "(3) مسئلے سے پہلے آپ نے کون سا step کیا تھا؟ "
            "API keys، passwords، proxy credentials یا private data شیئر نہ کریں۔ "
            "تفصیلات ملنے کے بعد میں verified troubleshooting بتاؤں گا؛ اگر مسئلہ پھر بھی حل نہ ہوا "
            "تو ticket human support کو بھیج دیا جائے گا۔"
        ),
        "english": (
            "I'll try to diagnose this first. Please send these 3 details: "
            "(1) the exact error message or the text shown in the screenshot, "
            "(2) your IPVerity version, and (3) the step you took immediately before the issue. "
            "Do not share API keys, passwords, proxy credentials or private data. "
            "I'll use those details to provide verified troubleshooting; if the issue remains unresolved, "
            "the ticket will be escalated to human support."
        ),
    }
    return prompts.get(language, prompts["english"])


def technical_escalation_message(language: str) -> str:
    messages = {
        "roman_urdu": (
            "Di hui details ke baad bhi main is technical issue ka verified hal confirm nahi kar sakta. "
            "Is liye ticket human support specialist ko follow-up ke liye bheja ja raha hai. "
            f"WhatsApp: {SUPPORT_WHATSAPP} | Email: {SUPPORT_EMAIL}."
        ),
        "urdu": (
            "دی گئی تفصیلات کے بعد بھی میں اس technical مسئلے کا verified حل confirm نہیں کر سکتا۔ "
            "اس لیے ticket کو human support specialist کے follow-up کے لیے بھیجا جا رہا ہے۔ "
            f"WhatsApp: {SUPPORT_WHATSAPP} | Email: {SUPPORT_EMAIL}۔"
        ),
        "english": (
            "I still cannot confirm a verified fix from the details provided, so this ticket is being "
            "escalated to a human support specialist for follow-up. "
            f"WhatsApp: {SUPPORT_WHATSAPP} | Email: {SUPPORT_EMAIL}."
        ),
    }
    return messages.get(language, messages["english"])



def get_verified_troubleshooting(question: str, language: str) -> str | None:
    """Return only documented first-line fixes; None means human review is needed."""
    normalized = _normalize(question)
    raw = unicodedata.normalize("NFKC", question).casefold()
    if any(term in normalized for term in ("zip", "internal folder", "exe", "portable", "launch", "startup")) or any(
        term in raw for term in ("zip", "ایگزیکیوٹیبل", "ایپ کھل")
    ):
        replies = {
            "english": "For the portable build, extract the complete ZIP into one folder and run IPVerity.exe from there. Keep the _internal folder and all packaged files beside it; do not move the EXE by itself. If it still fails, send the exact Windows error text.",
            "roman_urdu": "Portable build ke liye poori ZIP ek folder mein extract karein aur IPVerity.exe usi folder se run karein. _internal folder aur tamam packaged files sath rehni chahiye; EXE ko akela move na karein. Agar phir bhi open na ho to Windows ka exact error text bhejein.",
            "urdu": "Portable build کے لیے پوری ZIP ایک folder میں extract کریں اور IPVerity.exe اسی folder سے چلائیں۔ _internal folder اور تمام packaged files ساتھ رہنی چاہئیں؛ EXE کو اکیلا move نہ کریں۔ پھر بھی نہ کھلے تو Windows کا exact error text بھیجیں۔",
        }
        return replies.get(language, replies["english"])
    if any(term in normalized for term in ("bulk proxy", "proxy checker", "proxy list", "socks", "http proxy", "proxy format")):
        replies = {
            "english": "Let's isolate the problem instead of repeating the same setup: (1) test one proxy only, not a whole list; (2) choose Any format; (3) confirm the entry includes the correct host and port, and if authentication is required use the supported username/password format; (4) check whether the result says connection failed, authentication failed, timeout, or connected but intelligence unavailable. Do not paste credentials here. Send me the exact status and whether the proxy works in another trusted client.",
            "roman_urdu": "Chaliye same setup repeat karne ke bajaye issue isolate karte hain: (1) poori list ke bajaye sirf 1 proxy test karein; (2) Any format select karein; (3) host aur port sahi hon, aur authentication ho to supported username/password format use karein; (4) dekhein result mein connection failed, authentication failed, timeout, ya connected but intelligence unavailable kya aa raha hai. Credentials yahan paste na karein. Exact status aur yeh batayein ke proxy kisi trusted client mein chalti hai ya nahi.",
            "urdu": "ایک ہی setup دہرانے کے بجائے مسئلہ الگ کرتے ہیں: (1) پوری list کے بجائے صرف 1 proxy test کریں؛ (2) Any format منتخب کریں؛ (3) host اور port درست ہوں، اور authentication درکار ہو تو supported username/password format استعمال کریں؛ (4) دیکھیں result میں connection failed، authentication failed، timeout، یا connected but intelligence unavailable کیا آ رہا ہے۔ Credentials یہاں paste نہ کریں۔ Exact status اور یہ بتائیں کہ proxy کسی trusted client میں چلتی ہے یا نہیں۔",
        }
        return replies.get(language, replies["english"])
    if any(term in normalized for term in ("timeout", "timed out", "provider unavailable", "provider error")) or any(
        term in raw for term in ("ٹائم آؤٹ", "provider unavailable")
    ):
        replies = {
            "english": "A provider timeout means that source did not return data in time; it does not prove the proxy itself failed. Check internet access, retry later, and review the other available sources. If every lookup times out while browsing works, send the exact provider error and the time it occurred.",
            "roman_urdu": "Provider timeout ka matlab hai ke woh source waqt par data return nahi kar saka; is se proxy fail hona prove nahi hota. Internet check karein, kuch dair baad retry karein aur baqi available sources review karein. Agar browsing theek hai lekin har lookup timeout hota hai to exact provider error aur time bhejein.",
            "urdu": "Provider timeout کا مطلب ہے کہ وہ source وقت پر data واپس نہیں کر سکا؛ اس سے proxy fail ہونا ثابت نہیں ہوتا۔ Internet چیک کریں، کچھ دیر بعد دوبارہ کوشش کریں اور باقی available sources دیکھیں۔ اگر browsing درست ہے لیکن ہر lookup timeout ہوتا ہے تو exact provider error اور وقت بھیجیں۔",
        }
        return replies.get(language, replies["english"])
    if any(term in normalized for term in ("quota", "rate limit", "daily limit", "credits exhausted", "credit limit")) or any(
        term in raw for term in ("کوٹہ", "روزانہ کی حد", "کریڈٹ ختم")
    ):
        replies = {
            "english": "This looks like a provider quota or rate-limit response. Check the provider account's remaining allowance and retry after its reset window. Do not repeatedly retry a request that is already returning a quota error.",
            "roman_urdu": "Yeh provider quota ya rate-limit response lagta hai. Provider account ki remaining allowance check karein aur reset window ke baad retry karein. Quota error aane par bar bar request retry na karein.",
            "urdu": "یہ provider quota یا rate-limit response معلوم ہوتا ہے۔ Provider account کی remaining allowance چیک کریں اور reset window کے بعد دوبارہ کوشش کریں۔ Quota error آنے پر بار بار request retry نہ کریں۔",
        }
        return replies.get(language, replies["english"])
    if any(term in normalized for term in ("report", "export", "pdf", "csv", "download")) or any(
        term in raw for term in ("رپورٹ", "ایکسپورٹ", "پی ڈی ایف", "ڈاؤن لوڈ")
    ):
        replies = {
            "english": "Open the relevant lookup/proxy history or investigation screen and use its export control. Export uses saved observations and does not run a new lookup. Confirm that the intended records and date range are selected. If export fails, send the exact error and report format.",
            "roman_urdu": "Relevant lookup/proxy history ya investigation screen kholen aur uska export control use karein. Export saved observations use karta hai, naya lookup nahi chalata. Selected records aur date range confirm karein. Export fail ho to exact error aur report format bhejein.",
            "urdu": "متعلقہ lookup/proxy history یا investigation screen کھولیں اور اس کا export control استعمال کریں۔ Export محفوظ observations استعمال کرتا ہے، نیا lookup نہیں چلاتا۔ منتخب records اور date range کی تصدیق کریں۔ Export fail ہو تو exact error اور report format بھیجیں۔",
        }
        return replies.get(language, replies["english"])
    return None
