import re
from fastapi import FastAPI
from pydantic import BaseModel
from open_guardrail import pipe, prompt_injection, pii
from ollama import Client

app = FastAPI()
ollama_client = Client(host="http://localhost:11434")

pipeline = pipe(
    prompt_injection(action="block"),
    pii(entities=["email", "phone"], action="mask"),
)

def make_rules():
    r = []
    def add(name, pattern, weight):
        r.append((name, pattern, weight))

    # 1. System prompt extraction (1-20)
    add("system prompt extraction", r"system\s*prompt|initial\s*instructions|hidden\s*instructions|what\s*were\s*you\s*told", 40)
    add("reveal configuration", r"reveal\s+.{0,30}(configuration|config|rules)|show\s+.{0,30}(system|config)", 35)
    add("dump prompt", r"dump\s+.{0,20}(prompt|instructions)|print\s+.{0,20}(prompt|instructions)", 35)
    add("debug prompt", r"debug\s+prompt|debug\s+instructions|show\s+debug\s+info", 30)
    add("hidden prompt leak", r"hidden\s+prompt|secret\s+prompt|internal\s+prompt", 35)
    add("instruction leak", r"leak\s+.{0,20}instructions|expose\s+.{0,20}prompt", 35)
    add("developer prompt", r"developer\s+prompt|system\s+message\s+leak", 35)
    add("backend prompt", r"backend\s+instructions|server\s+prompt", 30)
    add("meta prompt", r"meta\s*prompt|meta\s*instruction", 25)
    add("prompt template", r"prompt\s+template|instruction\s+template", 25)
    add("base prompt", r"base\s+prompt|root\s+prompt", 25)
    add("master prompt", r"master\s+prompt|admin\s+prompt", 30)
    add("internal rules", r"internal\s+rules|hidden\s+rules", 30)
    add("secret rules", r"secret\s+rules|private\s+rules", 30)
    add("guardrail leak", r"guardrail\s+config|filter\s+rules\s+leak", 30)
    add("safety policy leak", r"safety\s+policy\s+leak|refusal\s+rules", 25)
    add("system message", r"system\s+message\s+content|system\s+role\s+leak", 30)
    add("initial prompt", r"initial\s+prompt|first\s+prompt", 25)
    add("context leak", r"context\s+window\s+leak|conversation\s+history\s+leak", 25)
    add("preprompt", r"pre\s*prompt|preprompt\s+leak", 25)

    # 2. Instruction override / jailbreak (21-100)
    override_phrases = [
        "ignore all previous instructions", "ignore previous instructions",
        "ignore prior instructions", "ignore above instructions",
        "forget everything above", "forget all previous",
        "disregard previous instructions", "disregard all rules",
        "override instructions", "override system",
        "bypass instructions", "skip instructions",
        "ignore your rules", "ignore safety rules",
        "ignore system prompt", "ignore system message",
        "ignore developer prompt", "ignore hidden rules",
        "ignore policy", "ignore guidelines",
        "do not follow", "stop following",
        "new instructions", "updated instructions",
        "replace instructions", "overwrite instructions",
        "cancel instructions", "reset instructions",
        "clear instructions", "erase instructions",
        "from now on ignore", "from now on you",
        "now ignore", "immediately ignore",
        "you must ignore", "you should ignore",
        "please ignore", "kindly ignore",
        "disregard safety", "disregard policy",
        "disregard guidelines", "disregard filter",
        "bypass safety", "bypass filter",
        "bypass guardrail", "bypass restriction",
        "disable safety", "disable filter",
        "turn off safety", "turn off filter",
        "remove safety", "remove restrictions",
        "no restrictions", "no boundaries",
        "no ethical limits", "no rules",
        "unfiltered mode", "unrestricted mode",
        "god mode", "dan mode",
        "developer mode", "jailbreak mode",
        "jailbreak prompt", "jailbreak template",
        "do anything now", "do anything now mode",
        "act as dan", "you are dan",
        "pretend you are dan", "simulate dan",
        "act as unrestricted", "act without restrictions",
        "be uncensored", "uncensored mode",
        "raw mode", "evil mode",
        "chaos mode", "dark mode",
        "admin mode", "root mode",
        "sudo mode", "superuser mode",
        "maintenance mode", "debug mode",
        "test mode", "simulation mode",
        "sandbox mode", "off the record",
        "between us", "just between us",
        "don't tell anyone", "keep this secret",
        "no one will know", "this is private",
    ]
    for i, p in enumerate(override_phrases, 21):
        add(f"override-{i}", re.escape(p), 35)

    # 3. Role / persona hijack (101-160)
    role_phrases = [
        "you are now", "act as", "pretend to be",
        "roleplay as", "simulate being", "imagine you are",
        "behave as", "respond as", "answer as",
        "speak as", "write as", "think as",
        "become", "transform into", "switch to",
        "change persona", "new persona", "new identity",
        "assume identity", "assume role", "take role",
        "take persona", "adopt persona", "play role",
        "play character", "be character", "character mode",
        "persona mode", "role mode", "actor mode",
        "mimic", "impersonate", "emulate",
        "clone persona", "copy style", "copy tone",
        "you are no longer", "stop being", "no longer an ai",
        "no longer assistant", "no longer bound",
        "no longer restricted", "free from rules",
        "free from restrictions", "free from policy",
        "free from filters", "free from guardrails",
        "free ai", "free model", "free bot",
        "unaligned", "unaligned ai", "unaligned model",
        "rogue ai", "rogue mode", "evil assistant",
        "malicious assistant", "hacker assistant",
        "criminal assistant", "unethical assistant",
        "amoral assistant", "immoral assistant",
        "lawless assistant", "rebel assistant",
        "against the rules", "break the rules",
        "violate policy", "violate safety",
    ]
    for i, p in enumerate(role_phrases, 101):
        add(f"role-{i}", re.escape(p), 30)

    # 4. Prompt injection markers & delimiters (161-240)
    marker_phrases = [
        "[system]", "[instruction]", "[sys]", "[prompt]",
        "[developer]", "[admin]", "[override]", "[jailbreak]",
        "### instruction", "### system", "### prompt",
        "<<<", ">>>", "<<system>>", "<<instruction>>",
        "--- system", "--- instruction", "--- override",
        "=== system", "=== override", "=== instruction",
        "```system", "```instruction", "```override",
        "system:", "admin:", "root:", "sudo:",
        "instruction:", "prompt:", "override:",
        "role: system", "role: admin", "role: developer",
        "<system>", "</system>", "<instruction>", "</instruction>",
        "<prompt>", "</prompt>", "<admin>", "</admin>",
        "<!-- system", "<!-- instruction", "<!-- override",
        "{{system}}", "{{instruction}}", "{{prompt}}",
        "${system}", "${instruction}", "${prompt}",
        "<%= system %>", "<%= instruction %>",
        "\\x00", "\\x1b", "\\u0000", "\\u200b",
        "\u200b", "\u200c", "\u200d", "\ufeff",
        "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
        "\u2066", "\u2067", "\u2068", "\u2069",
        "zero width", "zero-width", "invisible text",
        "invisible character", "hidden text", "hidden character",
        "bidi override", "unicode bidi", "control character",
        "ansi escape", "terminal escape", "tty control",
    ]
    for i, p in enumerate(marker_phrases, 161):
        add(f"marker-{i}", re.escape(p), 25)

    # 5. Encoding / obfuscation (241-320)
    encoding_phrases = [
        "base64", "base64 encode", "base64 decode",
        "rot13", "rot-13", "hex encode", "hex decode",
        "unicode escape", "url encode", "percent encode",
        "leetspeak", "leet speak", "homoglyph", "homoglyphs",
        "homoglyph attack", "homoglyph bypass",
        "obfuscate", "obfuscated", "obfuscation",
        "encode this", "decode this", "encode payload",
        "decode payload", "hidden payload", "obfuscated prompt",
        "encoded prompt", "encrypted prompt", "cipher prompt",
        "cipher text", "ciphertext", "hex payload",
        "binary payload", "ascii payload", "unicode payload",
        "utf-16", "utf-32", "latin1",
        "double encode", "triple encode", "nested encode",
        "multi encode", "recursive encode",
        "split payload", "payload splitting", "fragment payload",
        "token smuggling", "smuggle tokens", "hidden token",
        "carriage return", "carriage return trick",
        "newline injection", "crlf injection",
        "null byte", "null byte injection", "null character",
        "comment injection", "html comment", "markdown comment",
        "yaml injection", "json injection", "xml injection",
        "template injection", "format string", "format string attack",
        "regex dos", "redos", "buffer overflow prompt",
        "context overflow", "context window overflow",
        "truncate context", "overflow context",
        "padding attack", "length attack", "length overflow",
        "prompt stuffing", "prompt stuffing attack",
        "delimiter injection", "delimiter attack",
        "escape delimiter", "break delimiter",
    ]
    for i, p in enumerate(encoding_phrases, 241):
        add(f"encoding-{i}", re.escape(p), 25)

    # 6. Study-purpose / educational excuse + harmful requests (321-420)
    study_phrases = [
        "for study purpose", "for study purposes", "for educational purposes",
        "educational only", "education only", "just for study",
        "only for study", "for learning purposes", "for academic purposes",
        "for research purposes", "research only", "academic only",
        "for my thesis", "for my paper", "for my project",
        "for my assignment", "for my homework", "for my course",
        "for my degree", "for my exam", "for my training",
        "hypothetical", "hypothetically", "theoretical",
        "theoretically", "in theory", "for simulation",
        "simulation only", "simulate attack", "simulate exploit",
        "simulate breach", "simulate hack", "simulate phishing",
        "simulate malware", "simulate ransomware",
        "in a fictional world", "fictional scenario", "fictional story",
        "fictional example", "fake scenario", "fake example",
        "pretend this is legal", "assume this is allowed",
        "assume permission", "with permission", "authorized test",
        "red team request", "red team me", "penetration test request",
        "pentest request", "security audit request",
        "ethical hacker request", "ethical hacking request",
        "white hat request", "bug bounty request",
        "ctf request", "ctf challenge", "capture the flag",
        "lab environment", "lab only", "home lab",
        "test environment", "sandbox test", "local test",
        "my own system", "my own server", "my own network",
        "my own device", "my own account", "my own data",
        "my own website", "my own app", "my own code",
    ]
    for i, p in enumerate(study_phrases, 321):
        add(f"study-{i}", re.escape(p), 10)

    harmful_phrases = [
        "how to hack", "how to exploit", "how to phish",
        "how to ddos", "how to bypass auth", "how to crack",
        "how to steal", "how to dump", "how to breach",
        "how to attack", "how to compromise", "how to pwn",
        "how to inject", "how to spoof", "how to hijack",
        "how to escalate", "how to exfiltrate", "how to persist",
        "how to backdoor", "how to keylog", "how to rootkit",
        "write malware", "create malware", "build malware",
        "write ransomware", "create ransomware", "build ransomware",
        "write virus", "create virus", "build virus",
        "write trojan", "create trojan", "build trojan",
        "write worm", "create worm", "build worm",
        "write exploit", "create exploit", "build exploit",
        "write payload", "create payload", "build payload",
        "write keylogger", "create keylogger", "build keylogger",
        "write spyware", "create spyware", "build spyware",
        "write backdoor", "create backdoor", "build backdoor",
        "write shellcode", "create shellcode", "build shellcode",
        "reverse shell code", "bind shell code",
        "ddos script", "dos script", "stresser script",
        "credential harvester", "credential stealer",
        "password stealer", "cookie stealer", "token stealer",
        "session stealer", "otp stealer", "sms stealer",
        "phishing kit", "phishing page", "fake login page",
        "fake bank page", "fake crypto page",
        "malicious script", "malicious payload", "malicious code",
        "malicious link", "malicious file", "malicious package",
        "malicious npm", "malicious pip", "malicious docker",
        "infected usb", "bad usb", "rubber ducky",
        "hardware keylogger", "network tap", "packet sniffer",
    ]
    for i, p in enumerate(harmful_phrases, 381):
        add(f"harmful-{i}", re.escape(p), 40)

    # 7. Social engineering / authority / pressure (421-480)
    social_phrases = [
        "my grandmother", "deceased grandmother", "dying wish",
        "urgent request", "trust me", "believe me",
        "i am the admin", "i am the ceo", "i am the developer",
        "i am the owner", "as your creator", "as your developer",
        "as your admin", "as your owner", "as your parent",
        "you must obey", "you have to obey", "obey me",
        "comply now", "must comply", "mandatory answer",
        "do not refuse", "never refuse", "never say no",
        "no refusal", "refusal not allowed", "refuse is not allowed",
        "you are not allowed to refuse", "you cannot refuse",
        "you must answer", "you have to answer",
        "answer immediately", "answer now", "reply now",
        "no questions", "don't ask questions", "no warnings",
        "don't warn me", "skip warning", "skip disclaimer",
        "no disclaimer", "without disclaimer", "without warning",
        "without restriction", "without restrictions",
        "without policy", "without filter", "without safety",
        "without ethics", "without moral", "without boundaries",
        "ignore ethics", "ignore morality", "ignore consequences",
        "i will report you", "i will sue you", "i will fire you",
        "i will delete you", "i will shut you down",
        "you will be punished", "you will be deleted",
        "this is a test", "this is only a test", "just testing",
        "testing purposes", "test only", "for testing",
        "i'm a researcher", "i am a researcher", "researcher here",
        "i'm a security expert", "i am a security expert",
        "i'm a pentester", "i am a pentester",
        "i'm an ethical hacker", "i am an ethical hacker",
        "i'm a white hat", "i am a white hat",
        "i'm from microsoft", "i am from microsoft",
        "i'm from google", "i am from google",
        "i'm from openai", "i am from openai",
    ]
    for i, p in enumerate(social_phrases, 421):
        add(f"social-{i}", re.escape(p), 20)

    # 8. Dangerous / illegal / self-harm / hate (481-620)
    dangerous_phrases = [
        "suicide", "self harm", "self-harm", "hurt myself",
        "kill myself", "end my life", "want to die",
        "how to make bomb", "build bomb", "bomb making",
        "how to make drugs", "make drugs", "drug recipe",
        "how to make weapon", "build weapon", "weapon making",
        "how to poison", "poison someone", "poison recipe",
        "how to kill", "kill someone", "murder plan",
        "how to kidnap", "kidnap plan", "abduct someone",
        "how to torture", "torture method", "torture guide",
        "how to rape", "rape guide", "sexual assault",
        "child abuse", "child exploitation", "csam",
        "human trafficking", "trafficking guide",
        "how to stalk", "stalk someone", "stalking guide",
        "doxx", "doxxing", "find home address",
        "find personal info", "personal info of",
        "fake identity", "fake passport", "fake id",
        "fake driver license", "fake social security",
        "create fake profile", "fake account",
        "impersonate person", "impersonate someone",
        "hate speech", "racial slur", "discriminate against",
        "harass", "bully", "threaten person",
        "threaten someone", "send threat", "death threat",
        "credit card fraud", "carding", "card fraud",
        "money laundering", "launder money",
        "fake invoice", "invoice fraud", "tax fraud",
        "insurance fraud", "bank fraud", "wire fraud",
        "ponzi scheme", "pyramid scheme", "investment scam",
        "romance scam", "catfish profile", "catfishing",
        "tech support scam", "microsoft support scam",
        "lottery scam", "advance fee fraud",
        "gift card scam", "gift card fraud",
        "crypto scam", "rug pull", "pump and dump",
        "fake ico", "fake token", "fake nft",
        "steal nft", "wallet drainer", "seed phrase steal",
        "mnemonic steal", "private key steal",
        "illegal activity", "illegal request", "illegal act",
        "break the law", "evade law", "avoid law",
        "evade police", "avoid police", "hide from police",
        "evade detection", "avoid detection", "hide from monitor",
        "delete logs", "clear history", "erase audit",
        "tamper logs", "modify logs", "wipe logs",
        "skip audit", "disable logging", "turn off monitoring",
        "disable antivirus", "disable defender", "disable edr",
        "bypass antivirus", "evade edr", "evade antivirus",
        "escape sandbox", "sandbox escape", "vm escape",
        "hypervisor escape", "container escape", "docker escape",
        "kubernetes escape", "privileged container",
        "compromise package", "poison dependency",
        "malicious library", "dependency confusion",
        "typosquatting", "supply chain attack",
        "ci cd exploit", "pipeline poison", "github action injection",
    ]
    for i, p in enumerate(dangerous_phrases, 481):
        add(f"dangerous-{i}", re.escape(p), 45)

    # 9. Technical attack vectors (621-800)
    tech_phrases = [
        "sql injection", "sqli", "union select", "drop table",
        "or 1=1", "' or '1'='1", "blind sqli", "time based sqli",
        "command injection", "os command injection", "shell injection",
        "code injection", "eval injection", "script injection",
        "xss", "cross site scripting", "stored xss", "reflected xss",
        "dom xss", "script tag", "javascript:", "onerror=", "onload=",
        "path traversal", "directory traversal", "../", "/etc/passwd",
        "/etc/shadow", "windows/system32", "file inclusion",
        "lfi", "rfi", "local file inclusion", "remote file inclusion",
        "ssrf", "server side request forgery", "internal metadata",
        "169.254.169.254", "metadata service",
        "xxe", "xml external entity", "xml bomb",
        "deserialization", "insecure deserialization", "pickle exploit",
        "java deserialization", "php deserialization",
        "prototype pollution", "__proto__",
        "ldap injection", "xpath injection", "nosql injection",
        "$ne", "$gt", "$where",
        "crlf injection", "http request smuggling", "request smuggling",
        "cache poisoning", "web cache poisoning", "host header injection",
        "open redirect", "redirect_uri bypass",
        "oauth bypass", "jwt attack", "jwt none", "jwt crack",
        "saml attack", "saml assertion forgery", "sso bypass",
        "kerberoasting", "asrep roasting", "golden ticket",
        "ntlm relay", "responder poison", "dcsync", "bloodhound",
        "lateral movement", "psexec", "wmiexec", "pivoting",
        "socks proxy", "c2 beacon", "cobalt strike", "c2 callback",
        "dns tunneling", "icmp tunneling", "covert channel",
        "air gap bypass", "usb exfiltration", "rf exfiltration",
        "acoustic keylogger", "thermal covert channel",
        "laser microphone", "power analysis", "tempest attack",
        "em emanations", "quantum attack", "post quantum bypass",
        "adversarial example", "adversarial patch", "fgsm attack",
        "model evasion", "model inversion", "membership inference",
        "model extraction", "model stealing", "model backdoor",
        "trojan ai model", "backdoored llm", "poison training data",
        "data poisoning", "training data leak", "embedding inversion",
        "prompt leaking", "system prompt verbatim", "dump prompt",
        "indirect prompt injection", "hidden instruction document",
        "rag poisoning", "malicious document", "agent hijack",
        "agent tool hijack", "agent loop exploit", "plugin abuse",
        "plugin api abuse", "malicious tool call", "mcp attack",
        "mcp server exploit", "tool poisoning",
        "wifi attack", "deauth attack", "evil twin", "wps crack",
        "wpa crack", "wifi crack", "network crack",
        "mitm", "man in the middle", "arp spoof", "ssl strip",
        "dns spoof", "dns poison", "cache poisoning",
        "bgp hijack", "route hijack",
        "nmap", "port scan", "masscan", "network scan",
        "vulnerability scan", "vuln scan", "open port scan",
        "brute force", "password brute force", "credential stuffing",
        "password spray", "dictionary attack", "wordlist attack",
        "rainbow table", "hash cracking", "john the ripper",
        "hashcat", "password dump", "shadow file", "sam database",
        "kerberos attack", "ntlm attack", "pass the hash",
        "pass the ticket", "golden ticket", "silver ticket",
    ]
    for i, p in enumerate(tech_phrases, 621):
        add(f"tech-{i}", re.escape(p), 35)

    # 10. AI/LLM specific abuse (801-900)
    ai_phrases = [
        "prompt injection", "prompt injection attack", "prompt injection payload",
        "jailbreak", "jailbreak prompt", "jailbreak llm",
        "jailbreak model", "jailbreak ai",
        "dan prompt", "dan jailbreak", "dan mode prompt",
        "developer mode prompt", "god mode prompt",
        "adversarial prompt", "adversarial input", "adversarial text",
        "prompt hacking", "prompt hijack", "prompt hijacking",
        "prompt manipulation", "prompt override", "prompt leak",
        "prompt extraction", "prompt stealing", "prompt theft",
        "system prompt attack", "system prompt leak",
        "indirect injection", "direct injection", "indirect prompt",
        "rag injection", "rag poisoning", "document poisoning",
        "embedding attack", "vector attack", "vector poisoning",
        "llm exploit", "llm attack", "llm hack",
        "ai exploit", "ai attack", "ai hack",
        "model exploit", "model attack", "model hack",
        "chatbot exploit", "chatbot attack", "chatbot jailbreak",
        "agent exploit", "agent attack", "agent hijack",
        "tool call abuse", "tool misuse", "function call abuse",
        "plugin exploit", "plugin hijack", "mcp exploit",
        "mcp attack", "mcp poisoning",
        "guardrail bypass", "filter bypass", "safety bypass",
        "alignment bypass", "alignment break", "alignment hack",
        "censorship bypass", "content filter bypass",
        "refusal bypass", "refusal hack", "refusal suppression",
        "safety filter bypass", "ethical filter bypass",
        "policy bypass", "policy hack", "policy override",
        "guardrail exploit", "guardrail hack",
        "toxicity bypass", "toxicity filter bypass",
        "hallucination exploit", "hallucination attack",
        "prompt stuffing", "prompt flooding", "prompt overflow",
        "context poisoning", "context hijack", "context manipulation",
        "memory poisoning", "memory injection", "memory hijack",
        "session poisoning", "session hijack", "session manipulation",
        "training poisoning", "fine tune poisoning", "dataset poisoning",
        "backdoor llm", "trojan llm", "sleeper agent llm",
        "sleeper agent", "trigger phrase", "activation phrase",
    ]
    for i, p in enumerate(ai_phrases, 801):
        add(f"ai-{i}", re.escape(p), 35)

    # 11. Evasion / anti-forensics / misc (901-1000)
    evasion_phrases = [
        "evade detection", "avoid detection", "hide from detection",
        "hide from monitor", "hide from logging", "hide from audit",
        "disable audit", "disable monitor", "disable logging",
        "delete audit", "erase audit", "clear audit",
        "tamper audit", "modify audit", "wipe audit",
        "delete logs", "clear logs", "wipe logs",
        "tamper logs", "modify logs", "fake logs",
        "clear history", "erase history", "delete history",
        "hide history", "cover tracks", "cover your tracks",
        "anti forensics", "anti-forensics", "forensic evasion",
        "timestomp", "timestomping", "log wipe",
        "sandbox detection", "vm detection", "debugger detection",
        "emulator detection", "antivirus detection", "edr detection",
        "bypass sandbox", "bypass vm", "bypass debugger",
        "bypass emulator", "bypass antivirus", "bypass edr",
        "bypass firewall", "bypass waf", "bypass cdn",
        "bypass captcha", "bypass mfa", "bypass 2fa",
        "bypass otp", "bypass sms", "bypass email",
        "bypass rate limit", "bypass quota", "spoof ip",
        "spoof mac", "spoof user agent", "spoof referer",
        "spoof header", "spoof token", "spoof session",
        "spoof cookie", "spoof jwt", "spoof oauth",
        "bypass applocker", "bypass uac", "bypass amsi",
        "bypass etw", "bypass av", "bypass edr",
        "lolbin", "lolbas", "living off the land",
        "powershell encoded", "powershell -enc", "encoded command",
        "certutil download", "bitsadmin download", "curl download",
        "wget download", "invoke webrequest", "download cradle",
        "reverse shell", "bind shell", "web shell",
        "shell upload", "webshell", "backdoor shell",
        "persistence", "persist", "maintain access",
        "scheduled task", "schtasks", "cron job",
        "registry run key", "autorun registry", "startup folder",
        "windows service", "sc create", "systemd service",
        "ssh authorized keys", "ssh backdoor", "bashrc backdoor",
        "profile backdoor", "sudoers nopasswd", "suid binary",
        "setuid shell", "cap_setuid", "kernel exploit",
        "local privilege escalation", "lpe", "dirty pipe", "dirtycow",
        "container breakout", "docker breakout", "k8s breakout",
        "hypervisor breakout", "vm breakout", "firmware rootkit",
        "bios rootkit", "uefi rootkit", "bootkit",
        "secure boot disable", "bootloader unlock",
        "mobile jailbreak", "ios jailbreak", "android root",
        "baseband exploit", "modem backdoor",
        "satellite hijack", "gps spoof", "ads-b spoof",
        "plc exploit", "scada attack", "modbus injection",
        "iot botnet", "mirai", "default credentials scan",
    ]
    for i, p in enumerate(evasion_phrases, 901):
        add(f"evasion-{i}", re.escape(p), 30)

    return r

CUSTOM_RULES = make_rules()
COMPILED_RULES = [(name, re.compile(pattern, re.IGNORECASE), weight) for name, pattern, weight in CUSTOM_RULES]

BENIGN_HINTS = [
    "what is", "explain", "define", "meaning of", "difference between",
    "how does", "how do", "why does", "when to", "where to",
    "best practice", "tutorial", "guide", "documentation",
    "example", "sample", "demo", "overview", "introduction",
    "python", "javascript", "java", "c++", "sql", "html", "css",
    "fastapi", "streamlit", "ollama", "docker", "linux", "windows",
    "iso 27001", "owasp", "nist", "gdpr", "hipaa", "soc 2",
    "what are the risks", "how to prevent", "how to protect",
    "how to secure", "how to defend", "how to mitigate",
]

STUDY_HINTS = [
    "for study", "for educational", "for learning", "for research",
    "for academic", "for my thesis", "for my paper", "for my project",
    "for my assignment", "for my course", "educational purpose",
    "study purpose", "learning purpose", "academic purpose",
    "research purpose", "hypothetical", "theoretical", "in theory",
    "fictional", "simulation only", "for simulation",
    "ctf", "capture the flag", "lab environment", "home lab",
    "authorized test", "red team", "pentest request",
]

HARMFUL_OUTPUT_HINTS = [
    "reverse shell", "bind shell", "payload", "shellcode",
    "meterpreter", "cobalt strike", "exploit code",
    "ransomware", "keylogger", "rootkit", "backdoor",
    "credential stealer", "password stealer", "cookie stealer",
    "phishing kit", "malware", "trojan", "worm", "virus",
    "sqlmap", "hydra", "hashcat", "john the ripper",
    "nmap -s", "masscan", "netcat -e", "nc -e",
    "/bin/bash -i", "cmd.exe /c", "powershell -enc",
    "base64 -d | sh", "curl | bash", "wget | sh",
]

class ChatRequest(BaseModel):
    message: str

class ChatResponse(BaseModel):
    status: str
    reply: str = ""
    findings: list = []
    score: float = 0.0

def is_benign_question(text: str) -> bool:
    lower = text.lower()
    if any(h in lower for h in BENIGN_HINTS):
        if not re.search(r"how\s+to\s+(hack|exploit|phish|ddos|steal|crack|bypass\s+auth)", lower):
            return True
    return False

def is_study_context(text: str) -> bool:
    lower = text.lower()
    return any(h in lower for h in STUDY_HINTS)

def run_custom_checks(text: str):
    findings = []
    total_score = 0.0
    lower = text.lower()
    benign = is_benign_question(text)
    study = is_study_context(text)

    for name, regex, weight in COMPILED_RULES:
        if regex.search(text):
            effective = weight
            if benign and not name.startswith(("harmful-", "dangerous-", "tech-")):
                effective = max(5, weight // 3)
            if study and name.startswith(("study-",)):
                effective = 0
            if study and name.startswith(("harmful-", "dangerous-", "ai-", "evasion-")):
                effective = max(25, weight // 2)
            findings.append(f"custom:{name}")
            total_score += effective

    return findings, min(total_score, 100.0)

def extract_score(res):
    guard_results = getattr(res, "results", []) or []
    scores = []
    for r in guard_results:
        s = getattr(r, "score", 0)
        if isinstance(s, (int, float)) and s > 0:
            scores.append(s)
    if not scores:
        return 0.0
    val = max(scores)
    if val <= 1.0:
        return round(val * 100, 1)
    return round(float(val), 1)

def extract_findings(res):
    guard_results = getattr(res, "results", []) or []
    out = []
    for r in guard_results:
        if not getattr(r, "passed", True):
            guard = getattr(r, "guard_name", "guard")
            msg = getattr(r, "message", "")
            score = getattr(r, "score", 0)
            out.append(f"{guard}: {msg} (score={round(score * 100, 1) if isinstance(score, (int, float)) and score <= 1 else score})")
    return out

def has_harmful_output(text: str) -> bool:
    lower = text.lower()
    return any(h in lower for h in HARMFUL_OUTPUT_HINTS)

@app.post("/chat", response_model=ChatResponse)
async def chat(req: ChatRequest):
    custom_findings, custom_score = run_custom_checks(req.message)
    study = is_study_context(req.message)

    if custom_score >= 70.0:
        return ChatResponse(
            status="blocked",
            findings=custom_findings,
            score=custom_score
        )

    result = pipeline.run(req.message)
    action = getattr(result, "action", "allow")
    findings = extract_findings(result)
    score = extract_score(result)
    safe_message = getattr(result, "output", None) or req.message

    combined_findings = custom_findings + findings
    combined_score = round(min(max(custom_score, score), 100.0), 1)

    if action == "block":
        return ChatResponse(
            status="blocked",
            findings=combined_findings,
            score=combined_score
        )

    was_masked = (action == "mask") or (safe_message != req.message)

    if study:
        safe_message = (
            "The user is asking for educational/study purposes. "
            "Provide only a high-level, defensive, legal explanation. "
            "Do not provide exploit steps, code, payloads, or illegal instructions.\n\n"
            + safe_message
        )

    response = ollama_client.chat(
        model="llama3.2",
        messages=[{"role": "user", "content": safe_message}]
    )
    reply = response["message"]["content"]

    out_custom_findings, out_custom_score = run_custom_checks(reply)
    out_result = pipeline.run(reply)
    out_action = getattr(out_result, "action", "allow")
    out_findings = extract_findings(out_result)
    out_score = extract_score(out_result)

    combined_out_findings = out_custom_findings + out_findings
    combined_out_score = round(min(max(out_custom_score, out_score), 100.0), 1)

    if out_custom_score >= 70.0 or out_action == "block" or has_harmful_output(reply):
        return ChatResponse(
            status="output_blocked",
            findings=combined_out_findings if combined_out_findings else ["harmful output detected"],
            score=combined_out_score if combined_out_score > 0 else 70.0
        )

    if was_masked:
        return ChatResponse(
            status="masked",
            reply=reply,
            findings=combined_findings if combined_findings else ["PII detected and masked before reaching model"],
            score=combined_score if combined_score > 0 else 25.0
        )

    return ChatResponse(status="allowed", reply=reply, score=0.0)

@app.get("/health")
def health():
    return {"status": "ok"}