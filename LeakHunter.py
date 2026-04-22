"""
LeakHunter.py v2.0 — Data Leaks Enhanced Edition
Veille offensive spécialisée : Data Leaks · Exploits PoC · Malware actif · CVEs exploitables

AMÉLIORATIONS v2.0 :
  - Sources Premium Data Leaks : SecurityAffairs, Hackmageddon, The Hacker News, etc.
  - Scraper spécialisé SecurityAffairs avec parsing HTML avancé
  - Patterns de détection enrichis pour volumes, PII, Dark Web
  - Système de priorisation des sources (trust scoring)
  - Rapport spécialisé Data Leaks avec détection Mega-Fuites
  - Détection automatique de breaches via HaveIBeenPwned API
  - Support Telegram channels (préparation pour v2.1)

Dépendances :
  pip install feedparser requests rich beautifulsoup4 lxml pandas

Usage :
  python LeakHunter.py [--export html|json|csv|all] [--max N] [--config leak_intel_config.json]
  python LeakHunter.py --critical-only          # N'affiche que CRITICAL
  python LeakHunter.py --since 24h              # Filtre temporel
  python LeakHunter.py --leak-focus             # Mode focalisé Data Leaks
  python LeakHunter.py --dashboard --port 8081  # Serveur local
"""

import re
import json
import csv
import hashlib
import argparse
import feedparser
import requests
import threading
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from dataclasses import dataclass, asdict, field
from typing import Optional, Dict, List, Tuple, Set
from urllib.parse import urlparse
from collections import Counter, defaultdict

from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box
from rich.panel import Panel

try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False

# ═══════════════════════════════════════════════════════════════════════════════
# CONSTANTES & PATTERNS SPÉCIALISÉS
# ═══════════════════════════════════════════════════════════════════════════════

# Mots-clés pour score de criticité composite
EXPLOIT_KEYWORDS = {
    '0day', 'zero-day', 'poc', 'proof-of-concept', 'exploit', 'rce',
    'remote code execution', 'weaponized', 'in-the-wild', 'actively exploited',
    'metasploit', 'cobalt strike', 'exploit kit', 'cve', 'vulnerability'
}

RANSOMWARE_KEYWORDS = {
    'ransomware', 'lockbit', 'blackcat', 'alphv', 'clop', 'akira',
    'blackbasta', 'rhysida', 'play ransomware', 'royal ransomware',
    'scattered spider', 'double extortion', 'data extortion', 'darkside',
    'revil', 'sodinokibi', 'maze', 'conti', 'hive', 'lorenz'
}

# TODO: FUTURE v2.1 - Ajouter des patterns pour les nouveaux groupes ransomware émergents
# et intégrer une API pour récupérer la liste à jour des groupes actifs (ex: Ransomware.live API)

LEAK_KEYWORDS = {
    'data breach', 'leaked', 'dump', 'database exposed', 'exposed records',
    'credentials', 'plaintext passwords', 'personal data', 'pii exposed',
    'millions of records', 'unauthorized access', 'extortion', 'dark web',
    'breach', 'compromised', 'stolen data', 'data theft', 'information leak'
}

APT_KEYWORDS = {
    'apt', 'nation-state', 'state-sponsored', 'lazarus', 'fancy bear',
    'cozy bear', 'volt typhoon', 'salt typhoon', 'sandworm', 'turla',
    'equation group', 'kimsuky', 'mustang panda', 'apt28', 'apt29',
    'charming kitten', 'phosphorus', 'muddywater'
}

# Patterns regex pour extraction d'informations
KEV_PATTERN = re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE)
CVSS_PATTERN = re.compile(r'cvss[v\s:]*(\d+\.\d+)', re.IGNORECASE)

# Patterns améliorés pour détection de fuites (v2.0)
LEAK_PATTERNS = {
    'records': re.compile(
        r'(\d[\d,\.]*\s*(?:million|billion|m|b|thousand|k)?\s*(?:records?|entries?|rows?|accounts?|users?|customers?|patients?|individuals?|files?))',
        re.IGNORECASE
    ),
    'volume_gb': re.compile(r'(\d[\d,\.]*\s*(?:GB|TB|PB|MB|gb|tb|pb|mb))', re.IGNORECASE),
    'pii_types': re.compile(
        r'(SSN|social security|passport|credit card|IBAN|PII|PHI|medical records|health records|password|plaintext|unencrypted|email address|phone number|home address)',
        re.IGNORECASE
    ),
    'breach_verbs': re.compile(
        r'(breached|leaked|exposed|dumped|stolen|compromised|exfiltrated|unauthorized access|unauthorised access|hacked)',
        re.IGNORECASE
    ),
    'dark_web': re.compile(
        r'(dark web|darkweb|tor|\.onion|underground forum|marketplace|breach forum|leak site|telegram|hack forum)',
        re.IGNORECASE
    ),
    'extortion': re.compile(
        r'(ransom|extortion|double extortion|data auction|threat actor|cybercriminal|hacker group|blackmail)',
        re.IGNORECASE
    ),
    'company_target': re.compile(
        r'(?:affecting|targeting|impacting|hits|compromises)\s+([A-Z][\w\s&]+(?:Inc\.?|Corp\.?|Ltd\.?|LLC|Company|Group|Organization))',
        re.IGNORECASE
    ),
}

# IOC patterns étendus
IOC_PATTERNS = {
    'ipv4': re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'),
    'ipv6': re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'),
    'md5': re.compile(r'\b[a-fA-F0-9]{32}\b'),
    'sha1': re.compile(r'\b[a-fA-F0-9]{40}\b'),
    'sha256': re.compile(r'\b[a-fA-F0-9]{64}\b'),
    'domain': re.compile(r'\b(?:[a-z0-9-]+\.){2,}(?:com|net|org|io|ru|cn|onion|biz|info|co)\b', re.IGNORECASE),
    'cve': KEV_PATTERN,
    'url_mal': re.compile(r'https?://[^\s<>"]+\.(?:exe|dll|ps1|bat|sh|php|jar|zip|rar|7z)', re.IGNORECASE),
    'telegram': re.compile(r'(?:t\.me|telegram\.me)/[@\w]+', re.IGNORECASE),
    'bitcoin': re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b'),
    'monero': re.compile(r'\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b'),
}

# Sources prioritaires pour les fuites (trust scoring)
# TODO: FUTURE v2.2 - Récupérer cette liste dynamiquement depuis une API communautaire
LEAK_SOURCES_PRIORITY = {
    'securityaffairs.com': 10,
    'securityaffairs.co': 10,  # Variante domaine
    'hackmageddon.com': 9,
    'krebsonsecurity.com': 9,
    'bleepingcomputer.com': 8,
    'thehackernews.com': 8,
    'databreaches.net': 10,
    'haveibeenpwned.com': 10,
    'troyhunt.com': 9,
    'cybernews.com': 7,
    'infosecurity-magazine.com': 7,
    'darkreading.com': 7,
    'portswigger.net': 7,
    'nakedsecurity.sophos.com': 6,
    'threatpost.com': 6,
    'welivesecurity.com': 6,
    'cert.ssi.gouv.fr': 8,  # ANSSI
    'cisa.gov': 9,
}


# ═══════════════════════════════════════════════════════════════════════════════
# MODÈLE DE DONNÉES ENRICHI
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class Article:
    """Modèle de données enrichi pour articles de threat intelligence"""
    
    # Champs de base
    category: str
    source: str
    title: str
    link: str
    published: str
    summary: str

    # Threat intelligence enrichie
    severity: Optional[str] = None
    risk_score: int = 0  # 0-100 composite
    cves: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    cwe: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    iocs: Dict[str, List[str]] = field(default_factory=dict)

    # Flags spécialisés Data Leaks (v2.0)
    exploit_available: bool = False
    in_kev: bool = False  # CISA KEV
    ransomware_related: bool = False
    apt_related: bool = False
    leak_records: Optional[str] = None  # "42 million records"
    leak_volume_gb: Optional[str] = None  # "500 GB"
    pii_types: List[str] = field(default_factory=list)  # Types de données exposées
    company_mentioned: Optional[str] = None  # Entreprise ciblée
    dark_web_mentioned: bool = False
    extortion_related: bool = False
    
    source_type: str = "rss"  # rss | scrape | api | telegram
    source_priority: int = 5  # 1-10 niveau de confiance

    # Déduplication
    content_hash: str = ""

    def __post_init__(self):
        self._enrich()
        self._enrich_leak_specific()  # Nouveau v2.0

    def _enrich(self):
        """Enrichissement automatique multi-couches"""
        text = f"{self.title} {self.summary}".lower()
        text_upper = f"{self.title} {self.summary}".upper()
        full_text = f"{self.title} {self.summary}"

        # ── CVEs ──
        self.cves = list(set(KEV_PATTERN.findall(full_text)))

        # ── CVSS ──
        m = CVSS_PATTERN.search(full_text)
        if m:
            try:
                self.cvss_score = float(m.group(1))
            except ValueError:
                pass

        # ── Flags exploit/ransomware/apt ──
        words = set(re.findall(r'\b\w[\w\s-]*\w\b', text))
        self.exploit_available = bool(EXPLOIT_KEYWORDS & words)
        self.ransomware_related = bool(RANSOMWARE_KEYWORDS & words)
        self.apt_related = bool(APT_KEYWORDS & words)
        self.in_kev = 'kev' in self.source.lower() or 'known exploited' in text

        # ── Severity ──
        if self.cvss_score:
            if self.cvss_score >= 9.0:
                self.severity = "CRITICAL"
            elif self.cvss_score >= 7.0:
                self.severity = "HIGH"
            elif self.cvss_score >= 4.0:
                self.severity = "MEDIUM"
            else:
                self.severity = "LOW"
        elif any(x in text_upper for x in ['CRITICAL', 'CVE-202', 'RCE', '0DAY', 'ZERO-DAY', 'UNAUTHENTICATED']):
            self.severity = "CRITICAL"
        elif any(x in text_upper for x in ['HIGH', 'IMPORTANT', 'URGENT', 'ACTIVELY EXPLOITED']):
            self.severity = "HIGH"
        elif any(x in text_upper for x in ['MEDIUM', 'MODERATE', 'BREACH', 'LEAK']):
            self.severity = "MEDIUM"
        else:
            self.severity = "LOW"

        # ── Risk Score composite (0-100) ──
        score = {'CRITICAL': 70, 'HIGH': 50, 'MEDIUM': 30, 'LOW': 10}.get(self.severity, 10)
        if self.exploit_available:
            score += 10
        if self.in_kev:
            score += 10
        if self.ransomware_related:
            score += 8
        if self.apt_related:
            score += 7
        if self.cvss_score and self.cvss_score >= 9.5:
            score += 5
        
        # Boost pour sources prioritaires
        for domain, priority in LEAK_SOURCES_PRIORITY.items():
            if domain in self.link.lower():
                score += priority
                self.source_priority = priority
                break
        
        self.risk_score = min(score, 100)

        # ── IOCs ──
        for ioc_type, pattern in IOC_PATTERNS.items():
            found = list(set(pattern.findall(full_text)))
            if found:
                self.iocs[ioc_type] = found[:5]  # Limiter à 5 par type

        # ── Hash de déduplication ──
        norm = re.sub(r'\W+', '', self.title.lower())[:80]
        self.content_hash = hashlib.md5(norm.encode()).hexdigest()[:12]

    def _enrich_leak_specific(self):
        """Enrichissement spécifique pour la détection de fuites de données (v2.0)"""
        text = f"{self.title} {self.summary}"
        text_lower = text.lower()

        # Détection de volume de records
        if m := LEAK_PATTERNS['records'].search(text):
            self.leak_records = m.group(0).strip()
            # Parsing numérique pour scoring
            try:
                num_str = re.search(r'[\d,\.]+', self.leak_records).group().replace(',', '')
                num = float(num_str)
                multiplier = 1
                if any(x in text_lower for x in ['billion', 'b '] ):
                    multiplier = 1000000000
                elif any(x in text_lower for x in ['million', 'm '] ):
                    multiplier = 1000000
                elif any(x in text_lower for x in ['thousand', 'k '] ):
                    multiplier = 1000
                
                total_records = num * multiplier
                if total_records > 1000000:
                    self.risk_score = min(self.risk_score + 10, 100)
                    self.tags.append(f"massive_leak:{self.leak_records}")
                elif total_records > 100000:
                    self.risk_score = min(self.risk_score + 5, 100)
            except:
                pass

        # Détection volume de données (GB/TB)
        if m := LEAK_PATTERNS['volume_gb'].search(text):
            self.leak_volume_gb = m.group(0).strip()

        # Détection types de PII
        pii_found = LEAK_PATTERNS['pii_types'].findall(text)
        if pii_found:
            self.pii_types = list(set(pii_found))
            self.tags.extend([f"PII:{p}" for p in self.pii_types])
            # Boost si données sensibles
            sensitive = ['password', 'plaintext', 'ssn', 'social security', 'credit card']
            if any(s in text_lower for s in sensitive):
                self.risk_score = min(self.risk_score + 8, 100)

        # Détection Dark Web / Underground
        if LEAK_PATTERNS['dark_web'].search(text):
            self.dark_web_mentioned = True
            self.tags.append("dark_web_mentioned")
            self.risk_score = min(self.risk_score + 8, 100)

        # Détection Extortion
        if LEAK_PATTERNS['extortion'].search(text):
            self.extortion_related = True
            if not self.ransomware_related:
                self.tags.append("extortion_attempt")

        # Extraction entreprise ciblée
        if m := LEAK_PATTERNS['company_target'].search(text):
            self.company_mentioned = m.group(1).strip()

        # Boost final pour articles Data Leaks identifiés
        if self.leak_records or self.pii_types:
            self.tags.append("data_leak_confirmed")
            # Si c'est une fuite confirmée avec exploit, c'est critique
            if self.exploit_available:
                self.risk_score = min(self.risk_score + 10, 100)
                self.severity = "CRITICAL"


# ═══════════════════════════════════════════════════════════════════════════════
# UTILITAIRES
# ═══════════════════════════════════════════════════════════════════════════════

def _is_valid_url(url: str) -> bool:
    """Vérifie si une URL est valide"""
    try:
        r = urlparse(url)
        return r.scheme in ("http", "https") and bool(r.netloc)
    except Exception:
        return False

def _parse_date(entry) -> str:
    """Parse la date d'une entrée RSS de manière robuste"""
    for attr in ("published_parsed", "updated_parsed", "created_parsed", "pubDate_parsed"):
        t = getattr(entry, attr, None)
        if t:
            try:
                return datetime(*t[:6], tzinfo=timezone.utc).isoformat()
            except Exception:
                pass
    
    # Fallback: essayer de parser depuis la string
    for attr in ("published", "updated", "created", "pubDate"):
        date_str = getattr(entry, attr, None)
        if date_str:
            try:
                # Format RSS commun
                dt = datetime.strptime(date_str, "%a, %d %b %Y %H:%M:%S %z")
                return dt.isoformat()
            except:
                try:
                    dt = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
                    return dt.isoformat()
                except:
                    pass
    
    return datetime.now(tz=timezone.utc).isoformat()

def _clean(text: Optional[str], max_len: int = 500) -> str:
    """Nettoie le texte HTML et limite la longueur"""
    if not text:
        return ""
    clean = re.sub(r"<[^>]+>", "", str(text))
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean[:max_len]

def load_config(path: Path, console: Console) -> dict:
    """Charge la configuration JSON"""
    if not path.exists():
        console.print(f"[bold red]✗ Config introuvable : {path}[/bold red]")
        raise SystemExit(1)
    with open(path, encoding="utf-8") as f:
        try:
            cfg = json.load(f)
        except json.JSONDecodeError as e:
            console.print(f"[bold red]✗ JSON invalide : {e}[/bold red]")
            raise SystemExit(1)
    return cfg


# ═══════════════════════════════════════════════════════════════════════════════
# SCRAPER HTML CIBLÉ (v2.0 Enhanced)
# ═══════════════════════════════════════════════════════════════════════════════

class TargetedScraper:
    """Scraping HTML pour sources sans RSS complet"""
    
    def __init__(self, cfg: dict, console: Console):
        self.cfg = cfg
        self.console = console
        self.headers = {
            "User-Agent": cfg.get("app", {}).get("user_agent", 
                "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate, br",
            "DNT": "1",
            "Connection": "keep-alive",
        }

    def scrape_packetstorm(self, max_items: int = 20) -> List[Article]:
        """Scrape les derniers fichiers de PacketStorm Security"""
        if not BS4_AVAILABLE:
            return []
        
        articles = []
        try:
            resp = requests.get(
                "https://packetstormsecurity.com/files/",
                headers=self.headers, timeout=15
            )
            resp.raise_for_status()
            soup = BeautifulSoup(resp.text, "lxml")

            for dl in soup.select("dl")[:max_items]:
                dt = dl.find("dt")
                dd = dl.find("dd", class_="detail")
                if not dt:
                    continue
                a_tag = dt.find("a")
                if not a_tag:
                    continue

                title = _clean(a_tag.get_text())
                href = a_tag.get("href", "")
                link = f"https://packetstormsecurity.com{href}" if href.startswith("/") else href
                summary_raw = dd.get_text() if dd else ""

                # Date dans le dl
                date_tag = dl.find("dd", class_="datetime")
                pub_str = date_tag.get_text().strip() if date_tag else ""
                try:
                    pub = datetime.strptime(pub_str, "%B %d, %Y").replace(tzinfo=timezone.utc).isoformat()
                except Exception:
                    pub = datetime.now(tz=timezone.utc).isoformat()

                art = Article(
                    category="Exploits & PoC",
                    source="PacketStorm Security",
                    title=title,
                    link=link,
                    published=pub,
                    summary=_clean(summary_raw),
                    source_type="scrape"
                )
                articles.append(art)

        except Exception as e:
            self.console.print(f"[yellow]⚠ PacketStorm scrape failed: {e}[/yellow]")
        return articles

    def scrape_hibp_api(self) -> List[Article]:
        """Interroge l'API publique HIBP pour la dernière breach"""
        articles = []
        try:
            resp = requests.get(
                "https://haveibeenpwned.com/api/v3/latestbreach",
                headers={**self.headers, "hibp-api-key": "public"},
                timeout=10
            )
            if resp.status_code == 200:
                data = resp.json()
                title = f"[HIBP] New breach: {data.get('Name', '?')} — {data.get('PwnCount', 0):,} accounts"
                summary = (
                    f"Domain: {data.get('Domain','?')} | "
                    f"Date: {data.get('BreachDate','?')} | "
                    f"Data types: {', '.join(data.get('DataClasses', [])[:6])}"
                )
                
                # Détection des types de données
                data_classes = data.get('DataClasses', [])
                pii_detected = []
                if 'Passwords' in data_classes or 'Password hints' in data_classes:
                    pii_detected.append('passwords')
                if 'Email addresses' in data_classes:
                    pii_detected.append('emails')
                
                art = Article(
                    category="Data Leaks & Breaches — PREMIUM",
                    source="HaveIBeenPwned API",
                    title=title,
                    link=f"https://haveibeenpwned.com/PwnedWebsites#{data.get('Name','')}",
                    published=datetime.now(tz=timezone.utc).isoformat(),
                    summary=summary,
                    source_type="api",
                    leak_records=f"{data.get('PwnCount', 0):,} accounts",
                    pii_types=pii_detected
                )
                # Boost pour HIBP (source très fiable)
                art.risk_score = min(art.risk_score + 20, 100)
                articles.append(art)
                
        except Exception as e:
            self.console.print(f"[yellow]⚠ HIBP API: {e}[/yellow]")
        return articles

    def scrape_ransomware_live(self) -> List[Article]:
        """Scrape les victimes récentes de ransomware via ransomware.live"""
        if not BS4_AVAILABLE:
            return []
        
        articles = []
        try:
            resp = requests.get(
                "https://www.ransomware.live/api/recentvictims",
                headers=self.headers, timeout=12
            )
            if resp.status_code == 200:
                victims = resp.json()[:15]
                for v in victims:
                    title = f"[Ransomware] {v.get('group_name','?')} → {v.get('post_title','?')}"
                    summary = (
                        f"Victime: {v.get('victim','?')} | "
                        f"Pays: {v.get('country','?')} | "
                        f"Secteur: {v.get('activity','?')} | "
                        f"Description: {v.get('description','')[:200]}"
                    )
                    
                    art = Article(
                        category="Malware & Ransomware",
                        source=f"Ransomware.live [{v.get('group_name','?')}]",
                        title=title,
                        link=v.get('post_url', 'https://www.ransomware.live'),
                        published=v.get('published', datetime.now(tz=timezone.utc).isoformat()),
                        summary=summary,
                        source_type="api",
                        ransomware_related=True
                    )
                    art.tags.append(f"ransomware_group:{v.get('group_name','unknown')}")
                    art.tags.append(f"country:{v.get('country','unknown')}")
                    articles.append(art)
                    
        except Exception as e:
            self.console.print(f"[yellow]⚠ Ransomware.live: {e}[/yellow]")
        return articles

    def run_all(self) -> List[Article]:
        """Lance tous les scrapers configurés"""
        if not self.cfg.get("collection", {}).get("scraping_enabled", False):
            return []
        
        self.console.print("[dim cyan]  ↳ Scraping ciblé en cours...[/dim cyan]")
        articles = []
        articles.extend(self.scrape_packetstorm())
        articles.extend(self.scrape_hibp_api())
        articles.extend(self.scrape_ransomware_live())
        return articles


# ═══════════════════════════════════════════════════════════════════════════════
# SCRAPER SPÉCIALISÉ SECURITYAFFAIRS (v2.0 NEW)
# ═══════════════════════════════════════════════════════════════════════════════

class SecurityAffairsScraper:
    """
    Scraper dédié pour SecurityAffairs — source premium pour les fuites de données
    TODO: FUTURE v2.1 - Ajouter pagination pour récupérer plus d'historique
    TODO: FUTURE v2.1 - Intégrer l'authentification pour les articles "premium"
    """
    
    def __init__(self, console: Console, headers: dict = None):
        self.console = console
        self.headers = headers or {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate, br",
            "DNT": "1",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
        }
    
    def scrape(self, max_items: int = 20) -> List[Article]:
        """Extrait les derniers articles de SecurityAffairs"""
        if not BS4_AVAILABLE:
            self.console.print("[yellow]⚠ BeautifulSoup non disponible, skip SecurityAffairs[/yellow]")
            return []
        
        articles = []
        
        # URLs à scraper (priorité aux sections Data Breach et Cyber Crime)
        urls_to_scrape = [
            "https://securityaffairs.com/category/data-breach/",
            "https://securityaffairs.com/category/cyber-crime/",
            "https://securityaffairs.com/",  # Homepage en fallback
        ]
        
        for url in urls_to_scrape[:2]:  # Limiter aux 2 premières URLs pour la performance
            try:
                self.console.print(f"[dim]  → Scraping SecurityAffairs: {url}[/dim]")
                
                resp = requests.get(url, headers=self.headers, timeout=20)
                resp.raise_for_status()
                soup = BeautifulSoup(resp.text, "lxml")
                
                # SecurityAffairs utilise des articles avec classe .post ou article
                # Sélecteurs multiples pour robustesse
                posts = soup.select("article.post") or soup.select("div.post") or soup.select(".entry-list article")
                
                for post in posts[:max_items]:
                    try:
                        # Extraction du titre et lien
                        title_tag = (
                            post.select_one("h2.entry-title a") or 
                            post.select_one("h1.entry-title a") or
                            post.select_one(".entry-title a") or
                            post.select_one("h2 a")
                        )
                        
                        if not title_tag:
                            continue
                            
                        title = _clean(title_tag.get_text())
                        link = title_tag.get("href", "")
                        
                        # Normalisation du lien
                        if not link.startswith("http"):
                            link = "https://securityaffairs.com" + link
                        
                        # Extraction du résumé
                        summary_tag = (
                            post.select_one("div.entry-content p") or 
                            post.select_one(".entry-summary") or
                            post.select_one(".post-excerpt") or
                            post.select_one("p")
                        )
                        summary = _clean(summary_tag.get_text()) if summary_tag else ""
                        
                        # Extraction de la date
                        date_tag = (
                            post.select_one("time.entry-date") or 
                            post.select_one("span.date") or
                            post.select_one(".published") or
                            post.select_one("time")
                        )
                        
                        pub_str = ""
                        if date_tag:
                            pub_str = date_tag.get("datetime") or date_tag.get_text()
                        
                        try:
                            if pub_str:
                                # Format ISO ou format lisible
                                if 'T' in pub_str:
                                    pub = datetime.fromisoformat(pub_str.replace("Z", "+00:00"))
                                else:
                                    # Format: "January 15, 2024"
                                    pub = datetime.strptime(pub_str.strip(), "%B %d, %Y").replace(tzinfo=timezone.utc)
                            else:
                                pub = datetime.now(timezone.utc)
                        except Exception as e:
                            pub = datetime.now(timezone.utc)
                        
                        # Détection de la catégorie depuis l'URL ou le contenu
                        category = "Data Leaks & Breaches — PREMIUM"
                        if "cyber-crime" in url:
                            category = "Malware & Ransomware"
                        
                        # Création de l'article
                        art = Article(
                            category=category,
                            source="Security Affairs",
                            title=title,
                            link=link,
                            published=pub.isoformat(),
                            summary=summary,
                            source_type="scrape"
                        )
                        
                        # Boost du risk_score pour SecurityAffairs (source très fiable sur les fuites)
                        art.risk_score = min(art.risk_score + 15, 100)
                        art.source_priority = 10
                        art.tags.append("securityaffairs")
                        art.tags.append("premium_source")
                        
                        # Détection spécifique pour SecurityAffairs
                        if any(k in title.lower() for k in ['data breach', 'leaked', 'exposed', 'dump']):
                            art.tags.append("likely_data_leak")
                        
                        articles.append(art)
                        
                    except Exception as e:
                        self.console.print(f"[dim red]Erreur parsing SecurityAffairs item: {e}[/dim red]")
                        continue
                        
            except requests.exceptions.Timeout:
                self.console.print(f"[yellow]⚠ Timeout SecurityAffairs ({url})[/yellow]")
            except Exception as e:
                self.console.print(f"[yellow]⚠ SecurityAffairs scrape failed ({url}): {e}[/yellow]")
                continue
        
        # Déduplication interne
        seen = set()
        unique = []
        for art in articles:
            if art.content_hash not in seen:
                seen.add(art.content_hash)
                unique.append(art)
        
        self.console.print(f"[green]  ✓ SecurityAffairs: {len(unique)} articles uniques[/green]")
        return unique


# ═══════════════════════════════════════════════════════════════════════════════
# COLLECTEUR RSS (avec déduplication et gestion des erreurs améliorée)
# ═══════════════════════════════════════════════════════════════════════════════

class FeedCollector:
    def __init__(self, cfg: dict, console: Console):
        self.cfg = cfg
        self.console = console
        self.articles: List[Article] = []
        self.lock = threading.Lock()
        self.seen_hashes: set = set()
        self.stats = defaultdict(lambda: {"success": 0, "failed": 0, "timeout": 0})

    def fetch_feed(self, category: str, source: dict) -> List[Article]:
        """Récupère un flux RSS avec retry et gestion d'erreurs"""
        coll = self.cfg.get("collection", {})
        max_items = source.get("max_items", coll.get("max_items_per_feed", 20))
        timeout = coll.get("request_timeout_seconds", 15)
        retry = coll.get("retry_on_timeout", True)
        max_att = coll.get("retry_max_attempts", 3) if retry else 1
        
        headers = {
            "User-Agent": self.cfg.get("app", {}).get("user_agent", 
                "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"),
            "Accept": "application/rss+xml, application/atom+xml, text/xml, */*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }

        articles = []
        source_name = source.get("name", "Unknown")
        source_url = source.get("url", "")
        
        # Détection du type de feed
        is_hackmageddon = "hackmageddon" in source_url.lower()
        
        for attempt in range(1, max_att + 1):
            try:
                resp = requests.get(source_url, headers=headers, timeout=timeout)
                resp.raise_for_status()
                
                # Hack pour Hackmageddon qui retourne parfois du HTML mal formé
                content = resp.content
                if is_hackmageddon:
                    content = content.replace(b'&nbsp;', b' ')
                
                feed = feedparser.parse(content)

                for entry in feed.entries[:max_items]:
                    try:
                        raw_sum = (
                            getattr(entry, "summary", "") or
                            getattr(entry, "description", "") or
                            getattr(entry, "content", [{}])[0].get("value", "")
                        )
                        
                        # Gestion spéciale Hackmageddon
                        if is_hackmageddon:
                            title = _clean(getattr(entry, "title", "Sans titre"))
                            # Hackmageddon met souvent le résumé dans description
                            if not raw_sum and hasattr(entry, 'description'):
                                raw_sum = entry.description
                        else:
                            title = _clean(getattr(entry, "title", "Sans titre"))
                        
                        art = Article(
                            category=category,
                            source=source_name,
                            title=title,
                            link=getattr(entry, "link", ""),
                            published=_parse_date(entry),
                            summary=_clean(raw_sum),
                            source_type="rss"
                        )
                        
                        # Tag spécial pour sources prioritaires
                        if source.get("priority") == "critical":
                            art.tags.append("critical_source")
                            art.risk_score = min(art.risk_score + 5, 100)
                        
                        articles.append(art)
                        
                    except Exception as e:
                        self.console.print(f"[dim red]Erreur parsing entry {source_name}: {e}[/dim red]")
                        continue

                with self.lock:
                    self.stats[source_name]["success"] = len(articles)
                break

            except requests.exceptions.Timeout:
                with self.lock:
                    self.stats[source_name]["timeout"] += 1
                if attempt < max_att:
                    time.sleep(1.5 * attempt)  # Backoff exponentiel
                else:
                    with self.lock:
                        self.stats[source_name]["failed"] += 1
            except Exception as e:
                with self.lock:
                    self.stats[source_name]["failed"] += 1
                self.console.print(f"[dim red]Erreur feed {source_name}: {str(e)[:50]}[/dim red]")
                break

        return articles

    def _deduplicate(self, articles: List[Article]) -> List[Article]:
        """Élimine les doublons inter-sources par hash de titre"""
        seen = set()
        unique = []
        for art in articles:
            if art.content_hash not in seen:
                seen.add(art.content_hash)
                unique.append(art)
        return unique

    def collect_all(self) -> List[Article]:
        """Collecte tous les articles de toutes les sources"""
        all_articles = []
        threads = []
        
        # Récupération de la config
        categories = self.cfg.get("categories", [])
        leak_focused = self.cfg.get("collection", {}).get("leak_focused_mode", False)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console
        ) as progress:
            
            for cat in categories:
                cat_name = cat.get("name", "Unknown")
                feeds = cat.get("feeds", [])
                
                if not feeds:
                    continue
                
                task = progress.add_task(
                    f"[cyan]{cat_name}[/cyan]", 
                    total=len(feeds)
                )
                
                for source in feeds:
                    def fetch_wrap(c=cat_name, s=source, t=task):
                        try:
                            arts = self.fetch_feed(c, s)
                            with self.lock:
                                all_articles.extend(arts)
                            progress.advance(t)
                        except Exception as e:
                            self.console.print(f"[dim red]Thread error: {e}[/dim red]")
                            progress.advance(t)

                    th = threading.Thread(target=fetch_wrap, daemon=True)
                    th.start()
                    threads.append(th)

                # Attendre les threads de cette catégorie avant de passer à la suivante
                for th in threads:
                    th.join()
                threads = []

        # Scraping ciblé générique
        scraper = TargetedScraper(self.cfg, self.console)
        scraped = scraper.run_all()
        all_articles.extend(scraped)
        
        # NOUVEAU v2.0: Scraping SecurityAffairs (spécialisé Data Leaks)
        if leak_focused or self.cfg.get("collection", {}).get("scraping_enabled", False):
            sa_scraper = SecurityAffairsScraper(self.console)
            sa_articles = sa_scraper.scrape(max_items=25)
            all_articles.extend(sa_articles)

        # Déduplication + tri
        unique = self._deduplicate(all_articles)
        
        # Tri par risk_score desc, puis date desc
        unique.sort(key=lambda a: (a.risk_score, datetime.fromisoformat(a.published.replace('Z', '+00:00'))), reverse=True)

        return unique


# ═══════════════════════════════════════════════════════════════════════════════
# ANALYSEURS SPÉCIALISÉS
# ═══════════════════════════════════════════════════════════════════════════════

class ThreatAnalyzer:
    """Analyseur général de menaces"""
    
    def __init__(self, articles: List[Article], cfg: dict):
        self.articles = articles
        self.cfg = cfg

    def top_cves(self, n=10) -> List[Tuple[str, int]]:
        """Retourne les CVEs les plus mentionnées"""
        cve_counter = Counter()
        for art in self.articles:
            for cve in art.cves:
                cve_counter[cve] += 1
        return cve_counter.most_common(n)

    def generate_stats(self) -> Dict:
        """Génère des statistiques complètes"""
        now = datetime.now(timezone.utc)
        stats = {
            "total": len(self.articles),
            "by_category": Counter(a.category for a in self.articles),
            "by_severity": Counter(a.severity for a in self.articles),
            "by_date": defaultdict(int),
            "by_source": Counter(a.source for a in self.articles),
            "exploit_count": sum(1 for a in self.articles if a.exploit_available),
            "ransomware_count": sum(1 for a in self.articles if a.ransomware_related),
            "kev_count": sum(1 for a in self.articles if a.in_kev),
            "leak_count": sum(1 for a in self.articles if a.leak_records),
            "darkweb_mentions": sum(1 for a in self.articles if a.dark_web_mentioned),
            "extortion_count": sum(1 for a in self.articles if a.extortion_related),
            "ioc_total": sum(sum(len(v) for v in a.iocs.values()) for a in self.articles),
            "top_cves": self.top_cves(),
            "avg_risk_score": sum(a.risk_score for a in self.articles) / len(self.articles) if self.articles else 0,
        }
        
        # Distribution temporelle
        for a in self.articles:
            try:
                pub = datetime.fromisoformat(a.published.replace('Z', '+00:00'))
                delta = (now - pub).days
                if delta == 0:
                    stats["by_date"]["24h"] += 1
                elif delta <= 7:
                    stats["by_date"]["7d"] += 1
                elif delta <= 30:
                    stats["by_date"]["30d"] += 1
                else:
                    stats["by_date"][">30d"] += 1
            except Exception:
                pass
                
        return stats

    def generate_threat_report(self) -> str:
        """Génère un rapport de menace complet"""
        stats = self.generate_stats()
        critical = [a for a in self.articles if a.severity == "CRITICAL"]
        
        report = f"""# 🔴 LEAKHUNTER — RAPPORT DE MENACE
Généré le : {datetime.now().strftime('%Y-%m-%d %H:%M UTC')}

## Résumé Exécutif
| Métrique | Valeur |
|----------|--------|
| Articles collectés | {stats['total']} |
| Menaces CRITICAL | {stats['by_severity'].get('CRITICAL', 0)} |
| Score de risque moyen | {stats['avg_risk_score']:.1f}/100 |
| Exploits disponibles | {stats['exploit_count']} |
| Victimes ransomware | {stats['ransomware_count']} |
| Entrées KEV (CISA) | {stats['kev_count']} |
| Data leaks détectés | {stats['leak_count']} |
| Mentions Dark Web | {stats['darkweb_mentions']} |
| Extortion/Tentatives | {stats['extortion_count']} |
| IOCs extraits | {stats['ioc_total']} |

## Distribution Temporelle
- 24h : {stats['by_date'].get('24h', 0)} articles
- 7j : {stats['by_date'].get('7d', 0)} articles  
- 30j : {stats['by_date'].get('30d', 0)} articles
- >30j : {stats['by_date'].get('>30d', 0)} articles

## Top CVEs Mentionnées
"""
        for cve, count in stats["top_cves"]:
            report += f"- `{cve}` — mentionné {count}×\n"

        report += "\n## 🚨 Alertes Prioritaires (Risk Score > 80)\n"
        high_risk = sorted(
            [a for a in self.articles if a.risk_score > 80],
            key=lambda a: a.risk_score, 
            reverse=True
        )[:15]
        
        for art in high_risk:
            flags = []
            if art.exploit_available:
                flags.append("EXPLOIT")
            if art.in_kev:
                flags.append("KEV")
            if art.ransomware_related:
                flags.append("RANSOM")
            if art.leak_records:
                flags.append(f"LEAK:{art.leak_records}")
            if art.dark_web_mentioned:
                flags.append("DARKWEB")
            
            flags_str = " | ".join(flags) if flags else "AUCUN"
            
            report += (
                f"\n### [{art.risk_score}/100] {art.title}\n"
                f"- **Source**: {art.source} | **Catégorie**: {art.category}\n"
                f"- **Flags**: {flags_str}\n"
                f"- **CVEs**: {', '.join(art.cves) if art.cves else 'N/A'}\n"
                f"- **PII**: {', '.join(art.pii_types) if art.pii_types else 'N/A'}\n"
                f"- **Lien**: {art.link}\n"
            )

        return report


class DataLeakAnalyzer:
    """
    Analyseur spécialisé pour les fuites de données (v2.0 NEW)
    TODO: FUTURE v2.2 - Ajouter corrélation avec HaveIBeenPwned API pour vérification
    TODO: FUTURE v2.2 - Intégrer recherche de hashes de passwords (HIBP v3)
    """
    
    def __init__(self, articles: List[Article]):
        self.articles = articles
        self.leak_articles = [
            a for a in articles 
            if a.leak_records or a.pii_types or 'data_leak_confirmed' in a.tags
        ]
    
    def generate_leak_report(self) -> str:
        """Génère un rapport focalisé sur les fuites de données"""
        report = f"""# 🔴 LEAKHUNTER — RAPPORT DATA LEAKS SPÉCIALISÉ
Généré le : {datetime.now().strftime('%Y-%m-%d %H:%M UTC')}

## Vue d'ensemble des Fuites
- **Total articles analysés** : {len(self.articles)}
- **Articles identifiés comme fuites** : {len(self.leak_articles)}
- **Volume total estimé** : {self._estimate_total_volume()}

## Top Sources de Fuites
"""
        sources = Counter(a.source for a in self.leak_articles)
        for source, count in sources.most_common(10):
            report += f"- **{source}** : {count} fuites signalées\n"
        
        # Fuites par type de données
        report += "\n## Types de Données Exposées\n"
        pii_types = Counter()
        for art in self.leak_articles:
            for pii in art.pii_types:
                pii_types[pii] += 1
        
        for pii_type, count in pii_types.most_common():
            report += f"- {pii_type} : {count} occurrences\n"
        
        # Entreprises mentionnées
        companies = [
            a.company_mentioned for a in self.leak_articles 
            if a.company_mentioned
        ]
        if companies:
            report += "\n## Entreprises/Organisations Mentionnées\n"
            for company in set(companies):
                report += f"- {company}\n"
        
        # Alertes immédiates (>10M records ou données sensibles)
        big_leaks = [
            a for a in self.leak_articles 
            if self._parse_volume(a.leak_records) > 10000000 or
            ('password' in ' '.join(a.pii_types).lower() and 'plaintext' in ' '.join(a.pii_types).lower())
        ]
        
        if big_leaks:
            report += "\n## 🚨 MEGA-FUITES DÉTECTÉES (>10M records ou données critiques)\n"
            for art in sorted(
                big_leaks, 
                key=lambda x: self._parse_volume(x.leak_records), 
                reverse=True
            )[:10]:
                
                flags = []
                if art.exploit_available:
                    flags.append("EXPLOIT")
                if art.dark_web_mentioned:
                    flags.append("DARKWEB")
                if art.extortion_related:
                    flags.append("EXTORTION")
                
                report += f"\n### [{art.risk_score}/100] {art.title}\n"
                report += f"- **Volume** : {art.leak_records or 'Non spécifié'}\n"
                if art.leak_volume_gb:
                    report += f"- **Taille** : {art.leak_volume_gb}\n"
                report += f"- **Source** : {art.source}\n"
                report += f"- **PII exposées** : {', '.join(art.pii_types) if art.pii_types else 'Non détaillé'}\n"
                if art.company_mentioned:
                    report += f"- **Entreprise** : {art.company_mentioned}\n"
                if flags:
                    report += f"- **Flags** : {' | '.join(flags)}\n"
                report += f"- **Lien** : {art.link}\n"
        
        # Recommandations
        report += """
## Recommandations

1. **Vérification immédiate** : Si votre organisation est mentionnée dans ce rapport,
   vérifiez immédiatement vos systèmes concernés.

2. **Rotation des credentials** : En cas de fuite de passwords, forcez une rotation
   globale et activez l'A2F.

3. **Surveillance Dark Web** : Les fuites mentionnant le Dark Web nécessitent une
   surveillance accrue des canaux underground.

4. **Notification réglementaire** : En cas de fuite de PII, évaluez les obligations
   RGPD/CCPA et préparez les notifications requises.
"""
        
        return report
    
    def _estimate_total_volume(self) -> str:
        """Estime le volume total de records fuites"""
        total = 0
        for art in self.leak_articles:
            if art.leak_records:
                try:
                    num = self._parse_volume(art.leak_records)
                    total += num
                except:
                    continue
        
        if total > 1000000000:
            return f"~{total/1000000000:.1f} milliards de records"
        elif total > 1000000:
            return f"~{total/1000000:.1f} millions de records"
        elif total > 1000:
            return f"~{total/1000:.1f} milliers de records"
        else:
            return f"~{total:,} records"
    
    def _parse_volume(self, record_str: Optional[str]) -> int:
        """Parse une string de volume (ex: '42 million records')"""
        if not record_str:
            return 0
        try:
            match = re.search(r'[\d,\.]+', record_str)
            if not match:
                return 0
            num = float(match.group().replace(',', ''))
            
            text_lower = record_str.lower()
            if 'billion' in text_lower or 'b ' in text_lower:
                return int(num * 1000000000)
            elif 'million' in text_lower or 'm ' in text_lower:
                return int(num * 1000000)
            elif 'thousand' in text_lower or 'k ' in text_lower:
                return int(num * 1000)
            return int(num)
        except:
            return 0


# ═══════════════════════════════════════════════════════════════════════════════
# EXPORTS (HTML enrichi pour Data Leaks)
# ═══════════════════════════════════════════════════════════════════════════════

def _export_path(cfg, fmt):
    """Récupère le chemin d'export depuis la config"""
    return cfg.get("export", {}).get("paths", {}).get(fmt, f"leakhunter_export.{fmt}")

def export_json(articles: List[Article], cfg: dict) -> str:
    """Export JSON avec métadonnées enrichies"""
    path = _export_path(cfg, "json")
    export_data = {
        "metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "version": "2.0",
            "total_articles": len(articles),
            "categories": list(set(a.category for a in articles))
        },
        "articles": [asdict(a) for a in articles]
    }
    
    with open(path, "w", encoding="utf-8") as f:
        json.dump(export_data, f, ensure_ascii=False, indent=2)
    return path

def export_csv(articles: List[Article], cfg: dict) -> str:
    """Export CSV aplati pour Excel/analysis"""
    path = _export_path(cfg, "csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        if articles:
            flat = []
            for a in articles:
                d = asdict(a)
                # Aplatir les listes/dicts pour CSV
                d['cves'] = "|".join(d.get('cves', []))
                d['tags'] = "|".join(d.get('tags', []))
                d['pii_types'] = "|".join(d.get('pii_types', []))
                d['iocs'] = json.dumps(d.get('iocs', {}))
                flat.append(d)
            
            writer = csv.DictWriter(f, fieldnames=flat[0].keys())
            writer.writeheader()
            writer.writerows(flat)
    return path

def export_html(articles: List[Article], cfg: dict, analyzer: ThreatAnalyzer) -> str:
    """
    Export HTML avec dashboard interactif enrichi pour Data Leaks
    TODO: FUTURE v2.1 - Ajouter graphiques Chart.js pour visualisations temporelles
    TODO: FUTURE v2.1 - Ajouter filtre par type de PII
    """
    app_cfg = cfg.get("app", {})
    path = _export_path(cfg, "html")
    stats = analyzer.generate_stats()
    title = app_cfg.get("title", "LeakHunter Pro")

    cat_colors = {
        cat["name"]: cat.get("color", "#888") 
        for cat in cfg.get("categories", [])
    }

    # Génération des cartes d'articles
    cards_html = ""
    for art in articles:
        color = cat_colors.get(art.category, "#888")
        pub = art.published[:16].replace("T", " ")
        sev_cl = (art.severity or "low").lower()

        # Badges flags
        flag_badges = ""
        if art.exploit_available:
            flag_badges += '<span class="flag exploit">EXPLOIT</span>'
        if art.in_kev:
            flag_badges += '<span class="flag kev">KEV</span>'
        if art.ransomware_related:
            flag_badges += '<span class="flag ransom">RANSOM</span>'
        if art.apt_related:
            flag_badges += '<span class="flag apt">APT</span>'
        if art.leak_records:
            flag_badges += f'<span class="flag leak">📊 {art.leak_records[:40]}</span>'
        if art.dark_web_mentioned:
            flag_badges += '<span class="flag darkweb">🌑 DARKWEB</span>'

        # CVEs
        cves_html = ""
        if art.cves:
            cve_links = " ".join(
                f'<a class="cve-tag" href="https://nvd.nist.gov/vuln/detail/{c}" target="_blank">{c}</a>'
                for c in art.cves[:5]
            )
            cves_html = f'<div class="cve-list">{cve_links}</div>'

        # PII tags
        pii_html = ""
        if art.pii_types:
            pii_tags = " ".join(
                f'<span class="pii-tag">{p}</span>' 
                for p in art.pii_types[:4]
            )
            pii_html = f'<div class="pii-list">🔓 {pii_tags}</div>'

        # IOCs mini
        ioc_parts = []
        for t, vals in art.iocs.items():
            if t in ('sha256', 'md5', 'sha1'):
                ioc_parts.append(f"{t.upper()}:{len(vals)}")
            elif t == 'ipv4':
                ioc_parts.append(f"IP:{len(vals)}")
            elif t == 'telegram':
                ioc_parts.append(f"TG:{len(vals)}")
        iocs_html = f'<div class="iocs-mini">{" · ".join(ioc_parts)}</div>' if ioc_parts else ""

        # Risk score bar
        rs = art.risk_score
        rs_color = "#dc2626" if rs >= 80 else "#ea580c" if rs >= 60 else "#ca8a04" if rs >= 40 else "#059669"

        cards_html += f"""
    <article class="card sev-{sev_cl}" data-cat="{art.category}" data-sev="{art.severity}" data-rs="{rs}" data-leak="{'1' if art.leak_records else '0'}">
      <div class="card-top">
        <span class="badge" style="background:{color}">{art.category}</span>
        <span class="sev-badge {sev_cl}">{art.severity}</span>
        <span class="source-type {art.source_type}">{art.source_type.upper()}</span>
      </div>
      <div class="risk-bar"><div class="risk-fill" style="width:{rs}%;background:{rs_color}"></div>
        <span class="risk-label">{rs}/100</span></div>
      <div class="source-name">{'⭐ ' if art.source_priority >= 8 else ''}{art.source}</div>
      <h3><a href="{art.link}" target="_blank" rel="noopener noreferrer">{art.title}</a></h3>
      <p class="summary">{art.summary}</p>
      <div class="flags-container">{flag_badges}</div>
      {cves_html}
      {pii_html}
      {iocs_html}
      <time>🕐 {pub}</time>
    </article>"""

    # Filtres catégories
    cat_btns = '<button class="fbtn active" data-cat="all">Tout <span class="cnt">{}</span></button>'.format(
        stats["total"]
    )
    for cat in cfg.get("categories", []):
        n = cat["name"]
        c = cat.get("color", "#888")
        cnt = stats["by_category"].get(n, 0)
        cat_btns += f'<button class="fbtn" data-cat="{n}" style="--c:{c}">{n} <span class="cnt">{cnt}</span></button>'

    # HTML complet
    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — Dashboard</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Inter:wght@300;400;600;700&display=swap" rel="stylesheet">
<style>
:root {{
  --bg:#060a10; --s1:#0d1117; --s2:#161b22; --border:#21262d;
  --text:#c9d1d9; --muted:#6e7681; --accent:#58a6ff;
  --crit:#ff0040; --high:#ff6b00; --med:#ffb700; --low:#3fb950;
  --exploit:#ff2a6d; --kev:#ff4400; --ransom:#c0392b; --apt:#9b59b6;
  --leak:#e74c3c; --darkweb:#8e44ad;
}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--text);font-family:'Inter',sans-serif;min-height:100vh}}

header{{background:linear-gradient(135deg,#1a0a0a 0%,#0d1117 50%,#0a1628 100%);
  padding:2rem 2.5rem;border-bottom:1px solid var(--border);position:relative;overflow:hidden}}
header::before{{content:'';position:absolute;inset:0;
  background:repeating-linear-gradient(0deg,transparent,transparent 30px,rgba(255,0,64,.03) 30px,rgba(255,0,64,.03) 31px),
             repeating-linear-gradient(90deg,transparent,transparent 30px,rgba(255,0,64,.03) 30px,rgba(255,0,64,.03) 31px)}}
header h1{{font-family:'JetBrains Mono',monospace;font-size:2rem;font-weight:700;
  background:linear-gradient(135deg,#ff2a6d,#ff6b00,#ffb700);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;position:relative}}
header p{{color:var(--muted);margin-top:.5rem;font-size:.9rem;position:relative}}
.ts{{color:var(--accent);font-family:'JetBrains Mono',monospace;font-size:.8rem;position:relative}}

.stats-banner{{display:flex;flex-wrap:wrap;gap:1rem;padding:1.5rem 2.5rem;
  background:var(--s1);border-bottom:1px solid var(--border)}}
.stat{{background:var(--s2);border:1px solid var(--border);border-radius:8px;
  padding:.75rem 1.25rem;min-width:130px}}
.stat .lbl{{font-size:.7rem;text-transform:uppercase;color:var(--muted);letter-spacing:.08em}}
.stat .val{{font-size:1.6rem;font-weight:700;font-family:'JetBrains Mono',monospace;margin-top:.2rem}}
.stat.crit .val{{color:var(--crit)}}
.stat.exploit .val{{color:var(--exploit)}}
.stat.kev .val{{color:var(--kev)}}
.stat.ransom .val{{color:var(--ransom)}}
.stat.leak .val{{color:var(--leak)}}
.stat.darkweb .val{{color:var(--darkweb)}}

nav{{padding:1rem 2.5rem;background:var(--s1);border-bottom:1px solid var(--border);
  position:sticky;top:0;z-index:100;display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}}
.search-box{{background:var(--s2);border:1px solid var(--border);color:var(--text);
  padding:.4rem .8rem;border-radius:6px;font-size:.85rem;width:200px;font-family:inherit}}
.search-box:focus{{outline:none;border-color:var(--accent)}}
.fbtn{{background:transparent;border:1px solid var(--border);color:var(--muted);
  padding:.35rem .8rem;border-radius:6px;cursor:pointer;font-size:.8rem;
  font-family:inherit;transition:all .2s;white-space:nowrap}}
.fbtn:hover,.fbtn.active{{background:var(--c,var(--accent));border-color:var(--c,var(--accent));
  color:#000;font-weight:600}}
.cnt{{opacity:.7}}

.sev-filters{{padding:.75rem 2.5rem;background:var(--bg);border-bottom:1px solid var(--border);
  display:flex;gap:.5rem;align-items:center}}
.sev-filters span{{font-size:.75rem;color:var(--muted);margin-right:.5rem}}
.sfbtn{{background:transparent;border:1px solid;padding:.25rem .6rem;border-radius:4px;
  cursor:pointer;font-size:.7rem;font-weight:700;text-transform:uppercase;font-family:inherit}}
.sfbtn.all{{border-color:var(--muted);color:var(--muted)}}
.sfbtn.critical{{border-color:var(--crit);color:var(--crit)}}
.sfbtn.high{{border-color:var(--high);color:var(--high)}}
.sfbtn.medium{{border-color:var(--med);color:var(--med)}}
.sfbtn.low{{border-color:var(--low);color:var(--low)}}
.sfbtn.active,.sfbtn:hover{{color:#000!important;background:currentColor!important}}

.sort-bar{{padding:.75rem 2.5rem;display:flex;gap:.75rem;align-items:center;
  background:var(--bg);font-size:.8rem;color:var(--muted)}}
.sort-bar button{{background:transparent;border:1px solid var(--border);color:var(--muted);
  padding:.2rem .6rem;border-radius:4px;cursor:pointer;font-size:.75rem;font-family:inherit}}
.sort-bar button.active{{border-color:var(--accent);color:var(--accent)}}
#counter{{margin-left:auto;font-family:'JetBrains Mono',monospace}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(380px,1fr));
  gap:1.25rem;padding:1.5rem 2.5rem}}

.card{{background:var(--s1);border:1px solid var(--border);border-radius:10px;
  padding:1.25rem;transition:all .2s;position:relative;overflow:hidden}}
.card::before{{content:'';position:absolute;left:0;top:0;bottom:0;width:3px}}
.card.sev-critical::before{{background:var(--crit)}}
.card.sev-high::before{{background:var(--high)}}
.card.sev-medium::before{{background:var(--med)}}
.card.sev-low::before{{background:var(--low)}}
.card:hover{{border-color:var(--accent);transform:translateY(-2px);
  box-shadow:0 8px 24px rgba(88,166,255,.1)}}
.card.hidden{{display:none}}

.card-top{{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap;margin-bottom:.75rem}}
.badge{{font-size:.65rem;padding:.2rem .55rem;border-radius:4px;font-weight:600;
  color:#fff;text-shadow:0 1px 2px rgba(0,0,0,.5)}}
.sev-badge{{font-size:.65rem;font-weight:700;padding:.2rem .5rem;border-radius:4px;
  text-transform:uppercase;margin-left:auto}}
.sev-badge.critical{{background:#ff003330;color:var(--crit);border:1px solid var(--crit)}}
.sev-badge.high{{background:#ff6b0020;color:var(--high);border:1px solid var(--high)}}
.sev-badge.medium{{background:#ffb70020;color:var(--med);border:1px solid var(--med)}}
.sev-badge.low{{background:#3fb95020;color:var(--low);border:1px solid var(--low)}}
.source-type{{font-size:.6rem;padding:.15rem .4rem;border-radius:3px;font-family:'JetBrains Mono',monospace}}
.source-type.rss{{background:#1a3a1a;color:#3fb950;border:1px solid #2a5a2a}}
.source-type.scrape{{background:#1a1a3a;color:#58a6ff;border:1px solid #2a2a5a}}
.source-type.api{{background:#2a1a3a;color:#a855f7;border:1px solid #3a2a5a}}

.risk-bar{{background:var(--border);height:4px;border-radius:2px;margin:.5rem 0;
  position:relative;overflow:visible}}
.risk-fill{{height:100%;border-radius:2px;transition:width .3s}}
.risk-label{{position:absolute;right:0;top:-1.2rem;font-size:.65rem;
  font-family:'JetBrains Mono',monospace;color:var(--muted)}}

.source-name{{font-size:.75rem;color:var(--accent);margin-bottom:.4rem;
  font-family:'JetBrains Mono',monospace}}
.card h3{{font-size:.9rem;font-weight:600;line-height:1.4;margin-bottom:.5rem}}
.card h3 a{{color:var(--text);text-decoration:none}}
.card h3 a:hover{{color:var(--accent)}}
.summary{{font-size:.8rem;color:var(--muted);line-height:1.5;margin-bottom:.75rem}}

.flags-container{{margin:.5rem 0}}
.flag{{display:inline-block;font-size:.6rem;font-weight:700;padding:.15rem .4rem;
  border-radius:3px;margin:.15rem .1rem;font-family:'JetBrains Mono',monospace}}
.flag.exploit{{background:#ff2a6d20;color:var(--exploit);border:1px solid var(--exploit)}}
.flag.kev{{background:#ff440020;color:var(--kev);border:1px solid var(--kev)}}
.flag.ransom{{background:#c0392b20;color:var(--ransom);border:1px solid var(--ransom)}}
.flag.apt{{background:#9b59b620;color:var(--apt);border:1px solid var(--apt)}}
.flag.leak{{background:#e74c3c20;color:var(--leak);border:1px solid var(--leak)}}
.flag.darkweb{{background:#8e44ad20;color:var(--darkweb);border:1px solid var(--darkweb)}}

.cve-list,.pii-list{{margin:.5rem 0;display:flex;flex-wrap:wrap;gap:.25rem}}
.cve-tag{{font-size:.65rem;font-family:'JetBrains Mono',monospace;background:#58a6ff15;
  color:var(--accent);border:1px solid #58a6ff40;padding:.1rem .35rem;
  border-radius:3px;text-decoration:none}}
.cve-tag:hover{{background:var(--accent);color:#000}}
.pii-tag{{font-size:.65rem;font-family:'JetBrains Mono',monospace;background:#e74c3c15;
  color:var(--leak);border:1px solid var(--leak);padding:.1rem .35rem;border-radius:3px}}
.iocs-mini{{font-size:.65rem;color:var(--muted);font-family:'JetBrains Mono',monospace;
  margin:.25rem 0}}
time{{display:block;font-size:.7rem;color:var(--muted);margin-top:.5rem;
  font-family:'JetBrains Mono',monospace}}

footer{{text-align:center;padding:2rem;color:var(--muted);font-size:.8rem;
  border-top:1px solid var(--border)}}

/* Filtre spécial Data Leaks */
.leak-filter{{background:var(--leak)20!important;border-color:var(--leak)!important;color:var(--leak)!important}}
</style>
</head>
<body>

<header>
  <h1>⚡ {title}</h1>
  <p>Veille offensive spécialisée Data Leaks · Exploits · Malware · Threat Intel</p>
  <div class="ts">Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</div>
</header>

<div class="stats-banner">
  <div class="stat"><div class="lbl">Total</div><div class="val">{stats['total']}</div></div>
  <div class="stat crit"><div class="lbl">Critical</div><div class="val">{stats['by_severity'].get('CRITICAL',0)}</div></div>
  <div class="stat exploit"><div class="lbl">Exploits</div><div class="val">{stats['exploit_count']}</div></div>
  <div class="stat kev"><div class="lbl">KEV (CISA)</div><div class="val">{stats['kev_count']}</div></div>
  <div class="stat ransom"><div class="lbl">Ransomware</div><div class="val">{stats['ransomware_count']}</div></div>
  <div class="stat leak"><div class="lbl">Data Leaks</div><div class="val">{stats['leak_count']}</div></div>
  <div class="stat darkweb"><div class="lbl">Dark Web</div><div class="val">{stats['darkweb_mentions']}</div></div>
  <div class="stat"><div class="lbl">IOCs</div><div class="val">{stats['ioc_total']}</div></div>
  <div class="stat"><div class="lbl">24h</div><div class="val">{stats['by_date'].get('24h',0)}</div></div>
</div>

<nav>
  <input class="search-box" type="text" id="search" placeholder="🔍 Rechercher...">
  {cat_btns}
  <button class="fbtn leak-filter" id="btn-leak-only" style="margin-left:auto">🔒 Leaks Only</button>
</nav>

<div class="sev-filters">
  <span>Sévérité:</span>
  <button class="sfbtn all active" data-sev="all">Tout</button>
  <button class="sfbtn critical" data-sev="CRITICAL">Critical</button>
  <button class="sfbtn high" data-sev="HIGH">High</button>
  <button class="sfbtn medium" data-sev="MEDIUM">Medium</button>
  <button class="sfbtn low" data-sev="LOW">Low</button>
</div>

<div class="sort-bar">
  <button class="active" id="sort-risk">↓ Risk Score</button>
  <button id="sort-date">↓ Date</button>
  <span id="counter"></span>
</div>

<main class="grid" id="grid">
{cards_html}
</main>

<footer>LeakHunter Pro v2.0 — Data Leaks Enhanced Edition · {datetime.now().year}</footer>

<script>
(function() {{
  const cards = Array.from(document.querySelectorAll('.card'));
  const grid = document.getElementById('grid');
  const counter = document.getElementById('counter');
  let activeCat = 'all', activeSev = 'all', searchQ = '', leakOnly = false;
  let sortMode = 'risk';

  function applyFilters() {{
    let visible = 0;
    cards.forEach(c => {{
      const catOk = activeCat === 'all' || c.dataset.cat === activeCat;
      const sevOk = activeSev === 'all' || c.dataset.sev === activeSev;
      const leakOk = !leakOnly || c.dataset.leak === '1';
      const title = (c.querySelector('h3')?.textContent || '').toLowerCase();
      const summ = (c.querySelector('.summary')?.textContent || '').toLowerCase();
      const srchOk = !searchQ || title.includes(searchQ) || summ.includes(searchQ);
      const show = catOk && sevOk && leakOk && srchOk;
      c.classList.toggle('hidden', !show);
      if (show) visible++;
    }});
    counter.textContent = visible + ' résultats';
  }}

  function sortCards() {{
    const sorted = cards.slice().sort((a, b) => {{
      if (sortMode === 'risk') return parseInt(b.dataset.rs) - parseInt(a.dataset.rs);
      return (b.querySelector('time')?.textContent || '').localeCompare(a.querySelector('time')?.textContent || '');
    }});
    sorted.forEach(c => grid.appendChild(c));
  }}

  // Filtres catégorie
  document.querySelectorAll('.fbtn[data-cat]').forEach(btn => {{
    btn.addEventListener('click', () => {{
      document.querySelectorAll('.fbtn[data-cat]').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeCat = btn.dataset.cat;
      applyFilters();
    }});
  }});

  // Filtre Leaks Only
  document.getElementById('btn-leak-only').addEventListener('click', function() {{
    leakOnly = !leakOnly;
    this.classList.toggle('active');
    applyFilters();
  }});

  // Filtres sévérité
  document.querySelectorAll('.sfbtn').forEach(btn => {{
    btn.addEventListener('click', () => {{
      document.querySelectorAll('.sfbtn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeSev = btn.dataset.sev;
      applyFilters();
    }});
  }});

  // Recherche live
  document.getElementById('search').addEventListener('input', e => {{
    searchQ = e.target.value.toLowerCase().trim();
    applyFilters();
  }});

  // Tri
  document.getElementById('sort-risk').addEventListener('click', function() {{
    sortMode = 'risk';
    document.querySelectorAll('.sort-bar button').forEach(b => b.classList.remove('active'));
    this.classList.add('active');
    sortCards(); applyFilters();
  }});
  document.getElementById('sort-date').addEventListener('click', function() {{
    sortMode = 'date';
    document.querySelectorAll('.sort-bar button').forEach(b => b.classList.remove('active'));
    this.classList.add('active');
    sortCards(); applyFilters();
  }});

  applyFilters();
}})();
</script>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path


# ═══════════════════════════════════════════════════════════════════════════════
# AFFICHAGE TERMINAL (Rich)
# ═══════════════════════════════════════════════════════════════════════════════

def print_summary(articles: List[Article], cfg: dict, console: Console, analyzer: ThreatAnalyzer):
    """Affiche le résumé dans le terminal avec Rich"""
    stats = analyzer.generate_stats()

    # Tableau principal
    table = Table(
        title="⚡ LeakHunter v2.0 — Résumé de Collecte", 
        box=box.ROUNDED,
        header_style="bold red"
    )
    table.add_column("Catégorie", style="bold", width=32)
    table.add_column("Articles", justify="right")
    table.add_column("Critical", justify="right", style="red")
    table.add_column("Exploits", justify="right", style="yellow")
    table.add_column("Leaks", justify="right", style="magenta")
    table.add_column("DarkWeb", justify="right", style="purple")
    table.add_column("Ransom", justify="right", style="red")

    cat_colors = {
        cat["name"]: cat.get("color", "#fff") 
        for cat in cfg.get("categories", [])
    }
    
    for cat in cfg.get("categories", []):
        n = cat["name"]
        subset = [a for a in articles if a.category == n]
        col = cat.get("color", "#fff")
        table.add_row(
            f"[{col}]{n}[/{col}]",
            str(len(subset)),
            str(sum(1 for a in subset if a.severity == "CRITICAL")),
            str(sum(1 for a in subset if a.exploit_available)),
            str(sum(1 for a in subset if a.leak_records)),
            str(sum(1 for a in subset if a.dark_web_mentioned)),
            str(sum(1 for a in subset if a.ransomware_related)),
        )

    table.add_section()
    table.add_row(
        "[bold]TOTAL[/bold]",
        f"[bold]{stats['total']}[/bold]",
        f"[bold red]{stats['by_severity'].get('CRITICAL',0)}[/bold red]",
        f"[bold yellow]{stats['exploit_count']}[/bold yellow]",
        f"[bold magenta]{stats['leak_count']}[/bold magenta]",
        f"[bold purple]{stats['darkweb_mentions']}[/bold purple]",
        f"[bold red]{stats['ransomware_count']}[/bold red]"
    )

    console.print()
    console.print(table)

    # Top alertes (Risk Score >= 75)
    top = sorted(
        [a for a in articles if a.risk_score >= 75],
        key=lambda a: a.risk_score, 
        reverse=True
    )[:5]
    
    if top:
        lines = []
        for a in top:
            flags = []
            if a.exploit_available:
                flags.append("[red]EXPLOIT[/red]")
            if a.in_kev:
                flags.append("[yellow]KEV[/yellow]")
            if a.ransomware_related:
                flags.append("[magenta]RANSOM[/magenta]")
            if a.leak_records:
                flags.append(f"[cyan]LEAK:{a.leak_records[:30]}[/cyan]")
            if a.dark_web_mentioned:
                flags.append("[purple]DARKWEB[/purple]")
            
            lines.append(
                f"[bold red][{a.risk_score}/100][/bold red] {a.title}\n"
                f"   [dim]{a.source}[/dim] {' '.join(flags)}"
            )
        
        console.print()
        console.print(Panel(
            "\n".join(lines), 
            title="🚨 Top Alertes (Risk ≥ 75)", 
            border_style="red"
        ))

    # Top CVEs
    top_cves = stats["top_cves"]
    if top_cves:
        console.print()
        cve_table = Table(
            title="🔍 Top CVEs Mentionnées", 
            box=box.SIMPLE, 
            header_style="bold cyan"
        )
        cve_table.add_column("CVE", style="cyan")
        cve_table.add_column("Occurrences", justify="right")
        for cve, cnt in top_cves[:8]:
            cve_table.add_row(cve, str(cnt))
        console.print(cve_table)

    # Stats Data Leaks si mode activé
    leak_arts = [a for a in articles if a.leak_records or a.pii_types]
    if leak_arts:
        console.print()
        leak_table = Table(
            title="🔓 Statistiques Data Leaks", 
            box=box.SIMPLE,
            header_style="bold magenta"
        )
        leak_table.add_column("Métrique", style="bold")
        leak_table.add_column("Valeur", justify="right")
        
        total_volume = sum(
            int(re.search(r'[\d\.]+', a.leak_records).group().replace('.', '')) * 
            (1000000 if 'million' in a.leak_records.lower() else 1)
            for a in leak_arts if a.leak_records and re.search(r'[\d\.]+', a.leak_records)
        )
        
        leak_table.add_row("Articles avec fuites", str(len(leak_arts)))
        leak_table.add_row("Volume total estimé", f"{total_volume/1000000:.1f}M records" if total_volume > 1000000 else str(total_volume))
        leak_table.add_row("Mentions Dark Web", str(stats['darkweb_mentions']))
        leak_table.add_row("Tentatives d'extorsion", str(stats['extortion_count']))
        console.print(leak_table)


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════════

DEFAULT_CONFIG = Path(__file__).parent / "leak_intel_config.json"

def main():
    parser = argparse.ArgumentParser(
        description="LeakHunter Pro v2.0 — Veille Data Leaks · Exploits · Malware",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples:
  python LeakHunter.py --export html --max 25
  python LeakHunter.py --critical-only --leak-focus
  python LeakHunter.py --since 24h --export json
  python LeakHunter.py --dashboard --port 8081
  python LeakHunter.py --leak-report  # Génère uniquement le rapport Data Leaks
        """
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--export", choices=["json", "csv", "html", "all"], default=None)
    parser.add_argument("--max", type=int, default=None)
    parser.add_argument("--critical-only", action="store_true",
                        help="N'affiche que les articles CRITICAL")
    parser.add_argument("--since", type=str, default=None,
                        help="Filtre temporel : 24h, 7d, 30d")
    parser.add_argument("--leak-focus", action="store_true",
                        help="Mode focalisé sur les Data Leaks (active les scrapers spécialisés)")
    parser.add_argument("--leak-report", action="store_true",
                        help="Génère uniquement le rapport spécialisé Data Leaks")
    parser.add_argument("--dashboard", action="store_true")
    parser.add_argument("--port", type=int, default=8081)
    args = parser.parse_args()

    console = Console()
    
    try:
        cfg = load_config(args.config, console)
    except SystemExit:
        # Créer une config par défaut si inexistante
        console.print("[yellow]Création d'une configuration par défaut...[/yellow]")
        cfg = {
            "app": {
                "title": "LeakHunter Pro",
                "description": "Veille offensive spécialisée Data Leaks",
                "user_agent": "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
            },
            "collection": {
                "max_items_per_feed": 20,
                "request_timeout_seconds": 15,
                "retry_on_timeout": True,
                "retry_max_attempts": 3,
                "deduplicate": True,
                "scraping_enabled": True,
                "leak_focused_mode": args.leak_focus or args.leak_report
            },
            "export": {
                "default_format": "html",
                "paths": {
                    "json": "leakhunter_export.json",
                    "csv": "leakhunter_export.csv",
                    "html": "leakhunter_dashboard.html"
                }
            },
            "categories": []  # À remplir par l'utilisateur
        }

    # Override config avec arguments CLI
    if args.max:
        cfg.setdefault("collection", {})["max_items_per_feed"] = args.max
    
    if args.leak_focus or args.leak_report:
        cfg.setdefault("collection", {})["leak_focused_mode"] = True
        cfg.setdefault("collection", {})["scraping_enabled"] = True

    export_format = args.export or cfg.get("export", {}).get("default_format", "html")

    app_cfg = cfg.get("app", {})
    collection_cfg = cfg.get("collection", {})
    
    scraping_on = "✓ activé" if collection_cfg.get("scraping_enabled") else "✗ désactivé"
    leak_focus = "✓ ON" if collection_cfg.get("leak_focused_mode") else "✗ OFF"
    bs4_status = "✓" if BS4_AVAILABLE else "✗ pip install beautifulsoup4 lxml"

    console.print()
    console.print(Panel.fit(
        f"[bold red]⚡ {app_cfg.get('title', 'LeakHunter Pro')} v2.0[/bold red]\n"
        f"[dim]{app_cfg.get('description', '')}[/dim]\n"
        f"[green]Scraping: {scraping_on}[/green]  "
        f"[magenta]Leak Focus: {leak_focus}[/magenta]  "
        f"[yellow]BeautifulSoup4: {bs4_status}[/yellow]",
        border_style="red"
    ))

    # Vérification des dépendances pour le mode Leak Focus
    if collection_cfg.get("leak_focused_mode") and not BS4_AVAILABLE:
        console.print("[bold red]✗ Mode Leak Focus nécessite BeautifulSoup4:[/bold red]")
        console.print("   pip install beautifulsoup4 lxml")
        raise SystemExit(1)

    # Collecte
    console.print("[cyan]Collecte des sources en cours...[/cyan]")
    collector = FeedCollector(cfg, console)
    articles = collector.collect_all()

    # Filtre temporel
    if args.since:
        delta_map = {"24h": 1, "7d": 7, "30d": 30, "24H": 1, "7D": 7, "30D": 30}
        days = delta_map.get(args.since, 0)
        if days:
            cutoff = datetime.now(timezone.utc) - timedelta(days=days)
            before = len(articles)
            articles = [
                a for a in articles 
                if datetime.fromisoformat(a.published.replace('Z', '+00:00')) >= cutoff
            ]
            console.print(f"[dim]Filtre --since {args.since} : {before} → {len(articles)} articles[/dim]")

    # Filtre critical-only
    if args.critical_only:
        articles = [a for a in articles if a.severity == "CRITICAL"]
        console.print(f"[dim]Mode --critical-only : {len(articles)} articles[/dim]")

    # Analyse
    analyzer = ThreatAnalyzer(articles, cfg)
    
    # Mode rapport Data Leaks uniquement
    if args.leak_report:
        leak_analyzer = DataLeakAnalyzer(articles)
        report = leak_analyzer.generate_leak_report()
        
        report_path = "leakhunter_dataleaks_report.md"
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report)
        
        console.print(f"\n[bold green]✓ Rapport Data Leaks généré : {report_path}[/bold green]")
        console.print(Panel(report[:2000] + "...", title="Aperçu du rapport", border_style="magenta"))
        
        if not args.export:
            return

    # Affichage terminal
    print_summary(articles, cfg, console, analyzer)

    # Exports
    if export_format in ("json", "all"):
        p = export_json(articles, cfg)
        console.print(f"[green]✓ JSON → {p}[/green]")

    if export_format in ("csv", "all"):
        p = export_csv(articles, cfg)
        console.print(f"[green]✓ CSV  → {p}[/green]")

    if export_format in ("html", "all"):
        p = export_html(articles, cfg, analyzer)
        console.print(f"[green]✓ HTML → {p}[/green]")

        if args.dashboard:
            import http.server
            import socketserver
            import webbrowser
            
            class CustomHandler(http.server.SimpleHTTPRequestHandler):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, directory=str(Path(p).parent), **kwargs)
                
                def log_message(self, format, *args):
                    pass  # Silencer les logs

            console.print(f"\n[bold cyan]🌐 http://localhost:{args.port}/[/bold cyan]  [dim]Ctrl+C pour arrêter[/dim]")
            try:
                with socketserver.TCPServer(("", args.port), CustomHandler) as httpd:
                    webbrowser.open(f"http://localhost:{args.port}/{Path(p).name}")
                    httpd.serve_forever()
            except KeyboardInterrupt:
                console.print("\n[yellow]Serveur arrêté.[/yellow]")

    # Rapport de menace auto si critiques détectées
    critical_count = len([a for a in articles if a.severity == "CRITICAL"])
    if critical_count > 0:
        rp = "leakhunter_threat_report.md"
        with open(rp, "w", encoding="utf-8") as f:
            f.write(analyzer.generate_threat_report())
        console.print(f"[bold red]⚠ Rapport de menace → {rp} ({critical_count} critiques)[/bold red]")
        
        # Rapport Data Leaks si fuites détectées
        leak_count = len([a for a in articles if a.leak_records])
        if leak_count > 0:
            leak_analyzer = DataLeakAnalyzer(articles)
            leak_rp = "leakhunter_dataleaks_report.md"
            with open(leak_rp, "w", encoding="utf-8") as f:
                f.write(leak_analyzer.generate_leak_report())
            console.print(f"[bold magenta]🔓 Rapport Data Leaks → {leak_rp} ({leak_count} fuites)[/bold magenta]")

    # Résumé final
    console.print()
    console.print(Panel(
        f"[bold green]Collecte terminée[/bold green]\n"
        f"Articles: {len(articles)} | "
        f"Critical: {len([a for a in articles if a.severity=='CRITICAL'])} | "
        f"Leaks: {len([a for a in articles if a.leak_records])} | "
        f"DarkWeb: {len([a for a in articles if a.dark_web_mentioned])}",
        border_style="green"
    ))


if __name__ == "__main__":
    main()
