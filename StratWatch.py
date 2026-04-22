"""
StratWatch.py  ——  fork stratégique de Wonitor / LeakHunter
Veille haute-intensité : Défense · Nucléaire & Prolifération · Aérospatiale · Géopolitique · Conflits

Spécificités vs LeakHunter :
  - Modèle Article adapté : plus de CVEs/IOCs, place aux signaux géostratégiques
  - Détection : pays/acteurs impliqués, type de conflit, vecteur nucléaire, système d'arme
  - Score STRATINT composite (urgence géostratégique vs urgence cyber)
  - Scraping ciblé : ISW daily updates, SIPRI arms transfers, Oryx equipment tracker
  - Alertes : escalade nucléaire, nouvelles frappes, tests balistiques, sanctions
  - Dashboard HTML thème "ops room" (vert terminal sur fond noir)
  - Export rapport Markdown structuré par théâtre d'opérations

Dépendances :
  pip install feedparser requests rich beautifulsoup4 lxml

Usage :
  python StratWatch.py [--export html|json|csv|all] [--max N] [--config stratwatch_config.json]
  python StratWatch.py --flash-only            # Uniquement les alertes FLASH/CRITICAL
  python StratWatch.py --since 24h             # Filtre temporel
  python StratWatch.py --theatre ukraine       # Filtre par théâtre géographique
  python StratWatch.py --dashboard --port 8082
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
from typing import Optional, Dict, List, Tuple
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

# ══════════════════════════════════════════════════════
# PATTERNS STRATÉGIQUES SPÉCIALISÉS
# ══════════════════════════════════════════════════════

# Escalade & urgence
NUCLEAR_KEYWORDS = {
    'nuclear', 'nucléaire', 'nuke', 'warhead', 'ogive', 'icbm', 'slbm', 'hypersonic',
    'ballistic missile', 'missile balistique', 'plutonium', 'uranium enrichment',
    'enrichissement', 'centrifuge', 'reprocessing', 'critical facility', 'deterrence',
    'dissuasion', 'first strike', 'frappe en premier', 'triad', 'launch on warning',
    'new start', 'nonproliferation', 'prolifération', 'dirty bomb', 'radiological',
    'nuclear test', 'essai nucléaire', 'yield', 'kiloton', 'megaton', 'fissile',
    'iaea safeguards', 'breakout', 'threshold state', 'tactical nuclear'
}

CONFLICT_KEYWORDS = {
    'airstrike', 'frappe', 'offensive', 'assault', 'shelling', 'bombardment',
    'front line', 'ligne de front', 'ceasefire', 'cessez-le-feu', 'escalation',
    'invasion', 'incursion', 'counteroffensive', 'contre-offensive', 'attrition',
    'drone strike', 'frappe de drone', 'cruise missile', 'loitering munition',
    'precision strike', 'casualties', 'pertes', 'breakthrough', 'percée',
    'encirclement', 'siege', 'siege warfare', 'amphibious', 'combined arms'
}

WEAPONS_KEYWORDS = {
    'f-35', 'f-22', 'rafale', 'eurofighter', 'su-57', 'j-20',
    'abrams', 'leopard', 'leclerc', 't-90', 'challenger',
    'himars', 'atacms', 'patriot', 's-400', 's-500', 'thaad', 'iron dome',
    'javelin', 'nlaw', 'stinger', 'manpads',
    'submarine', 'sous-marin', 'aircraft carrier', 'porte-avions',
    'destroyer', 'frigate', 'frégate', 'corvette',
    'drone', 'uav', 'ucav', 'shahed', 'bayraktar', 'switchblade',
    'hypersonic glide', 'kinzhal', 'zircon', 'avangard',
    'cluster munition', 'white phosphorus', 'thermobaric'
}

ACTORS_KEYWORDS = {
    # États majeurs
    'russia', 'russie', 'ukraine', 'china', 'chine', 'north korea', 'corée du nord',
    'iran', 'israel', 'israël', 'usa', 'united states', 'nato', 'otan',
    'france', 'germany', 'allemagne', 'uk', 'royaume-uni',
    # Acteurs non-étatiques
    'hamas', 'hezbollah', 'houthi', 'wagner', 'isis', 'daesh', 'al-qaeda',
    'pmc', 'mercenary', 'milice', 'proxy',
    # Organisations
    'pentagon', 'state department', 'kremlin', 'pla', 'irgc', 'mossad',
    'cia', 'dgse', 'bnd', 'mi6', 'gru', 'fsb', 'svr'
}

AEROSPACE_KEYWORDS = {
    'launch', 'lancement', 'satellite', 'orbit', 'orbite', 'reentry', 'payload',
    'space debris', 'debris spatial', 'asat', 'anti-satellite', 'starlink',
    'gps jamming', 'brouillage', 'space force', 'armée de l\'espace',
    'reconnaissance satellite', 'sar satellite', 'spy satellite',
    'rocket', 'fusée', 'space station', 'lunar', 'cislunar', 'space domain'
}

SANCTIONS_KEYWORDS = {
    'sanctions', 'embargo', 'export control', 'contrôle export', 'blacklist',
    'ofac', 'designation', 'asset freeze', 'gel des avoirs', 'derisking',
    'dual use', 'dual-use', 'arms transfer', 'transfert d\'armes', 'end-user'
}

# Théâtres géographiques pour filtrage
THEATRES = {
    'ukraine':      ['ukraine', 'russia', 'russie', 'dnipro', 'kharkiv', 'zaporizhzhia', 'kherson', 'crimea'],
    'moyen-orient': ['israel', 'gaza', 'hamas', 'hezbollah', 'iran', 'yemen', 'houthi', 'liban', 'syrie'],
    'asie-pacifique':['china', 'taiwan', 'south china sea', 'north korea', 'corée', 'indo-pacific'],
    'afrique':      ['sahel', 'mali', 'niger', 'burkina', 'wagner', 'somalia', 'sudan', 'ethiopia'],
    'nucléaire':    ['nuclear', 'nucléaire', 'missile', 'warhead', 'enrichment', 'proliferation']
}

# Patterns de détection d'entités
COUNTRY_PATTERN  = re.compile(
    r'\b(Russia|Ukraine|China|USA|Iran|Israel|North Korea|France|Germany|NATO|'
    r'Russie|Chine|Israël|Corée|OTAN|Allemagne|Royaume-Uni)\b',
    re.IGNORECASE
)
WEAPON_SYS_PATTERN = re.compile(
    r'\b(F-35|F-22|Rafale|Su-[0-9]+|J-[0-9]+|HIMARS|ATACMS|Patriot|S-400|S-500|'
    r'THAAD|Bayraktar|Shahed|Kinzhal|Zircon|Hypersonic|ICBM|SLBM|MIRV)\b',
    re.IGNORECASE
)

# ══════════════════════════════════════════════════════
# MODÈLE DE DONNÉES STRATÉGIQUE
# ══════════════════════════════════════════════════════

@dataclass
class Article:
    # Base
    category:    str
    source:      str
    title:       str
    link:        str
    published:   str
    summary:     str

    # Scoring stratégique
    severity:    Optional[str]    = None   # FLASH | URGENT | IMPORTANT | WATCH | INFO
    strat_score: int              = 0      # 0-100 score STRATINT composite

    # Flags thématiques
    nuclear_related:    bool = False
    conflict_related:   bool = False
    aerospace_related:  bool = False
    weapons_related:    bool = False
    sanctions_related:  bool = False
    intel_related:      bool = False

    # Entités détectées
    actors:      List[str] = field(default_factory=list)   # pays/organisations
    weapon_sys:  List[str] = field(default_factory=list)   # systèmes d'armes
    theatres:    List[str] = field(default_factory=list)   # théâtres géographiques

    # Méta
    source_type:   str = "rss"   # rss | scrape | api
    content_hash:  str = ""
    tags:          List[str] = field(default_factory=list)

    def __post_init__(self):
        self._enrich()

    def _enrich(self):
        text    = f"{self.title} {self.summary}".lower()
        words   = set(re.findall(r'\b[\w\-]+\b', text))
        full    = f"{self.title} {self.summary}"

        # ── Flags thématiques ──
        self.nuclear_related   = bool(NUCLEAR_KEYWORDS   & words)
        self.conflict_related  = bool(CONFLICT_KEYWORDS  & words)
        self.aerospace_related = bool(AEROSPACE_KEYWORDS & words)
        self.weapons_related   = bool(WEAPONS_KEYWORDS   & words)
        self.sanctions_related = bool(SANCTIONS_KEYWORDS & words)
        self.intel_related     = any(k in text for k in
            ['intelligence', 'renseignement', 'classified', 'leak', 'espionage', 'espionnage',
             'signals intel', 'humint', 'osint', 'covert', 'clandestine', 'false flag'])

        # ── Acteurs détectés ──
        self.actors     = list(set(COUNTRY_PATTERN.findall(full)))[:6]
        self.weapon_sys = list(set(WEAPON_SYS_PATTERN.findall(full)))[:6]

        # ── Théâtres ──
        detected = []
        for theatre, keywords in THEATRES.items():
            if any(kw in text for kw in keywords):
                detected.append(theatre)
        self.theatres = detected

        # ── Severity (sémantique stratégique) ──
        if any(x in text for x in [
            'nuclear launch', 'nuclear strike', 'warhead deployed', 'ballistic launch',
            'chemical attack', 'mass casualty', 'state of war', 'declaration of war',
            'tir de missile balistique', 'frappe nucléaire', 'alerte nucléaire'
        ]):
            self.severity = "FLASH"
        elif any(x in text for x in [
            'nuclear', 'nucléaire', 'escalation', 'offensive', 'invasion',
            'airstrike', 'frappe', 'coup d\'état', 'coup', 'assassination',
            'attentat', 'terror attack', 'missile test', 'nuclear test'
        ]):
            self.severity = "URGENT"
        elif any(x in text for x in [
            'sanctions', 'embargo', 'arms transfer', 'military exercise', 'manœuvre',
            'deployment', 'déploiement', 'new weapon', 'missile', 'satellite launch',
            'breakthrough', 'ceasefire', 'treaty', 'traité', 'agreement'
        ]):
            self.severity = "IMPORTANT"
        elif any(x in text for x in [
            'analysis', 'analyse', 'assessment', 'report', 'strategy', 'stratégie',
            'modernization', 'modernisation', 'budget defense', 'procurement'
        ]):
            self.severity = "WATCH"
        else:
            self.severity = "INFO"

        # ── Score STRATINT composite (0-100) ──
        score = {'FLASH': 90, 'URGENT': 70, 'IMPORTANT': 50, 'WATCH': 30, 'INFO': 10}.get(self.severity, 10)
        if self.nuclear_related:   score += 8
        if self.conflict_related:  score += 6
        if self.aerospace_related: score += 4
        if self.weapons_related:   score += 4
        if self.sanctions_related: score += 3
        if self.intel_related:     score += 5
        if len(self.actors) >= 3:  score += 4   # multilatéral = plus stratégique
        if self.weapon_sys:        score += 3
        self.strat_score = min(score, 100)

        # ── Hash déduplication ──
        norm = re.sub(r'\W+', '', self.title.lower())[:80]
        self.content_hash = hashlib.md5(norm.encode()).hexdigest()[:12]


# ══════════════════════════════════════════════════════
# UTILITAIRES
# ══════════════════════════════════════════════════════

def _parse_date(entry) -> str:
    for attr in ("published_parsed", "updated_parsed", "created_parsed"):
        t = getattr(entry, attr, None)
        if t:
            try:
                return datetime(*t[:6], tzinfo=timezone.utc).isoformat()
            except Exception:
                pass
    return datetime.now(tz=timezone.utc).isoformat()

def _clean(text, max_len: int = 500) -> str:
    if not text:
        return ""
    clean = re.sub(r"<[^>]+>", "", str(text))
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean[:max_len]

def load_config(path: Path, console: Console) -> dict:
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


# ══════════════════════════════════════════════════════
# SCRAPERS STRATÉGIQUES CIBLÉS
# ══════════════════════════════════════════════════════

class StratScraper:
    """Scrapers ciblés pour sources sans RSS ou avec RSS incomplet."""

    def __init__(self, cfg: dict, console: Console):
        self.cfg = cfg
        self.console = console
        self.headers = {
            "User-Agent": cfg.get("app", {}).get("user_agent", "Mozilla/5.0"),
            "Accept": "text/html,application/xhtml+xml,*/*",
            "Accept-Language": "en-US,en;q=0.9,fr;q=0.8",
        }

    def scrape_isw_updates(self) -> List[Article]:
        """Récupère les derniers rapports ISW (Institute for the Study of War)."""
        if not BS4_AVAILABLE:
            return []
        articles = []
        try:
            resp = requests.get(
                "https://www.understandingwar.org/backgrounder",
                headers=self.headers, timeout=15
            )
            resp.raise_for_status()
            soup = BeautifulSoup(resp.text, "lxml")

            for item in soup.select(".views-row")[:10]:
                a_tag = item.find("a")
                if not a_tag:
                    continue
                title = _clean(a_tag.get_text())
                href  = a_tag.get("href", "")
                link  = f"https://www.understandingwar.org{href}" if href.startswith("/") else href
                date_tag = item.find("span", class_="date-display-single")
                pub_str  = date_tag.get_text().strip() if date_tag else ""
                try:
                    pub = datetime.strptime(pub_str, "%B %d, %Y").replace(tzinfo=timezone.utc).isoformat()
                except Exception:
                    pub = datetime.now(tz=timezone.utc).isoformat()

                articles.append(Article(
                    category="Conflits & Terrain",
                    source="ISW — War Updates (scrape)",
                    title=title,
                    link=link,
                    published=pub,
                    summary="Rapport quotidien ISW sur l'évolution du conflit.",
                    source_type="scrape"
                ))
        except Exception as e:
            self.console.print(f"[yellow]⚠ ISW scrape: {e}[/yellow]")
        return articles

    def scrape_sipri_arms_transfers(self) -> List[Article]:
        """Récupère les derniers transferts d'armes SIPRI via leur TIV database."""
        articles = []
        try:
            resp = requests.get(
                "https://www.sipri.org/databases/armstransfers",
                headers=self.headers, timeout=12
            )
            if resp.status_code == 200:
                articles.append(Article(
                    category="Défense & Armement",
                    source="SIPRI Arms Transfers DB",
                    title=f"[SIPRI] Base de données transferts d'armes — mise à jour {datetime.now().strftime('%Y')}",
                    link="https://www.sipri.org/databases/armstransfers",
                    published=datetime.now(tz=timezone.utc).isoformat(),
                    summary="Base SIPRI TIV : transferts d'armements majeurs par pays exportateur/importateur. Données annuelles mises à jour.",
                    source_type="api"
                ))
        except Exception as e:
            self.console.print(f"[yellow]⚠ SIPRI: {e}[/yellow]")
        return articles

    def scrape_acled_latest(self) -> List[Article]:
        """Récupère les derniers événements de conflit ACLED (API publique)."""
        articles = []
        try:
            resp = requests.get(
                "https://api.acleddata.com/acled/read/?key=ACLED_ACCESS&email=public"
                "&limit=10&fields=event_date|event_type|country|location|actor1|actor2|notes|fatalities"
                "&order=event_date&orderby=DESC",
                headers=self.headers, timeout=12
            )
            if resp.status_code == 200:
                data = resp.json().get("data", [])
                for ev in data[:10]:
                    title = f"[ACLED] {ev.get('event_type','?')} — {ev.get('country','?')}, {ev.get('location','?')}"
                    summary = (
                        f"Acteurs: {ev.get('actor1','?')} vs {ev.get('actor2','?')} | "
                        f"Fatalités: {ev.get('fatalities','?')} | "
                        f"Date: {ev.get('event_date','?')} | "
                        f"{ev.get('notes','')[:200]}"
                    )
                    articles.append(Article(
                        category="Conflits & Terrain",
                        source="ACLED — Conflict Monitor",
                        title=title,
                        link="https://acleddata.com/data-export-tool/",
                        published=ev.get("event_date", datetime.now(tz=timezone.utc).isoformat()),
                        summary=summary,
                        source_type="api"
                    ))
        except Exception as e:
            self.console.print(f"[yellow]⚠ ACLED: {e}[/yellow]")
        return articles

    def scrape_nuclear_notebook(self) -> List[Article]:
        """Récupère les mises à jour du Nuclear Notebook (FAS/BAS)."""
        articles = []
        try:
            resp = requests.get(
                "https://thebulletin.org/nuclear-notebook/",
                headers=self.headers, timeout=12
            )
            if resp.status_code == 200 and BS4_AVAILABLE:
                soup = BeautifulSoup(resp.text, "lxml")
                for item in soup.select("article")[:5]:
                    a_tag = item.find("a")
                    if not a_tag:
                        continue
                    title   = _clean(a_tag.get_text())
                    link    = a_tag.get("href", "https://thebulletin.org/nuclear-notebook/")
                    excerpt = item.find("p")
                    summary = _clean(excerpt.get_text()) if excerpt else "Mise à jour Nuclear Notebook — estimations arsenaux nucléaires mondiaux."
                    articles.append(Article(
                        category="Nucléaire & Prolifération",
                        source="Bulletin — Nuclear Notebook",
                        title=title if title else "Nuclear Notebook Update",
                        link=link,
                        published=datetime.now(tz=timezone.utc).isoformat(),
                        summary=summary,
                        source_type="scrape"
                    ))
        except Exception as e:
            self.console.print(f"[yellow]⚠ Nuclear Notebook: {e}[/yellow]")
        return articles

    def run_all(self) -> List[Article]:
        if not self.cfg.get("collection", {}).get("scraping_enabled", False):
            return []
        self.console.print("[dim green]  ↳ Scrapers stratégiques en cours...[/dim green]")
        articles = []
        articles.extend(self.scrape_isw_updates())
        articles.extend(self.scrape_sipri_arms_transfers())
        articles.extend(self.scrape_acled_latest())
        articles.extend(self.scrape_nuclear_notebook())
        return articles


# ══════════════════════════════════════════════════════
# COLLECTEUR RSS
# ══════════════════════════════════════════════════════

class FeedCollector:
    def __init__(self, cfg: dict, console: Console):
        self.cfg = cfg
        self.console = console
        self.lock  = threading.Lock()
        self.stats = defaultdict(lambda: {"success": 0, "failed": 0, "timeout": 0})

    def fetch_feed(self, category: str, source: dict) -> List[Article]:
        coll     = self.cfg.get("collection", {})
        max_it   = coll.get("max_items_per_feed", 15)
        timeout  = coll.get("request_timeout_seconds", 15)
        retry    = coll.get("retry_on_timeout", True)
        max_att  = coll.get("retry_max_attempts", 3) if retry else 1
        headers  = {
            "User-Agent": self.cfg.get("app", {}).get("user_agent", "Mozilla/5.0"),
            "Accept": "application/rss+xml, application/atom+xml, text/xml, */*"
        }
        articles = []

        for attempt in range(1, max_att + 1):
            try:
                resp = requests.get(source["url"], headers=headers, timeout=timeout)
                resp.raise_for_status()
                feed = feedparser.parse(resp.content)

                for entry in feed.entries[:max_it]:
                    raw_sum = (getattr(entry, "summary", "")
                               or getattr(entry, "description", "")
                               or (getattr(entry, "content", [{}])[0].get("value", "") if getattr(entry, "content", None) else ""))
                    articles.append(Article(
                        category=category,
                        source=source["name"],
                        title=_clean(getattr(entry, "title", "Sans titre")),
                        link=getattr(entry, "link", ""),
                        published=_parse_date(entry),
                        summary=_clean(raw_sum),
                        source_type="rss"
                    ))

                with self.lock:
                    self.stats[source["name"]]["success"] = len(articles)
                break

            except requests.exceptions.Timeout:
                with self.lock:
                    self.stats[source["name"]]["timeout"] += 1
                if attempt < max_att:
                    time.sleep(1.5)
                else:
                    with self.lock:
                        self.stats[source["name"]]["failed"] += 1
            except Exception:
                with self.lock:
                    self.stats[source["name"]]["failed"] += 1
                break

        return articles

    def _deduplicate(self, articles: List[Article]) -> List[Article]:
        seen, unique = set(), []
        for art in articles:
            if art.content_hash not in seen:
                seen.add(art.content_hash)
                unique.append(art)
        return unique

    def collect_all(self) -> List[Article]:
        all_articles = []
        threads = []

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                      console=self.console) as progress:
            for cat in self.cfg.get("categories", []):
                cat_name = cat["name"]
                task = progress.add_task(f"[green]{cat_name}[/green]", total=len(cat.get("feeds", [])))
                for source in cat.get("feeds", []):
                    def fetch_wrap(c=cat_name, s=source, t=task):
                        arts = self.fetch_feed(c, s)
                        with self.lock:
                            all_articles.extend(arts)
                        progress.advance(t)
                    th = threading.Thread(target=fetch_wrap, daemon=True)
                    th.start()
                    threads.append(th)
                for th in threads:
                    th.join()
                threads = []

        # Scrapers ciblés
        scraper = StratScraper(self.cfg, self.console)
        all_articles.extend(scraper.run_all())

        unique = self._deduplicate(all_articles)
        unique.sort(key=lambda a: a.strat_score, reverse=True)
        return unique


# ══════════════════════════════════════════════════════
# ANALYSEUR STRATINT
# ══════════════════════════════════════════════════════

class StratAnalyzer:
    def __init__(self, articles: List[Article], cfg: dict):
        self.articles = articles
        self.cfg      = cfg

    def top_actors(self, n=10) -> List[Tuple[str, int]]:
        c = Counter()
        for art in self.articles:
            for actor in art.actors:
                c[actor] += 1
        return c.most_common(n)

    def top_weapon_systems(self, n=8) -> List[Tuple[str, int]]:
        c = Counter()
        for art in self.articles:
            for ws in art.weapon_sys:
                c[ws] += 1
        return c.most_common(n)

    def theatre_breakdown(self) -> Dict[str, int]:
        c = Counter()
        for art in self.articles:
            for th in art.theatres:
                c[th] += 1
        return dict(c)

    def generate_stats(self) -> Dict:
        now = datetime.now(timezone.utc)
        stats = {
            "total":           len(self.articles),
            "by_category":     Counter(a.category  for a in self.articles),
            "by_severity":     Counter(a.severity   for a in self.articles),
            "by_date":         defaultdict(int),
            "nuclear_count":   sum(1 for a in self.articles if a.nuclear_related),
            "conflict_count":  sum(1 for a in self.articles if a.conflict_related),
            "aerospace_count": sum(1 for a in self.articles if a.aerospace_related),
            "weapons_count":   sum(1 for a in self.articles if a.weapons_related),
            "sanctions_count": sum(1 for a in self.articles if a.sanctions_related),
            "intel_count":     sum(1 for a in self.articles if a.intel_related),
            "top_actors":      self.top_actors(),
            "top_weapons":     self.top_weapon_systems(),
            "theatres":        self.theatre_breakdown(),
        }
        for a in self.articles:
            try:
                pub   = datetime.fromisoformat(a.published.replace('Z', '+00:00'))
                delta = (now - pub).days
                if delta == 0:   stats["by_date"]["24h"]  += 1
                elif delta <= 7: stats["by_date"]["7d"]   += 1
                elif delta <= 30:stats["by_date"]["30d"]  += 1
                else:            stats["by_date"][">30d"] += 1
            except Exception:
                pass
        return stats

    def generate_stratint_report(self) -> str:
        stats   = self.generate_stats()
        flash   = [a for a in self.articles if a.severity in ("FLASH", "URGENT")]

        report = f"""# STRATWATCH — RAPPORT STRATINT
Généré le : {datetime.now().strftime('%Y-%m-%d %H:%M UTC')}

## Tableau de Bord
| Indicateur            | Valeur |
|-----------------------|--------|
| Articles collectés    | {stats['total']} |
| Alertes FLASH/URGENT  | {stats['by_severity'].get('FLASH',0) + stats['by_severity'].get('URGENT',0)} |
| Signaux Nucléaires    | {stats['nuclear_count']} |
| Signaux Conflits      | {stats['conflict_count']} |
| Signaux Aerospace     | {stats['aerospace_count']} |
| Systèmes d'armes cités| {stats['weapons_count']} |
| Signaux Sanctions     | {stats['sanctions_count']} |

## Théâtres Actifs
"""
        for theatre, cnt in sorted(stats["theatres"].items(), key=lambda x: -x[1]):
            report += f"- **{theatre.upper()}** : {cnt} signaux\n"

        report += "\n## Acteurs les Plus Mentionnés\n"
        for actor, cnt in stats["top_actors"]:
            report += f"- `{actor}` — {cnt}×\n"

        report += "\n## Systèmes d'Armes en Évidence\n"
        for ws, cnt in stats["top_weapons"]:
            report += f"- `{ws}` — {cnt}×\n"

        report += "\n## Alertes Prioritaires (Score ≥ 80)\n"
        high = sorted([a for a in self.articles if a.strat_score >= 80],
                      key=lambda a: a.strat_score, reverse=True)[:20]
        for art in high:
            flags = []
            if art.nuclear_related:   flags.append("☢ NUCL")
            if art.conflict_related:  flags.append("⚔ CONF")
            if art.aerospace_related: flags.append("🚀 AERO")
            if art.intel_related:     flags.append("🔍 INTEL")
            theatres_str = ", ".join(art.theatres) if art.theatres else "—"
            report += (
                f"\n### [{art.strat_score}/100] [{art.severity}] {art.title}\n"
                f"- Source: {art.source} | Catégorie: {art.category}\n"
                f"- Théâtres: {theatres_str} | Flags: {' '.join(flags)}\n"
                f"- Acteurs: {', '.join(art.actors) if art.actors else 'N/A'}\n"
                f"- Systèmes: {', '.join(art.weapon_sys) if art.weapon_sys else 'N/A'}\n"
                f"- Lien: {art.link}\n"
            )

        return report


# ══════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════

def _export_path(cfg, fmt):
    return cfg.get("export", {}).get("paths", {}).get(fmt, f"stratwatch_export.{fmt}")

def export_json(articles: List[Article], cfg: dict) -> str:
    path = _export_path(cfg, "json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump([asdict(a) for a in articles], f, ensure_ascii=False, indent=2)
    return path

def export_csv(articles: List[Article], cfg: dict) -> str:
    path = _export_path(cfg, "csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        if articles:
            flat = []
            for a in articles:
                d = asdict(a)
                d['actors']     = "|".join(d.get('actors', []))
                d['weapon_sys'] = "|".join(d.get('weapon_sys', []))
                d['theatres']   = "|".join(d.get('theatres', []))
                d['tags']       = "|".join(d.get('tags', []))
                flat.append(d)
            writer = csv.DictWriter(f, fieldnames=flat[0].keys())
            writer.writeheader()
            writer.writerows(flat)
    return path

def export_html(articles: List[Article], cfg: dict, analyzer: StratAnalyzer) -> str:
    path     = _export_path(cfg, "html")
    stats    = analyzer.generate_stats()
    app_cfg  = cfg.get("app", {})
    title    = app_cfg.get("title", "StratWatch Intel")
    app_desc = app_cfg.get("description", "")

    cat_colors = {cat["name"]: cat.get("color", "#888") for cat in cfg.get("categories", [])}

    # ── Cartes ──
    cards_html = ""
    for art in articles:
        color  = cat_colors.get(art.category, "#555")
        pub    = art.published[:16].replace("T", " ")
        sev_cl = (art.severity or "info").lower()

        # Badges flags thématiques
        flag_badges = ""
        if art.nuclear_related:    flag_badges += '<span class="flag nuclear">☢ NUCL</span>'
        if art.conflict_related:   flag_badges += '<span class="flag conflict">⚔ CONF</span>'
        if art.aerospace_related:  flag_badges += '<span class="flag aerospace">🚀 AERO</span>'
        if art.weapons_related:    flag_badges += '<span class="flag weapons">🎯 ARMT</span>'
        if art.sanctions_related:  flag_badges += '<span class="flag sanctions">🔒 SANCT</span>'
        if art.intel_related:      flag_badges += '<span class="flag intel">🔍 INTEL</span>'

        # Acteurs
        actors_html = ""
        if art.actors:
            actor_spans = " ".join(f'<span class="actor-tag">{a}</span>' for a in art.actors[:5])
            actors_html = f'<div class="actors-row">{actor_spans}</div>'

        # Systèmes d'armes
        ws_html = ""
        if art.weapon_sys:
            ws_spans = " ".join(f'<span class="ws-tag">{w}</span>' for w in art.weapon_sys[:4])
            ws_html = f'<div class="ws-row">{ws_spans}</div>'

        # Théâtres
        th_html = ""
        if art.theatres:
            th_spans = " ".join(f'<span class="theatre-tag">{t}</span>' for t in art.theatres[:3])
            th_html = f'<div class="th-row">{th_spans}</div>'

        # Score bar
        rs       = art.strat_score
        rs_color = ("#ff0040" if rs >= 85 else "#ff6b00" if rs >= 70
                    else "#ffb700" if rs >= 50 else "#3fb950")

        cards_html += f"""
    <article class="card sev-{sev_cl}" data-cat="{art.category}" data-sev="{art.severity}" data-rs="{rs}">
      <div class="card-top">
        <span class="badge" style="background:{color}">{art.category}</span>
        <span class="sev-badge {sev_cl}">{art.severity}</span>
        <span class="src-type {art.source_type}">{art.source_type.upper()}</span>
      </div>
      <div class="score-bar">
        <div class="score-fill" style="width:{rs}%;background:{rs_color}"></div>
        <span class="score-lbl">{rs}/100</span>
      </div>
      <div class="source-name">{art.source}</div>
      <h3><a href="{art.link}" target="_blank" rel="noopener noreferrer">{art.title}</a></h3>
      <p class="summary">{art.summary}</p>
      {flag_badges}
      {actors_html}
      {ws_html}
      {th_html}
      <time>{pub}</time>
    </article>"""

    # ── Boutons filtres catégorie ──
    cat_btns = '<button class="fbtn active" data-cat="all">Tout <span class="cnt">{}</span></button>'.format(
        stats["total"]
    )
    for cat in cfg.get("categories", []):
        n   = cat["name"]
        c   = cat.get("color", "#888")
        cnt = stats["by_category"].get(n, 0)
        cat_btns += (
            f'<button class="fbtn" data-cat="{n}" style="--c:{c}">'
            f'{n} <span class="cnt">{cnt}</span></button>'
        )

    # ── Statistiques acteurs pour sidebar ──
    top_actors_html = ""
    for actor, cnt in stats["top_actors"][:8]:
        pct = int(cnt / max(stats["total"], 1) * 100)
        top_actors_html += f"""
        <div class="actor-row">
          <span class="actor-name">{actor}</span>
          <div class="actor-bar"><div class="actor-fill" style="width:{min(pct*3,100)}%"></div></div>
          <span class="actor-cnt">{cnt}</span>
        </div>"""

    top_theatres_html = ""
    for theatre, cnt in sorted(stats["theatres"].items(), key=lambda x: -x[1])[:6]:
        top_theatres_html += f'<div class="theatre-item"><span>{theatre.upper()}</span><span class="th-cnt">{cnt}</span></div>'

    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Inter:wght@300;400;600;700&display=swap" rel="stylesheet">
<style>
:root {{
  --bg:#060a06; --s1:#0a100a; --s2:#101810; --border:#1a2a1a;
  --text:#c8d8c0; --muted:#5a7a5a; --accent:#4ade80; --accent2:#22c55e;
  --flash:#ff0040; --urgent:#ff6b00; --important:#ffd700;
  --watch:#4ade80; --info:#64748b;
  --nuclear:#ff6b35; --conflict:#e05c2a; --aerospace:#7c5cbf;
  --weapons:#c0392b; --sanctions:#2980b9; --intel:#8e44ad;
}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--text);font-family:'Inter',sans-serif;min-height:100vh}}

/* ── Scanlines effect ── */
body::before{{
  content:''; position:fixed; inset:0; pointer-events:none; z-index:1000;
  background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,.03) 2px,rgba(0,0,0,.03) 4px);
}}

/* ── Header ── */
header{{
  background:linear-gradient(135deg,#010f01 0%,#020d02 40%,#050a0a 100%);
  padding:2rem 2.5rem; border-bottom:2px solid var(--accent2);
  position:relative; overflow:hidden;
}}
header::after{{
  content:''; position:absolute; inset:0; pointer-events:none;
  background:radial-gradient(ellipse at 20% 50%,rgba(74,222,128,.04) 0%,transparent 60%),
             radial-gradient(ellipse at 80% 50%,rgba(255,107,53,.03) 0%,transparent 60%);
}}
.header-inner{{position:relative; z-index:1; display:flex; align-items:center; gap:2rem; flex-wrap:wrap}}
.logo{{font-family:'JetBrains Mono',monospace; font-size:2.2rem; font-weight:700;
  background:linear-gradient(135deg,#4ade80,#22c55e,#ffd700);
  -webkit-background-clip:text; -webkit-text-fill-color:transparent}}
.header-meta{{flex:1}}
.header-meta p{{color:var(--muted); font-size:.85rem; margin-top:.3rem}}
.ts-block{{text-align:right}}
.ts{{font-family:'JetBrains Mono',monospace; font-size:.75rem; color:var(--accent); display:block}}
.ts-label{{font-size:.65rem; color:var(--muted); text-transform:uppercase; letter-spacing:.1em}}

/* ── Layout principal ── */
.main-layout{{display:grid; grid-template-columns:1fr 280px; gap:0; min-height:calc(100vh - 200px)}}
.content-area{{border-right:1px solid var(--border)}}
.sidebar{{background:var(--s1); padding:1.5rem; overflow-y:auto; position:sticky; top:0; height:100vh}}

/* ── Stats Banner ── */
.stats-banner{{
  display:flex; flex-wrap:wrap; gap:.75rem;
  padding:1.25rem 2.5rem; background:var(--s1); border-bottom:1px solid var(--border)
}}
.stat{{background:var(--s2); border:1px solid var(--border); border-radius:6px; padding:.6rem 1rem; min-width:110px}}
.stat .lbl{{font-size:.65rem; text-transform:uppercase; color:var(--muted); letter-spacing:.08em}}
.stat .val{{font-size:1.5rem; font-weight:700; font-family:'JetBrains Mono',monospace; margin-top:.15rem}}
.stat.flash .val{{color:var(--flash)}}
.stat.nuclear .val{{color:var(--nuclear)}}
.stat.conflict .val{{color:var(--conflict)}}
.stat.aerospace .val{{color:var(--aerospace)}}
.stat.intel .val{{color:var(--intel)}}

/* ── Nav ── */
nav{{
  padding:.75rem 2.5rem; background:var(--s1); border-bottom:1px solid var(--border);
  position:sticky; top:0; z-index:100; display:flex; flex-wrap:wrap; gap:.4rem; align-items:center
}}
.search-box{{
  background:var(--s2); border:1px solid var(--border); color:var(--text);
  padding:.35rem .75rem; border-radius:5px; font-size:.8rem; width:180px; font-family:inherit
}}
.search-box:focus{{outline:none; border-color:var(--accent)}}
.fbtn{{
  background:transparent; border:1px solid var(--border); color:var(--muted);
  padding:.3rem .7rem; border-radius:5px; cursor:pointer; font-size:.75rem;
  font-family:inherit; transition:all .2s; white-space:nowrap
}}
.fbtn:hover, .fbtn.active{{background:var(--c,var(--accent2)); border-color:var(--c,var(--accent2)); color:#000; font-weight:600}}
.cnt{{opacity:.65}}

/* ── Filtres sévérité ── */
.sev-filters{{
  padding:.6rem 2.5rem; background:var(--bg); border-bottom:1px solid var(--border);
  display:flex; gap:.4rem; align-items:center
}}
.sev-filters span{{font-size:.7rem; color:var(--muted); margin-right:.4rem}}
.sfbtn{{
  background:transparent; border:1px solid; padding:.2rem .55rem; border-radius:3px;
  cursor:pointer; font-size:.65rem; font-weight:700; text-transform:uppercase; font-family:'JetBrains Mono',monospace
}}
.sfbtn.flash{{border-color:var(--flash);color:var(--flash)}}
.sfbtn.urgent{{border-color:var(--urgent);color:var(--urgent)}}
.sfbtn.important{{border-color:var(--important);color:var(--important)}}
.sfbtn.watch{{border-color:var(--watch);color:var(--watch)}}
.sfbtn.info{{border-color:var(--info);color:var(--info)}}
.sfbtn.all{{border-color:var(--muted);color:var(--muted)}}
.sfbtn.active{{color:#000!important; background:currentColor!important}}

/* ── Sort bar ── */
.sort-bar{{
  padding:.5rem 2.5rem; display:flex; gap:.5rem; align-items:center;
  background:var(--bg); font-size:.75rem; color:var(--muted)
}}
.sort-bar button{{
  background:transparent; border:1px solid var(--border); color:var(--muted);
  padding:.2rem .5rem; border-radius:3px; cursor:pointer; font-size:.7rem; font-family:inherit
}}
.sort-bar button.active{{border-color:var(--accent); color:var(--accent)}}
#counter{{margin-left:auto; font-family:'JetBrains Mono',monospace; font-size:.75rem}}

/* ── Grid ── */
.grid{{display:grid; grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); gap:1rem; padding:1.25rem 2rem}}

/* ── Card ── */
.card{{
  background:var(--s1); border:1px solid var(--border); border-radius:8px;
  padding:1.1rem; transition:all .2s; position:relative; overflow:hidden
}}
.card::before{{content:''; position:absolute; left:0; top:0; bottom:0; width:3px}}
.card.sev-flash::before{{background:var(--flash); box-shadow:0 0 8px var(--flash)}}
.card.sev-urgent::before{{background:var(--urgent)}}
.card.sev-important::before{{background:var(--important)}}
.card.sev-watch::before{{background:var(--watch)}}
.card.sev-info::before{{background:var(--info)}}
.card:hover{{border-color:var(--accent2); transform:translateY(-1px); box-shadow:0 4px 16px rgba(74,222,128,.08)}}
.card.hidden{{display:none}}

.card-top{{display:flex; align-items:center; gap:.4rem; flex-wrap:wrap; margin-bottom:.6rem}}
.badge{{font-size:.6rem; padding:.15rem .45rem; border-radius:3px; font-weight:600; color:#fff}}
.sev-badge{{font-size:.6rem; font-weight:700; padding:.15rem .4rem; border-radius:3px;
  text-transform:uppercase; margin-left:auto; font-family:'JetBrains Mono',monospace}}
.sev-badge.flash{{background:#ff004020;color:var(--flash);border:1px solid var(--flash)}}
.sev-badge.urgent{{background:#ff6b0020;color:var(--urgent);border:1px solid var(--urgent)}}
.sev-badge.important{{background:#ffd70020;color:var(--important);border:1px solid var(--important)}}
.sev-badge.watch{{background:#4ade8020;color:var(--watch);border:1px solid var(--watch)}}
.sev-badge.info{{background:#64748b20;color:var(--info);border:1px solid var(--info)}}
.src-type{{font-size:.55rem; padding:.1rem .35rem; border-radius:2px; font-family:'JetBrains Mono',monospace}}
.src-type.rss{{background:#0a1a0a; color:#4ade80; border:1px solid #1a3a1a}}
.src-type.scrape{{background:#0a0a1a; color:#60a5fa; border:1px solid #1a1a3a}}
.src-type.api{{background:#1a0a1a; color:#c084fc; border:1px solid #2a1a2a}}

.score-bar{{background:var(--border); height:3px; border-radius:2px; margin:.4rem 0; position:relative}}
.score-fill{{height:100%; border-radius:2px}}
.score-lbl{{position:absolute; right:0; top:-1.1rem; font-size:.6rem;
  font-family:'JetBrains Mono',monospace; color:var(--muted)}}

.source-name{{font-size:.7rem; color:var(--accent); margin-bottom:.35rem; font-family:'JetBrains Mono',monospace}}
.card h3{{font-size:.85rem; font-weight:600; line-height:1.4; margin-bottom:.4rem}}
.card h3 a{{color:var(--text); text-decoration:none}}
.card h3 a:hover{{color:var(--accent)}}
.summary{{font-size:.75rem; color:var(--muted); line-height:1.5; margin-bottom:.6rem}}

/* Flags */
.flag{{display:inline-block; font-size:.58rem; font-weight:700; padding:.12rem .35rem;
  border-radius:2px; margin:.1rem; font-family:'JetBrains Mono',monospace}}
.flag.nuclear{{background:#ff6b3520; color:var(--nuclear); border:1px solid var(--nuclear)}}
.flag.conflict{{background:#e05c2a20; color:var(--conflict); border:1px solid var(--conflict)}}
.flag.aerospace{{background:#7c5cbf20; color:var(--aerospace); border:1px solid var(--aerospace)}}
.flag.weapons{{background:#c0392b20; color:var(--weapons); border:1px solid var(--weapons)}}
.flag.sanctions{{background:#2980b920; color:var(--sanctions); border:1px solid var(--sanctions)}}
.flag.intel{{background:#8e44ad20; color:var(--intel); border:1px solid var(--intel)}}

.actors-row, .ws-row, .th-row{{display:flex; flex-wrap:wrap; gap:.2rem; margin:.3rem 0}}
.actor-tag{{font-size:.6rem; font-family:'JetBrains Mono',monospace; background:#4ade8015;
  color:var(--accent2); border:1px solid #4ade8040; padding:.08rem .3rem; border-radius:2px}}
.ws-tag{{font-size:.6rem; font-family:'JetBrains Mono',monospace; background:#e05c2a15;
  color:var(--conflict); border:1px solid #e05c2a40; padding:.08rem .3rem; border-radius:2px}}
.theatre-tag{{font-size:.58rem; font-family:'JetBrains Mono',monospace; background:#7c5cbf15;
  color:var(--aerospace); border:1px solid #7c5cbf40; padding:.06rem .28rem; border-radius:2px;
  text-transform:uppercase}}
time{{display:block; font-size:.65rem; color:var(--muted); margin-top:.4rem;
  font-family:'JetBrains Mono',monospace}}

/* ── Sidebar ── */
.sidebar h3{{font-size:.75rem; text-transform:uppercase; letter-spacing:.1em;
  color:var(--accent); margin-bottom:1rem; padding-bottom:.4rem; border-bottom:1px solid var(--border);
  font-family:'JetBrains Mono',monospace}}
.sidebar h4{{font-size:.7rem; text-transform:uppercase; letter-spacing:.08em;
  color:var(--muted); margin:1.5rem 0 .6rem; font-family:'JetBrains Mono',monospace}}
.actor-row{{display:flex; align-items:center; gap:.5rem; margin-bottom:.4rem}}
.actor-name{{font-size:.7rem; color:var(--text); min-width:80px; font-family:'JetBrains Mono',monospace}}
.actor-bar{{flex:1; background:var(--border); height:4px; border-radius:2px; overflow:hidden}}
.actor-fill{{height:100%; background:var(--accent2); border-radius:2px}}
.actor-cnt{{font-size:.65rem; color:var(--muted); font-family:'JetBrains Mono',monospace; min-width:20px; text-align:right}}
.theatre-item{{display:flex; justify-content:space-between; align-items:center;
  padding:.35rem .5rem; background:var(--s2); border-radius:4px; margin-bottom:.3rem}}
.theatre-item span{{font-size:.7rem; font-family:'JetBrains Mono',monospace}}
.th-cnt{{color:var(--accent); font-weight:700}}

/* ── Sev breakdown sidebar ── */
.sev-breakdown{{display:flex; flex-direction:column; gap:.3rem}}
.sev-row{{display:flex; justify-content:space-between; padding:.3rem .5rem;
  border-radius:3px; font-size:.7rem; font-family:'JetBrains Mono',monospace}}
.sev-row.flash{{background:#ff004012; color:var(--flash)}}
.sev-row.urgent{{background:#ff6b0012; color:var(--urgent)}}
.sev-row.important{{background:#ffd70012; color:var(--important)}}
.sev-row.watch{{background:#4ade8012; color:var(--watch)}}
.sev-row.info{{background:#64748b12; color:var(--info)}}

footer{{text-align:center; padding:1.5rem; color:var(--muted); font-size:.75rem;
  border-top:1px solid var(--border); font-family:'JetBrains Mono',monospace}}
</style>
</head>
<body>

<header>
  <div class="header-inner">
    <div>
      <div class="logo">⚡ {title}</div>
      <p>{app_desc}</p>
    </div>
    <div class="ts-block" style="margin-left:auto">
      <span class="ts-label">Dernière mise à jour</span>
      <span class="ts">{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</span>
      <span class="ts" style="color:var(--muted)">{stats['total']} signaux collectés</span>
    </div>
  </div>
</header>

<div class="stats-banner">
  <div class="stat flash"><div class="lbl">FLASH/URGENT</div>
    <div class="val">{stats['by_severity'].get('FLASH',0) + stats['by_severity'].get('URGENT',0)}</div></div>
  <div class="stat nuclear"><div class="lbl">☢ Nucléaire</div><div class="val">{stats['nuclear_count']}</div></div>
  <div class="stat conflict"><div class="lbl">⚔ Conflits</div><div class="val">{stats['conflict_count']}</div></div>
  <div class="stat aerospace"><div class="lbl">🚀 Aerospace</div><div class="val">{stats['aerospace_count']}</div></div>
  <div class="stat intel"><div class="lbl">🔍 Intel</div><div class="val">{stats['intel_count']}</div></div>
  <div class="stat"><div class="lbl">24h</div><div class="val">{stats['by_date'].get('24h',0)}</div></div>
  <div class="stat"><div class="lbl">7 jours</div><div class="val">{stats['by_date'].get('7d',0)}</div></div>
  <div class="stat"><div class="lbl">Total</div><div class="val">{stats['total']}</div></div>
</div>

<nav>
  <input class="search-box" type="text" id="search" placeholder="🔍 Rechercher...">
  {cat_btns}
</nav>

<div class="sev-filters">
  <span>Niveau:</span>
  <button class="sfbtn all active" data-sev="all">TOUT</button>
  <button class="sfbtn flash" data-sev="FLASH">FLASH</button>
  <button class="sfbtn urgent" data-sev="URGENT">URGENT</button>
  <button class="sfbtn important" data-sev="IMPORTANT">IMPORTANT</button>
  <button class="sfbtn watch" data-sev="WATCH">WATCH</button>
  <button class="sfbtn info" data-sev="INFO">INFO</button>
</div>

<div class="sort-bar">
  <button class="active" id="sort-strat">↓ Score STRATINT</button>
  <button id="sort-date">↓ Date</button>
  <span id="counter"></span>
</div>

<div class="main-layout">
  <div class="content-area">
    <main class="grid" id="grid">
{cards_html}
    </main>
  </div>

  <aside class="sidebar">
    <h3>📊 Tableau de Bord</h3>

    <h4>Niveaux d'Alerte</h4>
    <div class="sev-breakdown">
      <div class="sev-row flash"><span>FLASH</span><span>{stats['by_severity'].get('FLASH',0)}</span></div>
      <div class="sev-row urgent"><span>URGENT</span><span>{stats['by_severity'].get('URGENT',0)}</span></div>
      <div class="sev-row important"><span>IMPORTANT</span><span>{stats['by_severity'].get('IMPORTANT',0)}</span></div>
      <div class="sev-row watch"><span>WATCH</span><span>{stats['by_severity'].get('WATCH',0)}</span></div>
      <div class="sev-row info"><span>INFO</span><span>{stats['by_severity'].get('INFO',0)}</span></div>
    </div>

    <h4>Théâtres Actifs</h4>
    {top_theatres_html}

    <h4>Acteurs Mentionnés</h4>
    {top_actors_html}
  </aside>
</div>

<footer>StratWatch Intel — fork de Wonitor3a/LeakHunter · Veille Stratégique · {datetime.now().year}</footer>

<script>
(function() {{
  const cards   = Array.from(document.querySelectorAll('.card'));
  const grid    = document.getElementById('grid');
  const counter = document.getElementById('counter');
  let activeCat = 'all', activeSev = 'all', searchQ = '', sortMode = 'strat';

  function applyFilters() {{
    let visible = 0;
    cards.forEach(c => {{
      const catOk  = activeCat === 'all' || c.dataset.cat === activeCat;
      const sevOk  = activeSev === 'all' || c.dataset.sev === activeSev;
      const txt    = ((c.querySelector('h3')?.textContent || '') +
                      (c.querySelector('.summary')?.textContent || '')).toLowerCase();
      const srchOk = !searchQ || txt.includes(searchQ);
      const show   = catOk && sevOk && srchOk;
      c.classList.toggle('hidden', !show);
      if (show) visible++;
    }});
    counter.textContent = visible + ' signaux';
  }}

  function sortCards() {{
    const sorted = cards.slice().sort((a, b) =>
      sortMode === 'strat'
        ? parseInt(b.dataset.rs) - parseInt(a.dataset.rs)
        : (b.dataset.pub || '').localeCompare(a.dataset.pub || '')
    );
    sorted.forEach(c => grid.appendChild(c));
  }}

  document.querySelectorAll('.fbtn').forEach(btn => {{
    btn.addEventListener('click', () => {{
      document.querySelectorAll('.fbtn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeCat = btn.dataset.cat;
      applyFilters();
    }});
  }});

  document.querySelectorAll('.sfbtn').forEach(btn => {{
    btn.addEventListener('click', () => {{
      document.querySelectorAll('.sfbtn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeSev = btn.dataset.sev;
      applyFilters();
    }});
  }});

  document.getElementById('search').addEventListener('input', e => {{
    searchQ = e.target.value.toLowerCase().trim();
    applyFilters();
  }});

  document.getElementById('sort-strat').addEventListener('click', function() {{
    sortMode = 'strat';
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


# ══════════════════════════════════════════════════════
# AFFICHAGE TERMINAL
# ══════════════════════════════════════════════════════

def print_summary(articles: List[Article], cfg: dict, console: Console, analyzer: StratAnalyzer):
    stats = analyzer.generate_stats()

    table = Table(title="⚡ StratWatch — Tableau de Bord STRATINT", box=box.ROUNDED, header_style="bold green")
    table.add_column("Catégorie",    style="bold", width=30)
    table.add_column("Signaux",      justify="right")
    table.add_column("FLASH/URG",    justify="right", style="red")
    table.add_column("☢ Nucl",       justify="right", style="yellow")
    table.add_column("⚔ Conf",       justify="right", style="magenta")
    table.add_column("🚀 Aero",      justify="right", style="cyan")

    cat_colors = {cat["name"]: cat.get("color","#fff") for cat in cfg.get("categories", [])}
    for cat in cfg.get("categories", []):
        n      = cat["name"]
        subset = [a for a in articles if a.category == n]
        col    = cat.get("color","#fff")
        flash  = sum(1 for a in subset if a.severity in ("FLASH","URGENT"))
        table.add_row(
            f"[{col}]{n}[/{col}]",
            str(len(subset)),
            f"[bold red]{flash}[/bold red]" if flash else "0",
            str(sum(1 for a in subset if a.nuclear_related)),
            str(sum(1 for a in subset if a.conflict_related)),
            str(sum(1 for a in subset if a.aerospace_related)),
        )
    table.add_section()
    table.add_row(
        "[bold]TOTAL[/bold]",
        f"[bold]{stats['total']}[/bold]",
        f"[bold red]{stats['by_severity'].get('FLASH',0)+stats['by_severity'].get('URGENT',0)}[/bold red]",
        f"[bold yellow]{stats['nuclear_count']}[/bold yellow]",
        f"[bold magenta]{stats['conflict_count']}[/bold magenta]",
        f"[bold cyan]{stats['aerospace_count']}[/bold cyan]",
    )
    console.print(); console.print(table)

    # Alertes Flash/Urgent
    top = sorted([a for a in articles if a.strat_score >= 75],
                 key=lambda a: a.strat_score, reverse=True)[:6]
    if top:
        lines = []
        for a in top:
            flags = []
            if a.nuclear_related:   flags.append("[yellow]☢NUCL[/yellow]")
            if a.conflict_related:  flags.append("[magenta]⚔CONF[/magenta]")
            if a.aerospace_related: flags.append("[cyan]🚀AERO[/cyan]")
            if a.intel_related:     flags.append("[blue]🔍INTEL[/blue]")
            actors_str = ", ".join(a.actors[:3]) if a.actors else ""
            lines.append(
                f"[bold {'red' if a.severity in ('FLASH','URGENT') else 'yellow'}]"
                f"[{a.strat_score}/100][/{' bold red' if a.severity in ('FLASH','URGENT') else ' bold yellow'}] "
                f"[{a.severity}] {a.title}\n"
                f"   [dim]{a.source}[/dim]  {' '.join(flags)}"
                + (f"  [dim]{actors_str}[/dim]" if actors_str else "")
            )
        console.print()
        console.print(Panel("\n".join(lines), title="🚨 Top Signaux Stratégiques", border_style="green"))

    # Théâtres
    theatres = stats["theatres"]
    if theatres:
        console.print()
        th_table = Table(title="Théâtres Géographiques", box=box.SIMPLE, header_style="bold cyan")
        th_table.add_column("Théâtre", style="cyan")
        th_table.add_column("Signaux", justify="right")
        for th, cnt in sorted(theatres.items(), key=lambda x: -x[1]):
            th_table.add_row(th.upper(), str(cnt))
        console.print(th_table)


# ══════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════

DEFAULT_CONFIG = Path(__file__).parent / "stratwatch_config.json"

def main():
    parser = argparse.ArgumentParser(
        description="StratWatch Intel — Veille Défense · Nucléaire · Aerospace · Géopolitique",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples:
  python StratWatch.py --export html --max 20
  python StratWatch.py --flash-only
  python StratWatch.py --since 24h --export json
  python StratWatch.py --theatre ukraine
  python StratWatch.py --dashboard --port 8082
        """
    )
    parser.add_argument("--config",      type=Path,  default=DEFAULT_CONFIG)
    parser.add_argument("--export",      choices=["json","csv","html","all"], default=None)
    parser.add_argument("--max",         type=int,   default=None)
    parser.add_argument("--flash-only",  action="store_true",
                        help="Affiche uniquement les alertes FLASH et URGENT")
    parser.add_argument("--since",       type=str,   default=None,
                        help="Filtre temporel : 24h, 7d, 30d")
    parser.add_argument("--theatre",     type=str,   default=None,
                        help="Filtre par théâtre : ukraine, moyen-orient, asie-pacifique, afrique, nucleaire")
    parser.add_argument("--dashboard",   action="store_true")
    parser.add_argument("--port",        type=int,   default=8082)
    args = parser.parse_args()

    console = Console()
    cfg = load_config(args.config, console)

    if args.max:
        cfg.setdefault("collection", {})["max_items_per_feed"] = args.max

    export_format = args.export or cfg.get("export", {}).get("default_format", "html")

    # Pré-calcul des variables pour le Panel (évite le bug {{}} dans f-string)
    app_cfg     = cfg.get("app", {})
    app_title   = app_cfg.get("title", "StratWatch Intel")
    app_desc    = app_cfg.get("description", "")
    scraping_on = "✓ activé" if cfg.get("collection", {}).get("scraping_enabled") else "✗ désactivé"
    bs4_status  = "✓" if BS4_AVAILABLE else "✗ pip install beautifulsoup4 lxml"

    console.print()
    console.print(Panel.fit(
        f"[bold green]⚡ {app_title}[/bold green]\n"
        f"[dim]{app_desc}[/dim]\n"
        f"[green]Scraping: {scraping_on}[/green]  "
        f"[yellow]BeautifulSoup4: {bs4_status}[/yellow]",
        border_style="green"
    ))

    # Collecte
    collector = FeedCollector(cfg, console)
    articles  = collector.collect_all()

    # Filtre temporel
    if args.since:
        delta_map = {"24h": 1, "7d": 7, "30d": 30}
        days = delta_map.get(args.since, 0)
        if days:
            cutoff  = datetime.now(timezone.utc) - timedelta(days=days)
            before  = len(articles)
            articles = [a for a in articles if
                        datetime.fromisoformat(a.published.replace('Z','+00:00')) >= cutoff]
            console.print(f"[dim]Filtre --since {args.since} : {before} → {len(articles)} signaux[/dim]")

    # Filtre théâtre
    if args.theatre:
        before   = len(articles)
        articles = [a for a in articles if args.theatre.lower() in a.theatres]
        console.print(f"[dim]Filtre --theatre {args.theatre} : {before} → {len(articles)} signaux[/dim]")

    # Filtre flash-only
    if args.flash_only:
        articles = [a for a in articles if a.severity in ("FLASH","URGENT")]
        console.print(f"[dim]Mode --flash-only : {len(articles)} signaux[/dim]")

    # Analyse
    analyzer = StratAnalyzer(articles, cfg)
    print_summary(articles, cfg, console, analyzer)

    # Exports
    if export_format in ("json","all"):
        p = export_json(articles, cfg)
        console.print(f"[green]✓ JSON → {p}[/green]")

    if export_format in ("csv","all"):
        p = export_csv(articles, cfg)
        console.print(f"[green]✓ CSV  → {p}[/green]")

    if export_format in ("html","all"):
        p = export_html(articles, cfg, analyzer)
        console.print(f"[green]✓ HTML → {p}[/green]")

        if args.dashboard:
            import http.server, socketserver, webbrowser
            class H(http.server.SimpleHTTPRequestHandler):
                def __init__(self, *a, **kw):
                    super().__init__(*a, directory=str(Path(p).parent), **kw)
                def log_message(self, *a): pass
            console.print(f"\n[bold green]🌐 http://localhost:{args.port}/[/bold green]  [dim]Ctrl+C pour arrêter[/dim]")
            try:
                with socketserver.TCPServer(("", args.port), H) as httpd:
                    webbrowser.open(f"http://localhost:{args.port}/{Path(p).name}")
                    httpd.serve_forever()
            except KeyboardInterrupt:
                console.print("\n[yellow]Serveur arrêté.[/yellow]")

    # Rapport STRATINT si alertes hautes
    high_count = len([a for a in articles if a.severity in ("FLASH","URGENT")])
    if high_count > 0:
        rp = "stratwatch_report.md"
        with open(rp, "w", encoding="utf-8") as f:
            f.write(analyzer.generate_stratint_report())
        console.print(f"[bold green]📋 Rapport STRATINT → {rp} ({high_count} alertes FLASH/URGENT)[/bold green]")

    console.print()
    console.print(Panel(
        f"[bold green]Collecte terminée — {len(articles)} signaux · "
        f"{len([a for a in articles if a.severity in ('FLASH','URGENT')])} FLASH/URGENT[/bold green]",
        border_style="green"
    ))

if __name__ == "__main__":
    main()
