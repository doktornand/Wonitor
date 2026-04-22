"""
wonitor.py
Collecteur de flux RSS multi-thématiques avec visualisation avancée et threat intelligence.

Dépendances : pip install feedparser requests rich wordcloud pandas plotly
Usage       : python wonitor.py [--export json|csv|html|all] [--max N] [--config fichier.json] [--dashboard]
"""

import re
import json
import csv
import argparse
import feedparser
import requests
from datetime import datetime, timezone, timedelta
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import Optional, Dict, List
from urllib.parse import urlparse
from collections import Counter, defaultdict
import threading
import time

from rich.console import Console
from rich.table import Table
from rich.progress import track, Progress, SpinnerColumn, TextColumn
from rich import box
from rich.panel import Panel
from rich.layout import Layout
from rich.syntax import Syntax
from rich.tree import Tree

# ──────────────────────────────────────────────
# CONFIGURATION & VALIDATION
# ──────────────────────────────────────────────

DEFAULT_CONFIG_PATH = Path(__file__).parent / "wonitor_config.json"

def _is_valid_url(url: str) -> bool:
    try:
        result = urlparse(url)
        return result.scheme in ("http", "https") and bool(result.netloc)
    except Exception:
        return False

def load_config(path: Path, console: Console) -> dict:
    """Charge et valide le fichier de configuration JSON."""
    if not path.exists():
        console.print(f"[bold red]✗ Fichier de configuration introuvable : {path}[/bold red]")
        raise SystemExit(1)

    with open(path, encoding="utf-8") as f:
        try:
            cfg = json.load(f)
        except json.JSONDecodeError as e:
            console.print(f"[bold red]✗ JSON invalide dans {path} : {e}[/bold red]")
            raise SystemExit(1)

    # Validation enrichie
    errors = []
    warnings = []

    for i, cat in enumerate(cfg.get("categories", [])):
        if not cat.get("name"):
            errors.append(f"  Catégorie #{i} : champ 'name' manquant")
        cat_color = cat.get("color", "")
        if cat_color and not re.match(r'^#[0-9A-Fa-f]{6}$', cat_color):
            warnings.append(f"  [{cat.get('name','?')}] Couleur invalide : {cat_color}")

        for j, feed in enumerate(cat.get("feeds", [])):
            if not feed.get("name"):
                errors.append(f"  [{cat.get('name','?')}] flux #{j} : champ 'name' manquant")
            url = feed.get("url", "")
            if not _is_valid_url(url):
                errors.append(f"  [{cat.get('name','?')}] {feed.get('name','?')} : URL invalide → {url!r}")

    if errors:
        console.print("[bold red]✗ Erreurs de configuration :[/bold red]")
        for err in errors:
            console.print(f"[red]{err}[/red]")
        raise SystemExit(1)

    if warnings:
        console.print("[bold yellow]⚠ Avertissements :[/bold yellow]")
        for warn in warnings:
            console.print(f"[yellow]{warn}[/yellow]")

    return cfg

# ──────────────────────────────────────────────
# MODÈLE DE DONNÉES & THREAT INTELLIGENCE
# ──────────────────────────────────────────────

@dataclass
class Article:
    category: str
    source: str
    title: str
    link: str
    published: str
    summary: str
    severity: Optional[str] = None  # Pour CVEs et alertes
    tags: List[str] = None
    iocs: List[str] = None  # Indicators of Compromise

    def __post_init__(self):
        if self.tags is None:
            self.tags = []
        if self.iocs is None:
            self.iocs = []
        # Détection automatique de sévérité
        self._detect_severity()

    def _detect_severity(self):
        """Détecte la sévérité basée sur le contenu."""
        text = f"{self.title} {self.summary}".upper()
        if any(x in text for x in ['CRITICAL', 'CRITIQUE', 'CVE-202', 'RCE', '0DAY', 'ZERO-DAY']):
            self.severity = "CRITICAL"
        elif any(x in text for x in ['HIGH', 'HAUTE', 'IMPORTANT', 'URGENT']):
            self.severity = "HIGH"
        elif any(x in text for x in ['MEDIUM', 'MOYENNE', 'MODERATE']):
            self.severity = "MEDIUM"
        else:
            self.severity = "LOW"

def _parse_date(entry) -> str:
    """Normalise la date en ISO 8601 avec gestion des fuseaux horaires."""
    for attr in ("published_parsed", "updated_parsed", "created_parsed"):
        t = getattr(entry, attr, None)
        if t:
            try:
                dt = datetime(*t[:6], tzinfo=timezone.utc)
                return dt.isoformat()
            except Exception:
                pass
    return datetime.now(tz=timezone.utc).isoformat()

def _clean(text: Optional[str], max_len: int = 400) -> str:
    if not text:
        return ""
    # Suppression des balises HTML
    clean = re.sub(r"<[^>]+>", "", text)
    # Suppression des espaces multiples
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean[:max_len]

def _extract_iocs(text: str) -> List[str]:
    """Extraction basique d'IOCs (IPs, hashes, domains)."""
    iocs = []
    # IPs
    ips = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', text)
    iocs.extend(ips)
    # MD5/SHA1/SHA256
    hashes = re.findall(r'\b[a-fA-F0-9]{32,64}\b', text)
    iocs.extend(hashes)
    return list(set(iocs))

# ──────────────────────────────────────────────
# COLLECTE PARALLÈLE
# ──────────────────────────────────────────────

class FeedCollector:
    def __init__(self, cfg: dict, console: Console):
        self.cfg = cfg
        self.console = console
        self.articles: List[Article] = []
        self.lock = threading.Lock()
        self.stats = defaultdict(lambda: {"success": 0, "failed": 0, "timeout": 0})

    def fetch_feed(self, category: str, source: dict) -> List[Article]:
        """Récupère les articles d'un flux RSS avec retry configurable."""
        collection_cfg = self.cfg.get("collection", {})
        max_items = collection_cfg.get("max_items_per_feed", 10)
        timeout = collection_cfg.get("request_timeout_seconds", 10)
        retry = collection_cfg.get("retry_on_timeout", False)
        max_attempts = collection_cfg.get("retry_max_attempts", 2) if retry else 1
        headers = {
            "User-Agent": self.cfg.get("app", {}).get("user_agent", "Mozilla/5.0"),
            "Accept": "application/rss+xml, application/xml, text/xml, */*"
        }

        articles = []
        source_name = source["name"]

        for attempt in range(1, max_attempts + 1):
            try:
                resp = requests.get(source["url"], headers=headers, timeout=timeout)
                resp.raise_for_status()
                feed = feedparser.parse(resp.content)

                for entry in feed.entries[:max_items]:
                    summary = getattr(entry, "summary", "") or getattr(entry, "description", "")
                    article = Article(
                        category=category,
                        source=source_name,
                        title=_clean(getattr(entry, "title", "Sans titre")),
                        link=getattr(entry, "link", ""),
                        published=_parse_date(entry),
                        summary=_clean(summary),
                        tags=getattr(entry, "tags", []),
                        iocs=_extract_iocs(summary)
                    )
                    articles.append(article)

                with self.lock:
                    self.stats[source_name]["success"] = len(articles)
                break

            except requests.exceptions.Timeout:
                with self.lock:
                    self.stats[source_name]["timeout"] += 1
                if attempt < max_attempts:
                    time.sleep(1)
                else:
                    with self.lock:
                        self.stats[source_name]["failed"] += 1
            except Exception as e:
                with self.lock:
                    self.stats[source_name]["failed"] += 1
                break

        return articles

    def collect_all(self) -> List[Article]:
        """Collecte parallélisée de tous les flux."""
        all_articles = []
        threads = []

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console
        ) as progress:

            for cat in self.cfg.get("categories", []):
                cat_name = cat["name"]
                sources = cat.get("feeds", [])

                task = progress.add_task(f"[cyan]Collecte {cat_name}...", total=len(sources))

                for source in sources:
                    def fetch_wrapper(c=cat_name, s=source, t=task):
                        arts = self.fetch_feed(c, s)
                        with self.lock:
                            all_articles.extend(arts)
                        progress.advance(t)

                    thread = threading.Thread(target=fetch_wrapper)
                    thread.start()
                    threads.append(thread)

                # Attendre la fin de cette catégorie avant de passer à la suivante
                for t in threads:
                    t.join()
                threads = []

        # Tri par date décroissante
        all_articles.sort(key=lambda a: a.published, reverse=True)
        return all_articles

# ──────────────────────────────────────────────
# ANALYSE & STATISTIQUES
# ──────────────────────────────────────────────

class IntelligenceAnalyzer:
    def __init__(self, articles: List[Article], cfg: dict):
        self.articles = articles
        self.cfg = cfg

    def generate_stats(self) -> Dict:
        """Génère des statistiques complètes."""
        stats = {
            "total": len(self.articles),
            "by_category": Counter(a.category for a in self.articles),
            "by_source": Counter(a.source for a in self.articles),
            "by_severity": Counter(a.severity for a in self.articles),
            "by_date": defaultdict(int),
            "iocs_found": sum(len(a.iocs) for a in self.articles),
            "critical_articles": [a for a in self.articles if a.severity == "CRITICAL"]
        }

        # Distribution temporelle (24h, 7j, 30j)
        now = datetime.now(timezone.utc)
        for a in self.articles:
            try:
                pub = datetime.fromisoformat(a.published.replace('Z', '+00:00'))
                delta = now - pub
                if delta.days == 0:
                    stats["by_date"]["24h"] += 1
                elif delta.days <= 7:
                    stats["by_date"]["7d"] += 1
                elif delta.days <= 30:
                    stats["by_date"]["30d"] += 1
            except:
                pass

        return stats

    def generate_threat_report(self) -> str:
        """Génère un rapport de menace basique."""
        critical = [a for a in self.articles if a.severity == "CRITICAL"]
        report = f"""
# RAPPORT DE MENACE - {datetime.now().strftime('%Y-%m-%d %H:%M')}
## Résumé Exécutif
- Articles collectés: {len(self.articles)}
- Menaces critiques: {len(critical)}
- IOCs détectés: {sum(len(a.iocs) for a in self.articles)}

## Alertes Prioritaires
"""
        for art in critical[:10]:
            report += f"- [{art.category}] {art.title} ({art.source})\n"

        return report

# ──────────────────────────────────────────────
# EXPORTS AVANCÉS
# ──────────────────────────────────────────────

def _export_path(cfg: dict, fmt: str) -> str:
    return cfg.get("export", {}).get("paths", {}).get(fmt, f"news_export.{fmt}")

def export_json(articles: List[Article], cfg: dict) -> str:
    path = _export_path(cfg, "json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump([asdict(a) for a in articles], f, ensure_ascii=False, indent=2)
    return path

def export_csv(articles: List[Article], cfg: dict) -> str:
    path = _export_path(cfg, "csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        if articles:
            writer = csv.DictWriter(f, fieldnames=asdict(articles[0]).keys())
            writer.writeheader()
            writer.writerows([asdict(a) for a in articles])
    return path

def export_html(articles: List[Article], cfg: dict, analyzer: IntelligenceAnalyzer = None) -> str:
    """Génère un dashboard HTML interactif avec visualisations."""
    path = _export_path(cfg, "html")
    app_cfg = cfg.get("app", {})
    title = app_cfg.get("title", "Intelligence Watch")

    # Récupération des stats si disponible
    stats = analyzer.generate_stats() if analyzer else {}

    categories = [cat["name"] for cat in cfg.get("categories", [])]
    cat_colors = {cat["name"]: cat.get("color", "#888888") for cat in cfg.get("categories", [])}

    # Données pour les graphiques
    severity_data = stats.get("by_severity", {})
    category_data = stats.get("by_category", {})

    # Articles critiques en évidence
    critical_articles = [a for a in articles if a.severity == "CRITICAL"][:20]

    cards_html = ""
    for art in articles:
        color = cat_colors.get(art.category, "#888888")
        pub = art.published[:16].replace("T", " ")
        severity_class = art.severity.lower() if art.severity else "low"

        iocs_html = ""
        if art.iocs:
            iocs_html = f'<div class="iocs">IOCs: {", ".join(art.iocs[:3])}</div>'

        cards_html += f"""
        <article class="card severity-{severity_class}" data-cat="{art.category}" data-severity="{art.severity}">
            <div class="card-header">
                <span class="badge" style="background:{color}">{art.category}</span>
                <span class="severity-badge {severity_class}">{art.severity}</span>
            </div>
            <div class="source">{art.source}</div>
            <h3><a href="{art.link}" target="_blank" rel="noopener">{art.title}</a></h3>
            <p class="summary">{art.summary}</p>
            {iocs_html}
            <time>{pub}</time>
        </article>"""

    # Filtres
    filter_btns = '<button class="filter-btn active" data-cat="all">Tout</button>'
    for cat_name in categories:
        color = cat_colors.get(cat_name, "#888888")
        count = category_data.get(cat_name, 0)
        filter_btns += (
            f'<button class="filter-btn" data-cat="{cat_name}" '
            f'style="--accent:{color}">{cat_name} ({count})</button>'
        )

    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} - Dashboard</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;600;700&family=JetBrains+Mono:wght@400;700&display=swap" rel="stylesheet">
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>
:root {{
    --bg: #0a0e17; --surface: #111827; --surface-hover: #1f2937;
    --border: #374151; --text: #e5e7eb; --text-muted: #9ca3af;
    --accent: #3b82f6; --critical: #dc2626; --high: #ea580c;
    --medium: #ca8a04; --low: #059669;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{
    background: var(--bg); color: var(--text);
    font-family: 'Inter', sans-serif; min-height: 100vh;
    line-height: 1.6;
}}
header {{
    background: linear-gradient(135deg, #1e3a8a 0%, #0f172a 100%);
    padding: 2rem; border-bottom: 1px solid var(--border);
}}
header h1 {{ font-size: 2.5rem; font-weight: 700; letter-spacing: -1px; }}
header p {{ color: var(--text-muted); margin-top: 0.5rem; }}
.stats-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 1rem; margin-top: 1.5rem;
}}
.stat-card {{
    background: rgba(255,255,255,0.05); padding: 1rem; border-radius: 8px;
    border: 1px solid var(--border);
}}
.stat-card h4 {{ color: var(--text-muted); font-size: 0.875rem; text-transform: uppercase; }}
.stat-card .value {{ font-size: 2rem; font-weight: 700; margin-top: 0.25rem; }}
.charts-container {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(400px, 1fr));
    gap: 2rem; padding: 2rem; background: var(--surface);
}}
.chart-wrapper {{
    background: var(--bg); padding: 1.5rem; border-radius: 12px;
    border: 1px solid var(--border);
}}
nav {{
    padding: 1rem 2rem; background: var(--surface);
    border-bottom: 1px solid var(--border);
    position: sticky; top: 0; z-index: 100;
}}
.filter-btn {{
    background: transparent; border: 1px solid var(--border);
    color: var(--text-muted); padding: 0.5rem 1rem;
    border-radius: 6px; cursor: pointer; margin: 0.25rem;
    font-family: inherit; font-size: 0.875rem; transition: all 0.2s;
}}
.filter-btn:hover, .filter-btn.active {{
    background: var(--accent); border-color: var(--accent);
    color: white; transform: translateY(-1px);
}}
.severity-filters {{
    padding: 1rem 2rem; background: var(--bg);
    border-bottom: 1px solid var(--border);
}}
.severity-btn {{
    background: transparent; border: 1px solid var(--border);
    color: var(--text-muted); padding: 0.25rem 0.75rem;
    border-radius: 4px; cursor: pointer; margin-right: 0.5rem;
    font-size: 0.75rem; text-transform: uppercase; font-weight: 600;
}}
.severity-btn.critical {{ border-color: var(--critical); color: var(--critical); }}
.severity-btn.high {{ border-color: var(--high); color: var(--high); }}
.severity-btn.medium {{ border-color: var(--medium); color: var(--medium); }}
.severity-btn.low {{ border-color: var(--low); color: var(--low); }}
.severity-btn.active {{ background: currentColor; color: var(--bg); }}

.grid {{
    display: grid; grid-template-columns: repeat(auto-fill, minmax(380px, 1fr));
    gap: 1.5rem; padding: 2rem;
}}
.card {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 1.5rem;
    transition: all 0.3s ease; position: relative; overflow: hidden;
}}
.card:hover {{
    transform: translateY(-4px);
    box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.3);
    border-color: var(--accent);
}}
.card.hidden {{ display: none; }}
.card-header {{
    display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 0.75rem;
}}
.badge {{
    display: inline-block; padding: 0.25rem 0.75rem;
    border-radius: 4px; font-size: 0.75rem; font-weight: 600;
    color: white; font-family: 'JetBrains Mono', monospace;
}}
.severity-badge {{
    padding: 0.125rem 0.5rem; border-radius: 4px;
    font-size: 0.625rem; font-weight: 700; text-transform: uppercase;
    letter-spacing: 0.05em;
}}
.severity-badge.critical {{ background: var(--critical); color: white; }}
.severity-badge.high {{ background: var(--high); color: white; }}
.severity-badge.medium {{ background: var(--medium); color: black; }}
.severity-badge.low {{ background: var(--low); color: white; }}
.source {{
    font-size: 0.75rem; color: var(--text-muted);
    font-family: 'JetBrains Mono', monospace; margin-bottom: 0.5rem;
}}
.card h3 {{
    font-size: 1.125rem; font-weight: 600; line-height: 1.4;
    margin-bottom: 0.75rem;
}}
.card h3 a {{ color: var(--text); text-decoration: none; }}
.card h3 a:hover {{ color: var(--accent); }}
.summary {{
    font-size: 0.875rem; color: var(--text-muted); line-height: 1.6;
    margin-bottom: 1rem;
}}
.iocs {{
    font-family: 'JetBrains Mono', monospace; font-size: 0.75rem;
    background: var(--bg); padding: 0.5rem; border-radius: 4px;
    color: var(--accent); margin-bottom: 0.75rem;
    border-left: 3px solid var(--accent);
}}
time {{
    font-size: 0.75rem; color: var(--text-muted);
    font-family: 'JetBrains Mono', monospace;
}}
.critical-banner {{
    background: linear-gradient(90deg, var(--critical), #991b1b);
    color: white; padding: 1rem 2rem; margin: 0 2rem 2rem;
    border-radius: 8px; display: {len(critical_articles) > 0 and 'block' or 'none'};
}}
#count {{
    padding: 1rem 2rem; color: var(--text-muted);
    font-family: 'JetBrains Mono', monospace; font-size: 0.875rem;
}}
</style>
</head>
<body>
<header>
    <h1>{title}</h1>
    <p>{app_cfg.get('description', '')}</p>
    <div class="stats-grid">
        <div class="stat-card">
            <h4>Articles Total</h4>
            <div class="value">{stats.get('total', len(articles))}</div>
        </div>
        <div class="stat-card">
            <h4>Menaces Critiques</h4>
            <div class="value" style="color: var(--critical)">{len(critical_articles)}</div>
        </div>
        <div class="stat-card">
            <h4>Sources Actives</h4>
            <div class="value">{len(stats.get('by_source', {}))}</div>
        </div>
        <div class="stat-card">
            <h4>IOCs Détectés</h4>
            <div class="value" style="color: var(--accent)">{stats.get('iocs_found', 0)}</div>
        </div>
    </div>
</header>

<div class="charts-container">
    <div class="chart-wrapper">
        <h3>Distribution par Sévérité</h3>
        <canvas id="severityChart"></canvas>
    </div>
    <div class="chart-wrapper">
        <h3>Articles par Catégorie</h3>
        <canvas id="categoryChart"></canvas>
    </div>
</div>

<div class="critical-banner">
    <strong>⚠️ Alertes Critiques Détectées</strong> - {len(critical_articles)} articles nécessitent une attention immédiate
</div>

<nav>{filter_btns}</nav>

<div class="severity-filters">
    <span style="color: var(--text-muted); margin-right: 1rem;">Filtrer par sévérité:</span>
    <button class="severity-btn active" data-severity="all">Tout</button>
    <button class="severity-btn critical" data-severity="CRITICAL">Critical</button>
    <button class="severity-btn high" data-severity="HIGH">High</button>
    <button class="severity-btn medium" data-severity="MEDIUM">Medium</button>
    <button class="severity-btn low" data-severity="LOW">Low</button>
</div>

<div id="count"></div>
<div class="grid" id="grid">{cards_html}</div>

<script>
    // Données pour les graphiques
    const severityData = {json.dumps(dict(severity_data))};
    const categoryData = {json.dumps(dict(category_data))};

    // Graphique de sévérité
    new Chart(document.getElementById('severityChart'), {{
        type: 'doughnut',
        data: {{
            labels: Object.keys(severityData),
            datasets: [{{
                data: Object.values(severityData),
                backgroundColor: ['#dc2626', '#ea580c', '#ca8a04', '#059669'],
                borderWidth: 0
            }}]
        }},
        options: {{
            responsive: true,
            plugins: {{
                legend: {{ position: 'bottom', labels: {{ color: '#e5e7eb' }} }}
            }}
        }}
    }});

    // Graphique par catégorie
    new Chart(document.getElementById('categoryChart'), {{
        type: 'bar',
        data: {{
            labels: Object.keys(categoryData),
            datasets: [{{
                label: 'Articles',
                data: Object.values(categoryData),
                backgroundColor: '#3b82f6',
                borderRadius: 4
            }}]
        }},
        options: {{
            responsive: true,
            plugins: {{
                legend: {{ display: false }}
            }},
            scales: {{
                y: {{ beginAtZero: true, ticks: {{ color: '#9ca3af' }} }},
                x: {{ ticks: {{ color: '#9ca3af' }} }}
            }}
        }}
    }});

    // Filtres par catégorie
    const btns = document.querySelectorAll('.filter-btn');
    const cards = document.querySelectorAll('.card');
    const count = document.getElementById('count');

    function updateCount() {{
        const n = document.querySelectorAll('.card:not(.hidden)').length;
        count.textContent = n + ' article' + (n > 1 ? 's' : '') + ' affiché' + (n > 1 ? 's' : '');
    }}

    btns.forEach(btn => {{
        btn.addEventListener('click', () => {{
            btns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            const cat = btn.dataset.cat;
            cards.forEach(card => {{
                const showCat = cat === 'all' || card.dataset.cat === cat;
                const currentDisplay = card.classList.contains('hidden');
                if (!showCat) card.classList.add('hidden');
                else card.classList.remove('hidden');
            }});
            updateCount();
        }});
    }});

    // Filtres par sévérité
    const sevBtns = document.querySelectorAll('.severity-btn');
    sevBtns.forEach(btn => {{
        btn.addEventListener('click', () => {{
            sevBtns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            const sev = btn.dataset.severity;
            cards.forEach(card => {{
                const showSev = sev === 'all' || card.dataset.severity === sev;
                if (!showSev) card.classList.add('hidden');
                else {{
                    // Vérifier aussi le filtre de catégorie actif
                    const activeCat = document.querySelector('.filter-btn.active').dataset.cat;
                    const showCat = activeCat === 'all' || card.dataset.cat === activeCat;
                    if (showCat) card.classList.remove('hidden');
                }}
            }});
            updateCount();
        }});
    }});

    updateCount();
</script>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path

# ──────────────────────────────────────────────
# AFFICHAGE TERMINAL RICHE
# ──────────────────────────────────────────────

def print_summary(articles: List[Article], cfg: dict, console: Console, analyzer: IntelligenceAnalyzer = None):
    """Affiche un résumé enrichi dans le terminal."""
    stats = analyzer.generate_stats() if analyzer else {}

    # Tableau principal
    table = Table(
        title="📊 Résumé de la Collecte Intelligence",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold cyan"
    )
    table.add_column("Catégorie", style="bold", width=30)
    table.add_column("Articles", justify="right", style="green")
    table.add_column("Critiques", justify="right", style="red")
    table.add_column("Sources actives", justify="right", style="yellow")

    for cat in cfg.get("categories", []):
        cat_name = cat["name"]
        subset = [a for a in articles if a.category == cat_name]
        critical_count = len([a for a in subset if a.severity == "CRITICAL"])
        sources = len({a.source for a in subset})

        color = cat.get("color", "#ffffff")
        table.add_row(
            f"[{color}]{cat_name}[/{color}]",
            str(len(subset)),
            f"[bold red]{critical_count}[/bold red]" if critical_count else "0",
            str(sources)
        )

    table.add_section()
    table.add_row(
        "[bold]TOTAL[/bold]",
        f"[bold green]{len(articles)}[/bold green]",
        f"[bold red]{len([a for a in articles if a.severity == 'CRITICAL'])}[/bold red]",
        f"[bold]{len({a.source for a in articles})}[/bold]",
    )

    console.print()
    console.print(table)

    # Alertes critiques
    critical_articles = [a for a in articles if a.severity == "CRITICAL"][:5]
    if critical_articles:
        console.print()
        console.print(Panel(
            "\n".join([
                f"[bold red]⚠ {a.title}[/bold red]\n   [dim]{a.source} | {a.published[:16]}[/dim]"
                for a in critical_articles
            ]),
            title="🚨 Alertes Critiques Immédiates",
            border_style="red"
        ))

    # Statistiques temporelles
    if stats.get("by_date"):
        console.print()
        time_table = Table(title="Distribution Temporelle", box=box.SIMPLE)
        time_table.add_column("Période", style="cyan")
        time_table.add_column("Articles", justify="right")
        for period, count in stats["by_date"].items():
            time_table.add_row(period, str(count))
        console.print(time_table)

# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Collecteur de flux RSS thématiques — Wonitor Pro",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples:
  python wonitor.py --export html --max 20
  python wonitor.py --config custom_config.json --export all
  python wonitor.py --dashboard  # Lance le serveur web intégré
        """
    )
    parser.add_argument(
        "--config", type=Path, default=DEFAULT_CONFIG_PATH,
        help=f"Fichier de configuration JSON (défaut : {DEFAULT_CONFIG_PATH})",
    )
    parser.add_argument(
        "--export", choices=["json", "csv", "html", "all"], default=None,
        help="Format d'export",
    )
    parser.add_argument(
        "--max", type=int, default=None,
        help="Nb max d'articles par source",
    )
    parser.add_argument(
        "--dashboard", action="store_true",
        help="Lance un serveur HTTP local pour visualiser le dashboard",
    )
    parser.add_argument(
        "--port", type=int, default=8080,
        help="Port pour le serveur dashboard (défaut: 8080)",
    )
    args = parser.parse_args()

    console = Console()
    cfg = load_config(args.config, console)

    # Priorité CLI sur config
    if args.max is not None:
        cfg.setdefault("collection", {})["max_items_per_feed"] = args.max

    export_format = args.export or cfg.get("export", {}).get("default_format", "html")

    # Bannière
    console.print()
    console.print(Panel.fit(
        f"[bold cyan]{cfg.get('app', {}).get('title', 'Wonitor')}[/bold cyan]\n"
        f"[dim]{cfg.get('app', {}).get('description', '')}[/dim]\n"
        f"[green]Version 2.0 - Mode Threat Intelligence[/green]",
        border_style="cyan"
    ))

    total_sources = sum(len(c.get("feeds", [])) for c in cfg.get("categories", []))
    console.print(f"[dim]Configuration: {args.config} | {total_sources} sources configurées[/dim]")
    console.print()

    # Collecte
    collector = FeedCollector(cfg, console)
    articles = collector.collect_all()

    # Analyse
    analyzer = IntelligenceAnalyzer(articles, cfg)

    # Affichage
    print_summary(articles, cfg, console, analyzer)

    # Exports
    exports = []
    if export_format in ("json", "all"):
        p = export_json(articles, cfg)
        exports.append(p)
        console.print(f"[green]✓ JSON exporté → {p}[/green]")

    if export_format in ("csv", "all"):
        p = export_csv(articles, cfg)
        exports.append(p)
        console.print(f"[green]✓ CSV exporté → {p}[/green]")

    if export_format in ("html", "all"):
        p = export_html(articles, cfg, analyzer)
        exports.append(p)
        console.print(f"[green]✓ Dashboard HTML → {p}[/green]")

        if args.dashboard:
            import http.server
            import socketserver
            import webbrowser

            class Handler(http.server.SimpleHTTPRequestHandler):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, directory=str(Path(p).parent), **kwargs)

            console.print()
            console.print(f"[bold cyan]🌐 Serveur web démarré sur http://localhost:{args.port}/{p}[/bold cyan]")
            console.print("[dim]Ctrl+C pour arrêter[/dim]")

            try:
                with socketserver.TCPServer(("", args.port), Handler) as httpd:
                    webbrowser.open(f"http://localhost:{args.port}/{Path(p).name}")
                    httpd.serve_forever()
            except KeyboardInterrupt:
                console.print("\n[yellow]Serveur arrêté.[/yellow]")

    # Rapport de menace
    if len([a for a in articles if a.severity == "CRITICAL"]) > 0:
        report_path = "threat_report.md"
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(analyzer.generate_threat_report())
        console.print(f"[red]⚠ Rapport de menace généré → {report_path}[/red]")

    console.print()
    console.print(Panel("[bold green]Collecte terminée avec succès[/bold green]", border_style="green"))

if __name__ == "__main__":
    main()
