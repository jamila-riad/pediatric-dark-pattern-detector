# -*- coding: utf-8 -*-
"""
🕵️ Pediatric Dark Pattern Audit  (Streamlit backend preserved from original Colab implementation)
=====================================================
Scans decoded Android layout XML files (from one or more apps, packed in .zip
files) for deceptive design ("dark patterns") that target children.

HOW TO USE IN COLAB
  1. Paste this whole file into ONE cell (or upload it and run:  %run file.py)
  2. Run the cell, then click "Choose files" and pick your .zip(s).
     No zip handy?  Cancel the upload and a small DEMO set is audited instead.

OUTPUTS
  - An interactive, parent-friendly dashboard shown right in the notebook
  - pediatric_audit_master_report.csv   (Excel / Power BI friendly)
  - pediatric_audit_report.html         (shareable, open in any browser)

NOTE: the zip must contain DECODED XML (e.g. produced with `apktool d app.apk`).
Raw binary XML straight from an .apk cannot be read and is skipped with a warning.
"""

import os
import re
import sys
import csv
import html
import shutil
import zipfile
import tempfile
import datetime
from collections import defaultdict

import xml.etree.ElementTree as _StdET
try:                                    # safer parser if available (preinstalled on most setups)
    from defusedxml import ElementTree as ET
except Exception:                       # pragma: no cover
    ET = _StdET

try:
    from IPython.display import display, HTML
except Exception:                       # pragma: no cover
    display = None
    HTML = None

try:
    from google.colab import files as colab_files
    IN_COLAB = True
except Exception:
    colab_files = None
    IN_COLAB = False

# ─────────────────────────────────────────────────────────────────────────────
# 1. SETTINGS (safe to tweak)
# ─────────────────────────────────────────────────────────────────────────────
CSV_NAME = "pediatric_audit_master_report.csv"
HTML_NAME = "pediatric_audit_report.html"
MAX_FILE_BYTES = 5 * 1024 * 1024        # skip absurdly large XML files
STRICT_CLOSE_ONLY = True                # DP-04: only flag tiny buttons that look like close/skip/dismiss
RATING_COUNTS = "categories"            # "categories" = distinct pattern types | "occurrences" = every hit
AUTO_DOWNLOAD = False                    # in Colab, download CSV + HTML automatically

# ─────────────────────────────────────────────────────────────────────────────
# 2. THE 15 RULES  (exactly as specified)
# ─────────────────────────────────────────────────────────────────────────────
RULES = {
    "DP-01": {"name": "Pop-Up Advertising Interruptions", "severity": "High",
              "keywords": ["promotional banner ad", "popup ad", "interstitial", "sponsored ad"]},
    "DP-02": {"name": "Coercive Rating & Review Nags", "severity": "Low",
              "keywords": ["rate us", "five stars", "enjoying the app", "leave feedback", "rate this app", "leave a review"]},
    "DP-03": {"name": "Monetized Upgrade Nags", "severity": "High",
              "keywords": ["unlock full version", "go ad-free", "upgrade now", "premium membership", "remove ads", "unlock premium"]},
    "DP-04": {"name": "Micro-Dismiss / Hidden Close", "severity": "Medium",
              "tags": ["Button", "ImageView", "ImageButton"],
              "attributes": ["layout_width", "layout_height"],
              "values": ["10dp", "15dp", "20dp"]},
    "DP-05": {"name": "Obfuscated Virtual Currency", "severity": "High",
              "keywords": ["gems", "coins", "tokens", "stars", "credits", "elixir", "crystals"]},
    "DP-06": {"name": "Roach Motel / Account Deletion Friction", "severity": "Medium",
              "keywords": ["call support", "wait 30 days", "verify via email", "contact agent", "contact support to delete", "request account deletion"]},
    "DP-07": {"name": "Forced Continuity & Free-Trial Traps", "severity": "High",
              "keywords": ["automatically renews", "then $", "free trial", "auto-renew", "renews automatically", "trial ends"]},
    "DP-08": {"name": "Sneak into Basket / Forced Add-ons", "severity": "High",
              "keywords": ["added automatically", "bonus item", "gift package added", "auto-selected", "preselected add-on", "added to cart"]},
    "DP-09": {"name": "Parasocial Character Pressure", "severity": "Medium",
              "keywords": ["please", "don't leave", "help me", "sad", "crying"]},
    "DP-10": {"name": "Manipulative Reward Schedules", "severity": "Medium",
              "keywords": ["streak", "claim daily", "countdown", "limited time", "hourly chest", "daily reward", "streak bonus"]},
    "DP-11": {"name": "False Hierarchy / Salience", "severity": "Medium",
              "keywords": ["instant vip upgrade", "best value", "recommended choice", "most popular plan", "recommended plan"]},
    "DP-12": {"name": "Disguised Ads (Native Blending)", "severity": "High",
              "keywords": ["sponsored content", "adchoices", "promoted posts", "promoted content", "paid partnership"]},
    "DP-13": {"name": "Social Pyramid / Viral Coercion", "severity": "Medium",
              "keywords": ["invite friends", "share to unlock", "unlock with contacts", "invite to unlock", "refer friends to earn"]},
    "DP-14": {"name": "Privacy Zuckering / Default Tracking", "severity": "High",
              "tags": ["CheckBox", "Switch"], "attributes": ["checked"], "values": ["true"],
              "keywords": ["sharing data", "tracking", "default", "personalize"]},
    "DP-15": {"name": "Gamified Grind / Watch-to-Unlock", "severity": "High",
              "keywords": ["watch ad to continue", "pay to skip", "watch video to play", "watch an ad to unlock", "watch video to continue"]},
}

# Coverage describes the behavior that can be inferred from decoded layouts.
ASSESSMENT_METHOD = {
    "DP-01": ("In-app testing", "Observe when ads interrupt play and how often they appear."),
    "DP-02": ("XML indicator", "A rating request can be visible in XML. Repetition requires in-app testing."),
    "DP-03": ("XML indicator", "Upgrade wording can be visible in XML. Repeated pressure requires in-app testing."),
    "DP-04": ("XML indicator", "A declared small close control can be flagged. Runtime size and ad overlays require testing."),
    "DP-05": ("Needs review", "Currency wording alone does not establish whether real prices are obscured."),
    "DP-06": ("Needs review", "Support or deletion wording can suggest friction. Follow the deletion steps to assess it."),
    "DP-07": ("Needs review", "Trial or renewal wording is visible when stored in XML. Review the offer and cancellation flow."),
    "DP-08": ("Needs review", "Add-on wording can suggest a problem. Check the basket before and after selection."),
    "DP-09": ("Needs review", "Emotional language needs the character and interaction context."),
    "DP-10": ("Needs review", "Reward wording can be visible in XML. Frequency and timing require interaction."),
    "DP-11": ("Needs review", "Recommendation wording can be visible in XML. Compare the displayed choices and emphasis."),
    "DP-12": ("In-app testing", "Compare the actual ad with surrounding content and its disclosure."),
    "DP-13": ("Needs review", "Invite and unlock wording can suggest pressure. Check whether an alternative is available."),
    "DP-14": ("XML indicator", "XML can declare a selected privacy control. Actual tracking requires separate verification."),
    "DP-15": ("Needs review", "Ad or payment prompts can be visible in XML. Check whether progression really requires them."),
}


def assessment_coverage():
    return [
        {"Pattern": rule["name"], "Assessment method": ASSESSMENT_METHOD[code][0],
         "Evidence and limits": ASSESSMENT_METHOD[code][1]}
        for code, rule in RULES.items()
    ]


# Plain-language explanations shown to parents
PARENT_INFO = {
    "DP-01": "Full-screen or banner ads pop up and interrupt play. Children often tap them by accident, which can send them to other apps or websites.",
    "DP-02": "The app keeps nagging for ratings or reviews. Kids may not realise they can simply say no.",
    "DP-03": "Repeated pushes to buy the “full version” or remove ads, so free play feels incomplete or annoying on purpose.",
    "DP-04": "The close (✕) button is made tiny and hard to tap, so a child gets stuck looking at an ad or offer.",
    "DP-05": "Real money is hidden behind game “gems”, “coins” or similar. Children can’t tell what things really cost.",
    "DP-06": "Deleting an account or cancelling is made slow and awkward (waiting periods, support calls, extra checks).",
    "DP-07": "A “free trial” that quietly turns into a paid subscription which renews automatically.",
    "DP-08": "Extra items get added to a purchase without anyone choosing them.",
    "DP-09": "Cute characters beg, cry or look sad to make a child feel guilty about leaving or not buying.",
    "DP-10": "Daily streaks, countdown timers and timed chests create pressure to keep coming back every day.",
    "DP-11": "The design highlights the most expensive option (“best value”, “recommended”) to steer the choice.",
    "DP-12": "Ads are dressed up to look like normal app content, which children cannot tell apart.",
    "DP-13": "Children are pushed to invite friends or share their contacts in order to unlock things.",
    "DP-14": "Tracking or data-sharing switches are already turned ON before you or your child get to decide.",
    "DP-15": "Progress is blocked until the child watches ads or pays to skip the wait.",
}

# Why a text match counts, in plain words (shown to parents; DP IDs stay in the CSV only)
FOUND_WHY = {
    "DP-01": "This looks like an ad that pops up or sits on top of the app.",
    "DP-02": "The app is asking the child to rate or review it.",
    "DP-03": "The app is pushing a paid upgrade or the removal of ads.",
    "DP-05": "Game money is named here instead of showing real prices.",
    "DP-06": "The wording suggests that leaving or deleting an account is slow or awkward.",
    "DP-07": "The wording points to a trial that turns into automatic payments.",
    "DP-08": "The wording suggests something is added to a purchase automatically.",
    "DP-09": "A character is pleading or acting sad to influence the child.",
    "DP-10": "The wording creates pressure to come back every day or to hurry.",
    "DP-11": "One option is being singled out as the one to pick.",
    "DP-12": "Ad-style wording is used where it may look like normal app content.",
    "DP-13": "The child is being asked to invite friends or share contacts.",
    "DP-15": "Progress is tied to watching an ad or paying.",
}
ELEMENT_WORDS = [("imagebutton", "picture button"), ("imageview", "picture"), ("checkbox", "tick box"),
                 ("switch", "switch"), ("toggle", "switch"), ("textview", "piece of text"),
                 ("button", "button")]

SEV_RANK = {"High": 0, "Medium": 1, "Low": 2, "None": 3}
SEV_STYLE = {   # background, text colour
    "High": ("#c62828", "#ffffff"),
    "Medium": ("#f9a825", "#3e2c00"),
    "Low": ("#cfd8dc", "#37474f"),
}
RATING_STYLE = {   # label, accent, soft background
    "UNSAFE": ("🔴 UNSAFE", "#c62828", "#fdecea"),
    "MILD RISK": ("🟡 MILD RISK", "#f9a825", "#fff8e1"),
    "SAFE": ("🟢 SAFE", "#2e7d32", "#e8f5e9"),
}
RATING_ORDER = {"UNSAFE": 0, "MILD RISK": 1, "SAFE": 2}

ANDROID_NS = "http://schemas.android.com/apk/res/android"
TEXT_ATTRS = ("text", "hint", "contentDescription", "title", "label", "summary",
              "tooltipText", "description", "prompt")
CLOSE_RX = re.compile(r"(close|dismiss|cancel|skip|exit|cross|shut|remove|hide|\bx\b)")
RESOURCE_DIR_PREFIXES = ("values", "drawable", "mipmap", "anim", "animator", "color",
                         "font", "raw", "interpolator", "transition")
JUNK_PATH_PARTS = {"smali", "original", "meta-inf", "__macosx", "build", "kotlin"}
RESERVED_TOP = ("res", "layout", "values", "drawable", "mipmap", "smali", "assets", "lib",
                "original", "unknown", "kotlin", "meta-inf", "xml", "menu", "anim", "color")

DP04_TAGS = {t.lower() for t in RULES["DP-04"]["tags"]} | {
    "appcompatbutton", "appcompatimageview", "appcompatimagebutton", "materialbutton",
    "shapeableimageview", "floatingactionbutton", "imagebutton"}
DP14_TAGS = {t.lower() for t in RULES["DP-14"]["tags"]} | {
    "appcompatcheckbox", "materialcheckbox", "switchcompat", "switchmaterial", "materialswitch",
    "switchpreference", "switchpreferencecompat", "checkboxpreference", "togglebutton"}


# ─────────────────────────────────────────────────────────────────────────────
# 3. SMALL HELPERS
# ─────────────────────────────────────────────────────────────────────────────
def esc(x):
    return html.escape(str(x), quote=True)


def normalize_text(s):
    """Make resource-style text comparable (curly quotes, \\' escapes, whitespace)."""
    s = (s or "").replace("\u2019", "'").replace("\u2018", "'").replace("\\'", "'")
    s = s.replace("\\n", " ").replace("\\u0020", " ")
    return re.sub(r"\s+", " ", s).strip()


def compile_keywords(keywords):
    return [(kw, re.compile(r"(?<!\w)" + re.escape(kw) + r"(?!\w)", re.I)) for kw in keywords]


KEYWORD_RULES = {code: compile_keywords(r["keywords"])
                 for code, r in RULES.items() if "keywords" in r and code != "DP-14"}
DP14_KEYWORDS = compile_keywords(RULES["DP-14"]["keywords"])


# Categories describe the APP, not the dark patterns it contains.
# A ZIP filename alone is often uninformative (e.g. com.vendor.app or app_12).
CATEGORY_TERMS = {
    "Education": ("education", "educational", "educate", "educator", "edu", "learning", "learn", "learner", "teaching", "teach", "teacher", "tutor", "tutoring", "study", "studying", "student", "school", "classroom", "class", "lesson", "lessons", "academy", "academic", "preschool", "kindergarten", "alphabet", "phonics", "math", "mathematics", "literacy", "reading", "spelling", "language", "quiz", "homework", "curriculum", "course", "courses", "science"),
    "Games": ("game", "games", "gaming", "gamer", "play", "puzzle", "puzzles", "arcade", "racing", "runner", "adventure", "battle", "simulator", "simulation", "rpg", "platformer", "level", "levels", "minecraft", "roblox"),
    "Social": ("social", "chat", "chatting", "messenger", "messaging", "friends", "community", "network", "networking", "dating", "forum", "video call"),
    "Entertainment": ("entertainment", "video", "videos", "movie", "movies", "cartoon", "cartoons", "streaming", "music", "songs", "podcast", "animation"),
    "Creativity": ("drawing", "draw", "painting", "paint", "coloring", "colouring", "art", "craft", "design", "sketch", "camera", "photo", "photography"),
    "Health & Fitness": ("fitness", "workout", "exercise", "health", "wellness", "meditation", "yoga", "sleep"),
    "Shopping": ("shopping", "shop", "store", "marketplace", "commerce", "retail"),
}
# Terms that could easily be incidental in a layout (e.g. a 'play' button) are
# deliberately NOT used to classify an app from its screen text.
CATEGORY_CONTENT_TERMS = {
    "Education": ("education", "educational", "learning", "teaching", "teacher", "tutoring", "preschool", "kindergarten", "phonics", "curriculum", "homework", "classroom", "lesson", "lessons", "academy"),
    "Games": ("arcade", "racing game", "puzzle game", "game levels", "multiplayer game"),
    "Social": ("social network", "messaging app", "chat with friends"),
    "Entertainment": ("streaming movies", "watch cartoons", "music player"),
    "Creativity": ("drawing app", "coloring book", "painting app"),
    "Health & Fitness": ("fitness tracker", "workout plan", "meditation app"),
    "Shopping": ("shopping cart", "online store"),
}

def _term_hits(value, terms):
    value = re.sub(r"([a-z])([A-Z])", r"\1 \2", str(value or ""))
    value = re.sub(r"[_./\\-]+", " ", value).lower()
    return sum(bool(re.search(r"(?<![a-z])" + re.escape(t) + r"(?![a-z])", value)) for t in terms)

def classify_app(name, app_dir=None, strings=None):
    """Return (category, evidence). Do not pretend a guess is verified metadata."""
    scores = {c: 0 for c in CATEGORY_TERMS}
    evidence = []
    # Some extracted app names join words together without separators.
    # Match only distinctive tokens in those names, not generic UI words.
    compact_name = re.sub(r"[^a-z0-9]", "", name.lower())
    strong_name_tokens = {
        "Education": ("educational", "education", "learning", "teaching", "preschool", "kindergarten", "letterschool"),
        "Games": ("games", "game", "puzzles", "puzzle", "surfers", "adventure", "runner"),
        "Social": ("messenger", "social", "chatting"),
        "Entertainment": ("music", "songs", "cartoons"),
        "Creativity": ("acrylicnails", "coloring", "drawing", "painting"),
    }
    for c, terms in CATEGORY_TERMS.items():
        hits = _term_hits(name, terms)
        if not hits and any(token in compact_name for token in strong_name_tokens.get(c, ())):
            hits = 1
        if hits:
            scores[c] += hits * 5
            evidence.append(f"{c}: app/folder name")
    # Inspect a small set of app identity strings, not every screen string:
    # scanning all text here would mislabel an educational game as Shopping
    # simply because it has a purchase button.
    identity = []
    for key, value in (strings or {}).items():
        if re.search(r"(?:^|_)(app_name|application_name|app_title|app_label|title_app|app_description)(?:$|_)", key, re.I):
            identity.append(value)
    for label in identity[:12]:
        for c, terms in CATEGORY_TERMS.items():
            hits = _term_hits(label, terms)
            if hits:
                scores[c] += hits * 4
                evidence.append(f"{c}: app title/description")
    # Limited content evidence only if app identity has not identified a type.
    if not any(scores.values()) and strings:
        values = list(strings.values())[:1000]
        for c, terms in CATEGORY_CONTENT_TERMS.items():
            scores[c] += min(3, sum(_term_hits(v, terms) for v in values))
        if any(scores.values()):
            evidence.append("weak evidence: wording in app resources")
    best = max(scores, key=scores.get)
    if scores[best] == 0:
        return "General / Unassigned", "No reliable app-category clue in the provided files"
    tied = [c for c in scores if scores[c] == scores[best]]
    if len(tied) > 1:
        # Educational games are generally best labeled Education when the
        # title explicitly names learning/teaching, rather than a generic game.
        education_specific = ("education", "educational", "learning", "learn", "teaching", "teach", "school", "preschool", "lesson", "tutor", "math", "phonics")
        if "Education" in tied and _term_hits(name, education_specific):
            return "Education", "Educational terms in app name (also contains game-related terms)"
        return "General / Unassigned", "Ambiguous category clues: " + ", ".join(tied)
    return best, "; ".join(dict.fromkeys(evidence)) or "Resource text clue"

def app_category(name):
    """Backward-compatible helper for existing code and tests."""
    return classify_app(name)[0]

def rate_app(findings):
    """SAFE / MILD RISK / UNSAFE according to the specification."""
    if not findings:
        return "SAFE"
    has_high = any(f["severity"] == "High" for f in findings)
    total = (len({f["code"] for f in findings}) if RATING_COUNTS == "categories" else len(findings))
    return "UNSAFE" if (has_high or total > 2) else "MILD RISK"


def friendly_name(s):
    """sdk_loading_panel / sdkLoadingPanel -> 'sdk loading panel'"""
    s = re.sub(r"([a-z])([A-Z])", r"\1 \2", s or "")
    return re.sub(r"[_\-\.]+", " ", s).strip().lower()


def element_word(tag):
    t = (tag or "").lower()
    for key, word in ELEMENT_WORDS:
        if key in t:
            return word
    return "screen item"


def friendly_finding(f):
    """Return (where_html, found_html) in everyday language."""
    ex = f.get("extra") or {}
    screen = friendly_name(f["screen"]).capitalize() or "Unnamed"
    kind = element_word(f["tag"])
    item = friendly_name(f["eid"])
    if item:
        where = f"On the <b>“{esc(screen)}”</b> screen, in the {esc(kind)} named <b>“{esc(item)}”</b>"
    else:
        where = f"On the <b>“{esc(screen)}”</b> screen, in a {esc(kind)} that has no name"

    if ex.get("kind") == "dims":
        d = ex.get("dims", {})
        nums = {k: float(v[:-2]) for k, v in d.items()}
        parts = []
        if "layout_width" in nums:
            parts.append(f"{nums['layout_width']:g} wide")
        if "layout_height" in nums:
            parts.append(f"{nums['layout_height']:g} tall")
        found = (f"This close/skip {esc(kind)} is very small — only {' and '.join(parts)} "
                 "(a recommended touch target is about 48dp). A child’s finger may miss it, "
                 "which may make it difficult to close. Sizes are in dp.")
    elif ex.get("kind") == "pre":
        words = ", ".join(f"“{h}”" for h in ex.get("hits", []))
        found = (f"This {esc(kind)} is already switched <b>ON</b> before anyone chooses. "
                 f"It is about: {esc(words)}.")
    else:
        snip = ex.get("snippet", "")
        snip = snip if len(snip) <= 90 else snip[:87] + "…"
        words = ", ".join(f"“{h}”" for h in ex.get("hits", []))
        found = (f"It says “{esc(snip)}”. Possible indicator: {esc(FOUND_WHY.get(f['code'], ''))} "
                 f"<span style='color:#78909c'>(trigger words: {esc(words)})</span>")
    return where, found


def short_tag(tag):
    tag = tag.rsplit("}", 1)[-1]
    return tag.rsplit(".", 1)[-1]


def local_attrs(attrib):
    """{'{ns}text': 'x'} -> {'text': 'x'}  (android: namespace wins on clashes)."""
    out = {}
    for k, v in attrib.items():
        local = k.rsplit("}", 1)[-1].rsplit(":", 1)[-1]
        if k.startswith("{" + ANDROID_NS + "}") or k.startswith("android:") or local not in out:
            out[local] = v
    return out


# ─────────────────────────────────────────────────────────────────────────────
# 4. UNZIP + APP DISCOVERY
# ─────────────────────────────────────────────────────────────────────────────
MAX_ZIP_BYTES = 80 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 150 * 1024 * 1024
MAX_XML_FILES = 6000
MAX_COMPRESSION_RATIO = 250

def safe_extract(zip_path, dest):
    """Extract decoded XML only; enforce file count, size, ratio, and safe paths."""
    base = os.path.realpath(dest)
    count, total = 0, 0
    with zipfile.ZipFile(zip_path) as z:
        for m in z.infolist():
            if m.is_dir():
                continue
            name = m.filename.replace("\\", "/")
            if name.startswith("__MACOSX/") or os.path.basename(name).startswith("._"):
                continue
            if not name.lower().endswith(".xml"):
                continue
            if m.file_size > MAX_FILE_BYTES:
                continue
            if m.file_size and (m.compress_size == 0 or m.file_size / m.compress_size > MAX_COMPRESSION_RATIO):
                raise ValueError("ZIP contains an unusually compressed XML file")
            if count >= MAX_XML_FILES or total + m.file_size > MAX_TOTAL_UNCOMPRESSED:
                raise ValueError("ZIP exceeds safe extraction limits")
            target = os.path.realpath(os.path.join(dest, name))
            if not target.startswith(base + os.sep):
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(m) as input_file, open(target, "wb") as output_file:
                shutil.copyfileobj(input_file, output_file, length=1024 * 1024)
            count += 1
            total += m.file_size
    return count


def _is_resource_dir(name):
    n = name.lower()
    return n in RESERVED_TOP or n.startswith(("layout", "values", "drawable", "mipmap", "menu", "xml"))


def discover_apps(root, zip_stem):
    """Return {app_name: folder_path} using sensible heuristics for zip layouts."""
    entries = sorted(os.listdir(root))
    dirs = [d for d in entries if os.path.isdir(os.path.join(root, d)) and not d.startswith((".", "__"))]
    loose_xml = any(f.lower().endswith(".xml") for f in entries)

    if loose_xml or (dirs and all(_is_resource_dir(d) for d in dirs)):
        return {zip_stem: root}                       # zip *is* a single app
    if len(dirs) == 1:                                # maybe a wrapper folder around several apps
        inner = os.path.join(root, dirs[0])
        subs = [d for d in sorted(os.listdir(inner))
                if os.path.isdir(os.path.join(inner, d)) and not _is_resource_dir(d) and not d.startswith(".")]
        if len(subs) >= 2:
            return {s: os.path.join(inner, s) for s in subs}
        return {dirs[0]: inner}
    return {d: os.path.join(root, d) for d in dirs}


def load_resources(app_dir):
    """Read values/*.xml so @string/… and @dimen/… references can be resolved."""
    strings, dimens = {}, {}
    for cur, _, fnames in os.walk(app_dir):
        if not os.path.basename(cur).lower().startswith("values"):
            continue
        for f in fnames:
            if not f.lower().endswith(".xml"):
                continue
            try:
                tree = ET.parse(os.path.join(cur, f))
                for node in tree.getroot():
                    n = node.get("name")
                    if not n:
                        continue
                    if short_tag(node.tag) == "string":
                        strings.setdefault(n, "".join(node.itertext()).strip())
                    elif short_tag(node.tag) == "dimen":
                        dimens.setdefault(n, (node.text or "").strip())
            except Exception:
                continue
    return strings, dimens


def resolve(value, strings, dimens):
    if not value:
        return ""
    v = value.strip()
    if v.startswith("@string/"):
        return strings.get(v.split("/", 1)[1], "")
    if v.startswith("@dimen/"):
        return dimens.get(v.split("/", 1)[1], "")
    return v


# ─────────────────────────────────────────────────────────────────────────────
# 5. THE SCANNER
# ─────────────────────────────────────────────────────────────────────────────
TAG_FALLBACK_RX = re.compile(
    r"<([A-Za-z][\w.\-]*)((?:\s+[\w:.\-]+\s*=\s*(?:\"[^\"]*\"|'[^']*'))*)\s*/?>")
ATTR_FALLBACK_RX = re.compile(r"([\w:.\-]+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")


def iter_elements(data):
    """Yield (tag, attrs) pairs. Falls back to regex if the XML is malformed."""
    try:
        root = ET.fromstring(data)
        for el in root.iter():
            if isinstance(el.tag, str):
                yield short_tag(el.tag), local_attrs(el.attrib), False
        return
    except Exception:
        pass
    text = data.decode("utf-8", errors="replace")
    for m in TAG_FALLBACK_RX.finditer(text):
        attrs = {}
        for a in ATTR_FALLBACK_RX.finditer(m.group(2) or ""):
            local = a.group(1).rsplit(":", 1)[-1]
            attrs.setdefault(local, a.group(2) if a.group(2) is not None else a.group(3))
        yield short_tag(m.group(1)), attrs, True


def tiny_dp(value):
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(?:dp|dip)\s*", value or "")
    return f"{float(m.group(1)):g}dp" if m else None


def scan_file(path, rel, app, category, strings, dimens, stats):
    findings, seen = [], set()
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except Exception:
        stats["unreadable"] += 1
        return findings
    if data[:4] == b"\x03\x00\x08\x00":              # binary AXML
        stats["binary"] += 1
        return findings
    screen = os.path.splitext(os.path.basename(rel))[0]
    stats["files"] += 1

    fallback_previews = {}

    def add(code, details, tag, eid, idx, **extra):
        key = (code, idx)
        if key in seen:
            return
        seen.add(key)
        rule = RULES[code]
        loc = f"{rel} › {tag}" + (f"#{eid}" if eid else f" (element {idx})")
        findings.append({"app": app, "category": category, "code": code, "name": rule["name"],
                         "severity": rule["severity"], "details": details,
                         "location": loc, "screen": screen,
                         "tag": tag, "eid": eid, "extra": extra, "node_index": idx,
                         "preview": fallback_previews.get(idx)})

    try:
        for idx, (tag, attrs, fallback) in enumerate(iter_elements(data)):
            if fallback and idx == 0:
                stats["fallback"] += 1
            if fallback:
                fallback_previews[idx] = {
                    "tag": tag, "a": {k: resolve(v, strings, dimens) for k, v in attrs.items()},
                    "target": True, "children": [], "component_only": True,
                }
            eid = attrs.get("id", "").split("/")[-1]
            tl = tag.lower()

            # visible text fields (resolved, normalised)
            texts = []
            for a in TEXT_ATTRS:
                if a in attrs:
                    val = normalize_text(resolve(attrs[a], strings, dimens) if attrs[a].startswith("@")
                                         else attrs[a])
                    if val:
                        texts.append((a, val))

            stats["text_fields"] += len(texts)
            if texts:
                stats["elements_with_text"] += 1
            stats["elements"] += 1

            # ── keyword rules ──
            for code, rx_list in KEYWORD_RULES.items():
                hits, snippet = [], ""
                for kw, rx in rx_list:
                    for a, val in texts:
                        if rx.search(val):
                            hits.append(kw)
                            snippet = snippet or val
                            break
                if code == "DP-01" and hits and set(hits) == {"interstitial"}:
                    # 'interstitial' often appears in ad SDK placeholders.
                    # Treat it as a possible ad only when the element also
                    # indicates an on-screen ad/popup, not SDK terminology alone.
                    context = " ".join((eid, tag, screen, attrs.get("contentDescription", ""))).lower()
                    if not re.search(r"(?:popup|overlay|ad[_ -]?(?:container|view|panel|dialog)|advert)", context):
                        hits = []
                if code == "DP-05" and hits:
                    # Stars in a rating prompt are not virtual currency.
                    rating_context = " ".join((snippet, eid, screen)).lower()
                    if re.search(r"(?:rate\s*us|rating|review|5\s*stars?|five\s*stars?)", rating_context):
                        hits = [kw for kw in hits if kw != "stars"]
                if hits:
                    kws = ", ".join(f"'{k}'" for k in hits)
                    snip = snippet if len(snippet) <= 80 else snippet[:77] + "…"
                    add(code, f"Matched keyword {kws} in text: “{snip}”", tag, eid, idx,
                        kind="kw", hits=hits, snippet=snippet)

            # ── DP-04: tiny close buttons ──
            if tl in DP04_TAGS:
                dims = {}
                for a in RULES["DP-04"]["attributes"]:
                    n = tiny_dp(resolve(attrs.get(a.replace("layout_", "layout_"), ""), strings, dimens))
                    if n and float(n[:-2]) <= 24:
                        dims[a] = n
                if len(dims) == 2:
                    hint = " ".join([eid, attrs.get("contentDescription", ""), attrs.get("text", ""),
                                     attrs.get("src", ""), attrs.get("srcCompat", "")])
                    hint = re.sub(r"[_\-/@.]", " ", re.sub(r"([a-z])([A-Z])", r"\1 \2", hint)).lower()
                    # An ImageView is often decorative, not a tappable control.
                    # Only treat it as a close button if explicitly clickable.
                    interactive = (tl not in {"imageview", "appcompatimageview", "shapeableimageview"}
                                   or attrs.get("clickable", "").lower() == "true")
                    if interactive and ((not STRICT_CLOSE_ONLY) or CLOSE_RX.search(hint)):
                        what = " and ".join(f"{k} is set to tiny dimension ({v})" for k, v in dims.items())
                        add("DP-04", f"{what}; comfortable touch size is ~48dp", tag, eid, idx,
                            kind="dims", dims=dims)

            # ── DP-14: pre-ticked tracking switches ──
            if tl in DP14_TAGS:
                pre = (attrs.get("checked", "").lower() == "true"
                       or attrs.get("defaultValue", "").lower() == "true")
                if pre:
                    hay = [v for _, v in texts] + [re.sub(r"[_\-]", " ", eid), re.sub(r"[_\-]", " ", attrs.get("key", ""))]
                    hits = [kw for kw, rx in DP14_KEYWORDS if any(rx.search(h) for h in hay)]
                    if hits:
                        kws = ", ".join(f"'{k}'" for k in hits)
                        add("DP-14", f"Switched ON by default (checked=true) and matched keyword {kws}",
                            tag, eid, idx, kind="pre", hits=hits)
    except Exception:
        stats["unreadable"] += 1
    return findings


def component_preview(path, finding, strings, dimens):
    """Conservative static renderer: dimensions in dp, no invented screen content."""
    try:
        root = ET.parse(path).getroot()
        nodes = list(root.iter())
        target = nodes[finding['node_index']]
        parents = {c:p for p in nodes for c in p}
        parent = parents.get(target, root)
        siblings = list(parent)
        if target in siblings:
            index = siblings.index(target)
            start = max(0, index - 12)
            siblings = siblings[start:start + 25]
        def describe(n, depth=0):
            a = {k:resolve(v, strings, dimens) for k,v in local_attrs(n.attrib).items()}
            return {'tag':short_tag(n.tag), 'a':a, 'target':n is target,
                    'children':[describe(c,depth+1) for c in (siblings if depth == 0 and n is not target else list(n)[:12])] if depth<2 else []}
        return describe(parent)
    except Exception:
        return None


def layout_svg(preview):
    """Render the stored component hierarchy using bounded, readable boxes."""
    import textwrap

    width = 380
    padding = 12
    parts = []
    found = False
    schematic = False

    def dimension(value):
        match = re.fullmatch(r'(\d+(?:\.\d+)?)(?:dp|dip)', value or '')
        return min(1000, float(match[1])) if match else None

    def color(value, default):
        return value if re.fullmatch(r'#[0-9a-fA-F]{6}', value or '') else default

    def label(node, attrs):
        value = next((attrs[k] for k in TEXT_ATTRS if attrs.get(k)
                      and not attrs[k].startswith(('@', '?'))), '')
        if node['tag'].rsplit('.', 1)[-1] in ('CheckBox', 'Switch', 'RadioButton'):
            state = attrs.get('checked')
            if state in ('true', 'false'):
                return f"{value} · {'On' if state == 'true' else 'Off'}" if value else (
                    'On' if state == 'true' else 'Off'
                )
        return value

    def visible_match(node):
        return node.get('target') or any(visible_match(child) for child in node.get('children', []))

    def draw(node, x, y, available):
        nonlocal found, schematic
        attrs = node['a']
        target = node['target']
        hidden = attrs.get('visibility') in ('gone', 'invisible')
        if hidden and not visible_match(node):
            return y
        if hidden:
            schematic = True
        children = node['children']
        text = label(node, attrs)
        if hidden:
            text = f"{text or element_word(node['tag'])} (hidden in XML)"
        declared_w = dimension(attrs.get('layout_width'))
        declared_h = dimension(attrs.get('layout_height'))
        compact = not children and declared_w is not None and declared_h is not None and (
            declared_w < 44 or declared_h < 28
        )
        box_width = min(available, max(1, declared_w)) if compact else available
        font_size = 14
        line_height = 20
        lines = textwrap.wrap(' '.join(text.split()), width=max(1, int((available - 20) / 14)))
        if not lines and not children and not compact:
            lines = [element_word(node['tag']).capitalize()]
        text_height = len(lines) * line_height
        box_height = max(1, declared_h) if compact else max(34, text_height + 14)
        background = color(attrs.get('background'), '#f1f5f9' if children else '#e8edf3')
        outline = '#dc2626' if target else '#94a3b8'
        box_index = len(parts)
        parts.append('')
        line_y = y + box_height + 17 if compact else y + 19
        for index, line in enumerate(lines):
            text_color = '#172b40'
            parts.append(f'<text x="{x+9}" y="{line_y + index*line_height}" '
                         f'font-family="sans-serif" font-size="{font_size}" fill="{text_color}">{esc(line)}</text>')
        bottom = y + box_height + (text_height + 5 if compact and lines else 0)
        if children:
            if short_tag(node['tag']) != 'LinearLayout' or attrs.get('orientation') != 'vertical':
                schematic = True
            cursor = y + (box_height if lines else 12)
            for child in children:
                next_y = draw(child, x + padding, cursor, available - 2 * padding)
                if next_y > cursor:
                    cursor = next_y + 8
            bottom = max(bottom, cursor + 4)
            box_height = bottom - y
        parts[box_index] = (
            f'<rect x="{x}" y="{y}" width="{box_width}" height="{box_height}" rx="{1 if compact else 5}" '
            f'fill="{background}" stroke="{outline}" stroke-width="{2 if target else 1}"/>'
        )
        if target:
            found = True
        return bottom

    if not visible_match(preview):
        return None, ''
    height = draw(preview, padding, padding, width - 2 * padding) + padding
    if not found:
        return None, ''
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
           f'viewBox="0 0 {width} {height}">' + ''.join(parts) + '</svg>')
    if preview.get('component_only'):
        note = 'Matched element illustration. The red outline marks the element.'
    elif schematic:
        note = 'Simplified layout from XML. Items are arranged for readability, with the match outlined in red.'
    else:
        note = 'Estimated layout from XML. The red outline marks the matched element.'
    return svg, note


def show_preview(finding):
    preview = finding.get("preview")
    svg, note = layout_svg(preview) if preview else (None, "")
    if not svg:
        extra = finding.get("extra") or {}
        label = extra.get("snippet") or friendly_name(finding.get("eid", "")) or element_word(finding.get("tag"))
        svg, note = layout_svg({
            "tag": finding.get("tag") or "View",
            "a": {"text": label, **(extra.get("dims") or {})},
            "target": True,
            "children": [],
            "component_only": True,
        })
    st.image(svg)
    st.caption(note)


def scan_app(app, app_dir):
    strings, dimens = load_resources(app_dir)
    category, category_evidence = classify_app(app, app_dir, strings)
    stats = defaultdict(int)
    findings = []
    for cur, dnames, fnames in os.walk(app_dir):
        dnames[:] = [d for d in dnames if d.lower() not in JUNK_PATH_PARTS]
        rel_dir = os.path.relpath(cur, app_dir).replace("\\", "/")
        parts = [] if rel_dir == "." else rel_dir.split("/")
        if any(p.lower().startswith(RESOURCE_DIR_PREFIXES) for p in parts):
            continue
        for f in sorted(fnames):
            if not f.lower().endswith(".xml") or f == "AndroidManifest.xml":
                continue
            rel = "/".join(parts + [f])
            findings += scan_file(os.path.join(cur, f), rel, app, category, strings, dimens, stats)
    for finding in findings:
        filename = finding["location"].split(" › ", 1)[0].lower()
        finding["sdk_component_hint"] = bool(re.search(r"(?:sdk_|pob_monitor|admob_|google_ads|facebook_ads)", filename))
        finding["preview"] = component_preview(os.path.join(app_dir, finding["location"].split(" › ",1)[0]), finding, strings, dimens) or finding.get("preview")
    findings.sort(key=lambda x: (SEV_RANK[x["severity"]], x["code"], x["location"]))
    return {"app": app, "category": category, "category_evidence": category_evidence, "findings": findings,
            "rating": rate_app(findings), "stats": dict(stats)}


# ─────────────────────────────────────────────────────────────────────────────
# 6. REPORTING (CSV + HTML)
# ─────────────────────────────────────────────────────────────────────────────
def write_csv(results, path):
    with open(path, "wb") as fh:
        fh.write(create_csv_bytes(results))


def badge(sev):
    bg, fg = SEV_STYLE[sev]
    return (f"<span style='background:{bg};color:{fg};padding:2px 10px;border-radius:12px;"
            f"font-size:12px;font-weight:700;white-space:nowrap'>{sev} severity</span>")


def verdict_text(r):
    n_types = len({f["code"] for f in r["findings"]})
    n_high = len({f["code"] for f in r["findings"] if f["severity"] == "High"})
    if r["rating"] == "SAFE":
        return "No predefined indicators were detected in the XML screens checked; this is not a guarantee of safety."
    if r["rating"] == "MILD RISK":
        return (f"We found {n_types} minor kind{'s' if n_types != 1 else ''} of pressure tactic. "
                "Review the findings to understand the context.")
    extra = f", {n_high} of them involving money, ads or personal data" if n_high else ""
    return (f"We found {n_types} potential indicator categor{'ies' if n_types != 1 else 'y'}{extra}. "
            "Review the findings carefully; these are potential indicators, not proof of harmful behavior.")


def render_card(r):
    label, accent, soft = RATING_STYLE[r["rating"]]
    groups = defaultdict(list)
    for f in r["findings"]:
        groups[f["code"]].append(f)
    ordered = sorted(groups.items(), key=lambda kv: (SEV_RANK[RULES[kv[0]]["severity"]], kv[0]))

    parts = [f"""
<div style="background:#fff;border:1px solid #e0e0e0;border-left:8px solid {accent};border-radius:12px;
            padding:18px 20px;margin:16px 0;box-shadow:0 2px 6px rgba(0,0,0,.06)">
  <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between">
    <div>
      <div style="font-size:20px;font-weight:800;color:#1f2933">📱 {esc(r['app'])}</div>
      <div style="margin-top:4px"><span style="background:#eceff1;color:#455a64;padding:2px 10px;
           border-radius:12px;font-size:12px;font-weight:600">{esc(r['category'])}</span>
           <span style="color:#78909c;font-size:12px;margin-left:6px">{r['stats'].get('files', 0)} screens checked</span></div>
    </div>
    <div style="background:{soft};color:{accent};border:2px solid {accent};padding:8px 18px;
         border-radius:24px;font-weight:800;font-size:16px">{label}</div>
  </div>
  <p style="margin:12px 0 4px;color:#37474f;font-size:15px;line-height:1.5">{esc(verdict_text(r))}</p>"""]

    if ordered:
        parts.append(f"<div style='color:#607d8b;font-size:13px;margin-bottom:8px'>"
                     f"{len(ordered)} kind(s) of pattern · {len(r['findings'])} spot(s) in total. "
                     f"Tap a pattern to see exactly where it was found.</div>")
    for code, items in ordered:
        rule = RULES[code]
        n = len(items)
        li = ""
        for k, i in enumerate(items, 1):
            where, found = friendly_finding(i)
            li += (f"<li style='margin:12px 0;padding:10px 12px;background:#fff;border:1px solid #eceff1;"
                   f"border-radius:8px;list-style:none'>"
                   f"<div style='font-weight:700;color:#455a64;font-size:12px;margin-bottom:4px'>EXAMPLE {k} OF {n}</div>"
                   f"<div>📍 <b>Where:</b> {where}</div>"
                   f"<div style='margin-top:4px'>🔎 <b>What we found:</b> {found}</div>"
                   f"<div style='margin-top:6px;color:#90a4ae;font-size:11px'>🔧 For reference: "
                   f"<code style='background:#f1f3f5;padding:1px 4px;border-radius:4px'>{esc(i['location'])}</code></div></li>")
        parts.append(f"""
  <details style="border:1px solid #eceff1;border-radius:8px;padding:10px 14px;margin:8px 0;background:#fafbfc">
    <summary style="cursor:pointer;font-weight:700;color:#263238;font-size:15px">
      {esc(rule['name'])} &nbsp;{badge(rule['severity'])}
      <i style="font-weight:400;color:#78909c;font-size:13px"> ({n} occurrence{'s' if n != 1 else ''} detected)</i>
    </summary>
    <div style="margin-top:10px;padding:10px 12px;background:#fff;border-radius:8px;border:1px dashed #cfd8dc;
                color:#37474f;font-size:14px;line-height:1.5">
      <b>👪 What this means for your child:</b> {esc(PARENT_INFO[code])}</div>
    <ul style="padding:0;margin:10px 0 2px;color:#263238;font-size:14px;line-height:1.5">{li}</ul>
  </details>""")
    notes = []
    if r["stats"].get("binary"):
        notes.append(f"{r['stats']['binary']} file(s) were unreadable binary XML (decode the APK with apktool first)")
    if r["stats"].get("fallback"):
        notes.append(f"{r['stats']['fallback']} file(s) had formatting problems and were read in a simpler way")
    if r["stats"].get("unreadable"):
        notes.append(f"{r['stats']['unreadable']} file(s) could not be read")
    if notes:
        parts.append(f"<div style='color:#8d6e63;font-size:12px;margin-top:8px'>⚠️ {esc('; '.join(notes))}.</div>")
    parts.append("</div>")
    return "".join(parts)


def tile(num, label, color):
    return (f"<div style='flex:1;min-width:120px;background:#fff;border-radius:12px;padding:14px;"
            f"text-align:center;border-top:5px solid {color};box-shadow:0 1px 4px rgba(0,0,0,.08)'>"
            f"<div style='font-size:30px;font-weight:800;color:{color}'>{num}</div>"
            f"<div style='font-size:13px;color:#546e7a'>{label}</div></div>")


def build_html(results):
    counts = {k: sum(1 for r in results if r["rating"] == k) for k in RATING_STYLE}
    total_files = sum(r["stats"].get("files", 0) for r in results)
    now = datetime.datetime.now().strftime("%d %b %Y, %H:%M")
    cards = "".join(render_card(r) for r in sorted(
        results, key=lambda r: (RATING_ORDER[r["rating"]], -len(r["findings"]), r["app"].lower())))

    legend = "".join(
        f"<li style='margin:4px 0'><b style='color:{RATING_STYLE[k][1]}'>{RATING_STYLE[k][0]}</b> – {t}</li>"
        for k, t in [("UNSAFE", "a high-severity indicator or at least 3 counted indicators were detected."),
                     ("MILD RISK", "1–2 counted indicators were detected, with no high-severity indicator."),
                     ("SAFE", "no predefined indicators were detected in the checked XML.")])
    advice = ""
    if counts["UNSAFE"] or counts["MILD RISK"]:
        advice = """
  <div style="background:#e3f2fd;border-radius:12px;padding:14px 18px;margin:16px 0;color:#0d47a1;font-size:14px;line-height:1.6">
    <b>💡 What you can do:</b> turn on a password/fingerprint for purchases in your app store, switch off
    personalised ads in your child’s device settings, check subscriptions regularly, and talk to your child about
    why games sometimes “beg” or rush them.</div>"""

    return f"""
<div style="font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;background:#f4f6f8;
            color:#263238;padding:22px;border-radius:16px;max-width:980px">
  <div style="font-size:26px;font-weight:800">🕵️ Children’s App Safety Report</div>
  <div style="color:#607d8b;font-size:13px;margin:4px 0 16px">Generated {now} · automated scan of app screen layouts</div>
  <div style="display:flex;flex-wrap:wrap;gap:12px">
    {tile(len(results), "apps scanned", "#455a64")}
    {tile(counts["UNSAFE"], "🔴 unsafe", "#c62828")}
    {tile(counts["MILD RISK"], "🟡 mild risk", "#f9a825")}
    {tile(counts["SAFE"], "🟢 safe", "#2e7d32")}
    {tile(total_files, "screens checked", "#6d4c41")}
  </div>
  <div style="background:#fff8e1;border-left:6px solid #f9a825;border-radius:12px;padding:12px 18px;margin:16px 0;
              font-size:14px;color:#4e342e;line-height:1.5">
    <b>💡 What are “dark patterns”?</b> Design features that may push children into spending money, sharing
    data, watching ads or staying longer than intended. This tool flags possible indicators in decoded app screens.</div>
  <div style="background:#fff;border-radius:12px;padding:12px 18px;margin:16px 0;font-size:14px;color:#37474f;line-height:1.5">
    <b>How to read this report</b><ul style="padding-left:20px;margin:6px 0 0">{legend}</ul>
    <div style="margin-top:8px;color:#546e7a">Each trick lists <b>examples</b>: <b>📍 Where</b> = the app screen and the
    exact button, picture or text involved; <b>🔎 What we found</b> = what is wrong with it, in plain words.</div></div>
  {advice}
  {cards}
  <div style="color:#78909c;font-size:12px;line-height:1.5;margin-top:14px">
    ℹ️ This is an automated check of the app’s screen designs only. It cannot see ads loaded from the internet,
    in-game events, or purchases decided on a company’s servers, so “SAFE” means “nothing found”, not a guarantee.
    A match on a word (for example “stars” or “please”) can occasionally be harmless — the exact text is shown so you can judge.</div>
</div>"""




# ─────────────────────────────────────────────────────────────────────────────
# STREAMLIT APPLICATION LAYER
# ─────────────────────────────────────────────────────────────────────────────
import io
import hashlib
if __name__ == "__main__":
    import streamlit as st

    st.set_page_config(page_title="Children's App Safety Audit", page_icon="🛡️", layout="wide", initial_sidebar_state="collapsed")

APP_CSS = """
<style>
.stApp {background: #f5f7fb; color:#1c2940;}
.block-container {max-width:1150px; padding-top:2rem; padding-bottom:3rem;}
.hero {padding:26px 30px;border-radius:20px;background:linear-gradient(115deg,#17324e,#276a78);color:white;margin-bottom:20px;}
.hero h1 {color:white;font-size:2.05rem;margin:0 0 6px;}
.hero p {color:#e0eef2;margin:0;}
.info-panel {background:#fff;border:1px solid #e4eaf0;border-radius:14px;padding:18px 22px;margin:12px 0;line-height:1.65;}
.status {padding:10px 14px;border-radius:12px;font-weight:700;display:inline-block;margin:6px 0;}
.status-safe {background:#e4f6e8;color:#166534;}
.status-mild {background:#fff3d4;color:#875500;}
.status-unsafe {background:#fee5e5;color:#a21b27;}
.parent-card {background:#fff;border:1px solid #e0e6eb;border-radius:12px;padding:18px 20px;margin:12px 0;color:#263238;line-height:1.6;}
.parent-note {border-radius:10px;padding:14px 18px;margin:12px 0;color:#263238;line-height:1.6;}
.small-note {font-size:.88rem;color:#586879;}
div[data-testid="stMetric"] {background:white;border:1px solid #e4eaf0;border-radius:14px;padding:15px;}
</style>
"""



def create_csv_bytes(results):
    buf = io.StringIO(newline="")
    cols = ["AppName", "Category", "ChecklistCode", "PatternName", "Severity", "Details", "Location", "SafetyRating",
            "XMLFilesScanned", "FallbackParsedFiles", "BinaryXMLSkipped", "UnreadableXMLFiles", "CategoryBasis", "PossibleSDKComponent"]
    writer = csv.writer(buf)
    writer.writerow(cols)
    for r in results:
        stats = r["stats"]
        coverage = [stats.get(k, 0) for k in ("files", "fallback", "binary", "unreadable")] + [r.get("category_evidence", "Unknown")]
        if not r["findings"]:
            writer.writerow([r["app"], r["category"], "", "No violations found", "None",
                             "No flagged design patterns in scanned layouts", "", r["rating"]] + coverage + [""])
        for f in r["findings"]:
            writer.writerow([r["app"], r["category"], f["code"], f["name"], f["severity"],
                             f["details"], f["location"], r["rating"]] + coverage + [bool(f.get("sdk_component_hint"))])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def create_html_bytes(results):
    page = build_html(results)
    doc = ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
           "<meta name='viewport' content='width=device-width,initial-scale=1'>"
           "<title>Children’s App Safety Report</title></head>"
           "<body style='margin:0;padding:16px;background:#e9edf1'>" + page + "</body></html>")
    return doc.encode("utf-8")


def read_app_identity(app_dir):
    """Read identity from a decoded manifest beside the app resources."""
    identities = set()
    for directory in (app_dir, os.path.join(app_dir, "resources")):
        manifest = os.path.join(directory, "AndroidManifest.xml")
        if not os.path.isfile(manifest):
            continue
        try:
            root = ET.parse(manifest).getroot()
        except Exception:
            continue
        if root.tag != "manifest":
            continue
        package = root.get("package", "").strip()
        if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+", package):
            continue
        code = root.get(f"{{{ANDROID_NS}}}versionCode", "").strip()
        name = root.get(f"{{{ANDROID_NS}}}versionName", "").strip()
        major = root.get(f"{{{ANDROID_NS}}}versionCodeMajor", "").strip()
        if re.fullmatch(r"[0-9]{1,10}", code) and int(code) <= 0xffffffff:
            if re.fullmatch(r"[0-9]{1,10}", major) and int(major) <= 0xffffffff:
                code = str((int(major) << 32) | int(code))
            else:
                code = str(int(code))
        else:
            code = ""
        version = code or (name if len(name) <= 100 and not name.startswith(("@", "?")) else "")
        identities.add((package, version))
    if len(identities) != 1:
        return {}
    package, version = identities.pop()
    return {"package": package, "version": version}


def audit_uploaded_files(uploaded_files, progress=None):
    results, messages, used_names = [], [], set()
    with tempfile.TemporaryDirectory(prefix="pediatric_streamlit_") as work:
        for index, upload in enumerate(uploaded_files):
            if progress is not None:
                progress.progress(index / max(1, len(uploaded_files)), text=f"Scanning {upload.name}…")
            try:
                if not upload.name.lower().endswith(".zip"):
                    messages.append(f"{upload.name}: only ZIP files are supported.")
                    continue
                raw = upload.getvalue()
                if len(raw) > MAX_ZIP_BYTES:
                    messages.append(f"{upload.name}: ZIP is larger than the {MAX_ZIP_BYTES // 1024 // 1024} MB limit.")
                    continue
                zp = os.path.join(work, f"input_{index}.zip")
                with open(zp, "wb") as f:
                    f.write(raw)
                dest = os.path.join(work, f"unpacked_{index}")
                os.makedirs(dest, exist_ok=True)
                n = safe_extract(zp, dest)
                if n == 0:
                    messages.append(f"{upload.name}: no readable XML entries were found. Decode the APK resources first.")
                    continue
                stem = os.path.splitext(os.path.basename(upload.name))[0]
                for app_name, app_dir in discover_apps(dest, stem).items():
                    result = scan_app(app_name, app_dir)
                    if not result["stats"].get("files", 0):
                        messages.append(f"{upload.name} / {app_name}: no scan-ready layout XML was found (binary or missing layouts may be the cause).")
                        continue
                    unique, suffix = app_name, 2
                    while unique in used_names:
                        unique, suffix = f"{app_name} ({suffix})", suffix + 1
                    used_names.add(unique)
                    result["app"] = unique
                    result["app_identity"] = read_app_identity(app_dir)
                    result["upload_identity"] = hashlib.sha256(raw).hexdigest() + ":" + app_name
                    for finding in result["findings"]:
                        finding["app"] = unique
                    results.append(result)
                    if result["stats"].get("binary"):
                        messages.append(f"{unique}: {result['stats']['binary']} binary XML files were skipped; decode with JADX or Apktool.")
                    if result["stats"].get("fallback"):
                        messages.append(f"{unique}: {result['stats']['fallback']} malformed XML files used fallback parsing.")
                    if result["stats"].get("unreadable"):
                        messages.append(f"{unique}: {result['stats']['unreadable']} XML files could not be fully parsed.")
            except (zipfile.BadZipFile, zipfile.LargeZipFile):
                messages.append(f"{upload.name}: invalid or unsupported ZIP archive.")
            except (ValueError, OSError, RuntimeError, EOFError) as exc:
                messages.append(f"{upload.name}: scan skipped ({type(exc).__name__}: {str(exc)[:180]}).")
        if progress is not None:
            progress.progress(1.0, text="Scan finished")
    return results, messages


def display_results(results):
    st.subheader("Dark-pattern rule summary")
    st.write("This summary shows **how often each rule matched**. Zero matches do not establish absence of a dark pattern.")
    counts = defaultdict(int)
    apps = defaultdict(set)
    for r in results:
        for f in r["findings"]:
            counts[f["code"]] += 1
            apps[f["code"]].add(r["app"])
    st.dataframe([{"Code": code, "Pattern": rule["name"], "Severity": rule["severity"],
                   "Occurrences": counts[code], "Applications matched": len(apps[code])}
                  for code, rule in RULES.items()], hide_index=True, use_container_width=True)
    st.caption("Counts are heuristic matches, not independently validated dark patterns. Application categories may be inferred and require verification. CSV file counts are per application and repeat on each finding row; aggregate once per app in Power BI. XMLFilesScanned counts non-binary files passed to parsing, including fallback attempts; unreadable counts may overlap. SDK hints are not runtime verification.")
    with st.expander("Assessment methods for all 15 patterns"):
        st.dataframe(assessment_coverage(), hide_index=True, use_container_width=True)
        st.caption("The research CSV retains all rule matches and the existing research scoring for comparability. Parent reports score XML indicators only.")
    st.download_button("Download research CSV", create_csv_bytes(results), CSV_NAME,
                       mime="text/csv", type="primary", use_container_width=True)


def parent_examples(findings):
    """Merge repeated evidence from alternate copies of the same layout."""
    examples = {}
    for finding in findings:
        path = finding.get("location", "").split(" › ", 1)[0]
        screen = re.sub(r"(^|/)layout(?:-[^/]+)?(?=/)", r"\1layout", path.casefold())
        extra = finding.get("extra") or {}
        evidence = " ".join(str(extra.get("snippet") or finding.get("details", "")).casefold().split())
        element = finding.get("eid") or finding.get("location", "").partition(" › ")[2]
        key = (screen, finding.get("tag"), element, evidence,
               tuple(sorted((extra.get("dims") or {}).items())))
        old = examples.get(key)
        if old is None or (finding.get("preview") and not old.get("preview")):
            examples[key] = finding
    return sorted(examples.values(), key=lambda finding: not bool(finding.get("preview")))


def parent_report(result, key_prefix="parent"):
    indicators = [f for f in result["findings"] if ASSESSMENT_METHOD[f["code"]][0] == "XML indicator"]
    risk = rate_app(indicators)
    _, accent, soft = RATING_STYLE[risk]
    label = {"SAFE": "Safe", "MILD RISK": "Moderate risk", "UNSAFE": "Unsafe"}[risk]
    groups = defaultdict(list)
    for f in result["findings"]:
        groups[f["code"]].append(f)
    st.markdown(f'''<div class="parent-card" style="border-left:6px solid {accent}">
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px">
      <h2 style="margin:0;font-size:23px">{esc(result['app'].removesuffix('_layout'))}</h2>
      <span style="background:{soft};color:{accent};border:1px solid {accent};border-radius:20px;padding:7px 14px;font-weight:700">{label}</span></div>
      <p style="margin:12px 0 0">{len({f["code"] for f in indicators})} XML indicator types · {sum(ASSESSMENT_METHOD[code][0] != "XML indicator" for code in groups)} clue types to review</p></div>''', unsafe_allow_html=True)
    st.markdown(
        "💡 **What is a dark pattern?** A design choice that can pressure or steer a child into "
        "doing something they might otherwise avoid, such as making a purchase or sharing information."
    )
    st.markdown(
        "**How to read the risk colors**  \n"
        "🟢 **Safe** — No scored indicators were found in the layouts checked.  \n"
        "🟡 **Moderate risk** — One or two distinct scored indicators, with no high-severity indicator.  \n"
        "🔴 **Unsafe** — At least one high-severity indicator or three distinct scored indicators.  \n"
        "The colors summarize this scan. A child’s experience can vary when using the app."
    )
    if groups:
        st.subheader("What the scanner found")
    ordered = sorted(groups, key=lambda code: (
        ASSESSMENT_METHOD[code][0] != "XML indicator", SEV_RANK[RULES[code]["severity"]], code,
    ))
    for position, code in enumerate(ordered):
        examples = parent_examples(groups[code])
        count = len(examples)
        rule = RULES[code]
        with st.expander(rule["name"], expanded=position == 0):
            st.markdown(badge(rule["severity"]), unsafe_allow_html=True)
            st.markdown("**What this pattern means**")
            st.write(PARENT_INFO[code])
            if ASSESSMENT_METHOD[code][0] != "XML indicator":
                st.caption("Needs review · The scan found a possible clue.")
            index = 0
            if count > 1:
                index = st.selectbox(
                    "See more examples", range(count), key=f"{key_prefix}_example_{code}",
                    format_func=lambda i: f"{i + 1}. {friendly_name(examples[i].get('screen', '')).capitalize() or 'Unnamed layout'}",
                )
            finding = examples[index]
            screen = friendly_name(finding.get("screen", "")).capitalize() or "Unnamed layout"
            st.text(f"Layout: {screen}")
            _, evidence = friendly_finding(finding)
            st.markdown(evidence, unsafe_allow_html=True)
            show_preview(finding)
            if finding.get("sdk_component_hint"):
                st.caption("This element may come from a reusable app or advertising component.")
    st.markdown('''<div class="parent-note" style="background:#e3f2fd;border-left:5px solid #3684b8"><b style="color:#175a86">💡 What you can do</b><ul style="margin:8px 0 0;padding-left:22px"><li>Require a password or fingerprint for purchases.</li><li>Review advertising and privacy settings and check subscriptions regularly.</li><li>Try the app with your child and discuss prompts that pressure them to click, pay or keep playing.</li></ul></div>''', unsafe_allow_html=True)
    with st.expander("What this scan covers"):
        st.caption("The scan checks decoded Android layouts. Delayed controls, repeated interruptions and other live behavior require using the app.")
        st.caption("The risk color uses XML indicators only. Clues that need review and behaviors requiring in-app testing are outside that score.")
        coverage = [
            {"Pattern": row["Pattern"], "What it means": PARENT_INFO[code],
             "Assessment method": row["Assessment method"], "Evidence and limits": row["Evidence and limits"]}
            for code, row in zip(RULES, assessment_coverage())
        ]
        st.dataframe(coverage, hide_index=True, use_container_width=True)
    stats = result["stats"]
    if any(stats.get(k) for k in ("fallback", "binary", "unreadable")):
        st.warning("Some layout files could not be read normally. The check may be incomplete.")
    st.caption("This automated screening examines stored app layouts, not live screens, online ads or actual purchases. Red outlines identify matched elements in approximate reconstructions, not screenshots. Risk thresholds are research-defined.")


def parent_guide():
    with st.expander("📘 How to get your app ready — 6 simple steps", expanded=False):
        st.markdown("""You will need a computer and a copy of the Android app you want to check. You do not need to write any code.

**1. Get a copy of the app (APK)**

An APK is the file used to install an Android app. Think of it as a package containing the app's screens, pictures and instructions. This tool does not check iPhone apps.

Look for an official APK download from the app maker, or use a copy you are allowed to obtain from a trusted source. Google Play usually does not offer an APK download button. If you cannot find a trusted copy, stop rather than use an unfamiliar download site. You do not need to install the APK.

**2. Get the free tool that opens APKs**

Go to the [official JADX download page](https://github.com/skylot/jadx/releases). On Windows, choose the GUI ZIP with JRE included (this means Java is already provided). Unzip it and open the JADX-GUI application. Keep your antivirus enabled.

**3. Open your child's app in JADX**

Click **File → Open file**, choose the APK you downloaded and wait for it to load. Then choose **File → Save all** (or the equivalent export option) and save everything into a new folder.

**4. Find the screen design files**

Open the folder you just saved. Look for **resources**, then **res**. The folders named **layout** and **values** contain screen designs and supporting information. Keep the entire res folder together so that the checker can read both. If there is no layout folder or readable layout XML, this tool may not support the app.

**5. Make a ZIP file**

In JADX's exported **resources** folder, select both **res** and **AndroidManifest.xml**. Right-click your selection and choose **Compress to ZIP file** (or **Send to → Compressed folder** on Windows). Name the ZIP after the app. The manifest lets the publication form fill in the package ID and version. A ZIP containing just **res** still works for scanning.

**6. Check the app**

Upload your ZIP below and click **Scan application**. You will see a simple explanation of any potential concerns and an estimated picture of the matching control, when available.

🔒 **Privacy:** Only upload files you have permission to share. The checker runs online, so do not upload private or confidential files.""")


def database_connection():
    import database
    return database.connect(st.secrets["MONGODB_URI"])


def saved_assessments():
    import database
    st.subheader("🔍 Search previously scanned apps")
    st.caption("Research assessments of specific Android versions, not a guarantee of safety. Search by app name or package ID.")
    query = st.text_input("App name or package ID", key="saved_query")
    if not query.strip(): return
    try:
        db = database_connection()
        matches = database.search(db, query)
        if not matches:
            st.info("No saved assessment found. You can scan the app below.")
            return
        selected = st.selectbox("Available assessments (newest first)", range(len(matches)), format_func=lambda i: f"{matches[i]['name']} · {matches[i]['package']} · version {matches[i]['version']} · {matches[i]['scanned_at']:%Y-%m-%d}")
        scan = matches[selected]
        st.caption(f"Scanner version: {scan['scanner_version']} · Saved assessment")
        parent_report(database.load_result(db, scan), key_prefix=f"saved_{scan['_id']}")
        parent_observations(db, scan)
    except Exception:
        st.warning("Saved assessments are currently unavailable. You can still scan an app below.")


def publish_assessment(results):
    import database
    import hmac
    with st.expander("🔒 Research administrator — publish assessment"):
        try:
            expected = str(st.secrets["RESEARCH_ADMIN_PASSWORD"])
        except Exception:
            st.caption("Publishing has not been configured.")
            return
        password = st.text_input("Research administrator password", type="password", key="publish_password")
        if not expected or not hmac.compare_digest(password.encode(), expected.encode()): return
        idx = st.selectbox("Select scanned application", range(len(results)), format_func=lambda i: results[i]['app'], key="publish_idx")
        with st.form("publish_form"):
            title = st.text_input("Verified application name", value=results[idx]['app'])
            package = st.text_input("Verified Android package ID")
            version = st.text_input("Verified APK version or version code")
            approved = st.checkbox("I verified the app identity and have permission to publish this derived assessment.")
            submit = st.form_submit_button("Save assessment to database")
        if submit:
            if not approved:
                st.warning("Confirm identity and publication permission first.")
                return
            try:
                database.save_result(database_connection(), results[idx], package, version, title)
                st.success("Assessment saved.")
            except ValueError:
                st.error("Check the package ID, app name and version.")
            except Exception:
                st.error("Database write failed. The scan remains available for CSV export.")


def batch_publish_error(exc):
    """Give the researcher an actionable error without exposing connection details."""
    code = getattr(exc, "code", None)
    kind = type(exc).__name__
    if code in (13, 18, 8000):
        return f"MongoDB rejected the credentials or write permissions (code {code})."
    if code == 11000:
        return "MongoDB rejected a duplicate key (code 11000). Check the collection indexes."
    if code == 121:
        return "A MongoDB collection rejected the record under its validation rules (code 121)."
    if kind in {"NetworkTimeout", "AutoReconnect", "ServerSelectionTimeoutError"}:
        return f"The database connection was interrupted ({kind})."
    if isinstance(exc, ValueError) and str(exc) in {
        "Provide a valid package ID, version and app name.",
        "No scan-ready XML.",
        "Invalid APK SHA-256.",
    }:
        return str(exc)
    return f"Unexpected publish error ({kind}" + (f", code {code}" if isinstance(code, int) else "") + ")."


def publish_batch(results):
    import database
    import hmac
    from inspect import signature

    with st.expander("Publish selected assessments to Parent Search"):
        try:
            expected = str(st.secrets["RESEARCH_ADMIN_PASSWORD"])
        except Exception:
            st.caption("Publishing has not been configured.")
            return
        password = st.text_input("Research administrator password", type="password", key="batch_password")
        if not expected or not hmac.compare_digest(password.encode(), expected.encode()):
            return

        manifest = st.file_uploader("Dataset manifest CSV or pilot CSV", type=["csv"], key="publish_manifest")
        if manifest is None:
            st.caption("Upload the dataset manifest to match app names, package IDs and APK versions.")
            return
        try:
            rows = list(csv.DictReader(io.StringIO(manifest.getvalue().decode("utf-8-sig"))))
            identities = {}
            ambiguous = set()
            for row in rows:
                package = (row.get("pkg_name") or row.get("PackageName") or "").strip()
                version = (row.get("vercode") or row.get("Version") or "").strip()
                title = (row.get("app_title") or row.get("AppTitle") or package).strip()
                sha256 = (row.get("sha256") or row.get("SHA256") or "").strip().lower()
                if not package or not version or not title or not re.fullmatch(r"[0-9a-f]{64}", sha256):
                    continue
                keys = {sha256, (row.get("Folder") or "").strip().casefold()}
                # Match folders generated by the earlier pilot renaming block.
                original_title = row.get("app_title") or row.get("AppTitle") or ""
                pilot_title = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", original_title).strip(" .")
                pilot_title = (pilot_title or "App")[:45].strip()
                pilot_id = package if re.fullmatch(r"[a-zA-Z0-9_.-]{1,65}", package) else sha256[:10]
                keys.add(f"{pilot_title} [{pilot_id}]".casefold())
                identity = (package, version, title, sha256)
                for key in keys - {""}:
                    if key in identities and identities[key] != identity:
                        ambiguous.add(key)
                    identities[key] = identity
        except (UnicodeError, csv.Error):
            st.error("Could not read the manifest CSV.")
            return

        matched = {}
        for idx, result in enumerate(results):
            key = result["app"].casefold()
            if key in identities and key not in ambiguous:
                matched[idx] = identities[key]
        st.caption(f"{len(matched)} of {len(results)} scanned apps matched a package and APK version.")
        if not matched:
            return
        with st.form("publish_batch_form"):
            selected = st.multiselect(
                "Apps to publish", list(matched),
                format_func=lambda i: f"{matched[i][2]} · {matched[i][0]} · version {matched[i][1]}",
            )
            approved = st.checkbox("I verified the selected app identities and have permission to publish these assessments.")
            submit = st.form_submit_button("Publish selected assessments")
        if not submit:
            return
        if not selected or not approved:
            st.warning("Select at least one app and confirm publication.")
            return
        if "sha256" not in signature(database.save_result).parameters:
            st.error("Streamlit is using an older database.py. Install both files from the update in the same project folder, then fully restart Streamlit.")
            return
        try:
            db = database_connection()
        except Exception as exc:
            st.error("Could not connect to MongoDB. " + batch_publish_error(exc))
            return
        failures = defaultdict(list)
        for idx in selected:
            package, version, title, sha256 = matched[idx]
            try:
                database.save_result(db, results[idx], package, version, title, sha256=sha256)
            except Exception as exc:
                failures[batch_publish_error(exc)].append(f"{title} ({package})")
        failed = sum(len(items) for items in failures.values())
        if failed < len(selected):
            st.success(f"{len(selected) - failed} of {len(selected)} selected assessments are available in Parent Search.")
        for reason, items in failures.items():
            st.error(f"{len(items)} assessments failed. {reason}")
            with st.expander("Affected apps"):
                for item in items:
                    st.text(item)
        if failed:
            st.caption("After resolving the error, retry publishing from these scan results.")


PARENT_REVIEW_CSS = """
<style>
.parent-review-card {
    display:flex; align-items:flex-start; justify-content:space-between;
    gap:12px 20px; flex-wrap:wrap; padding:14px 16px; margin-bottom:8px;
    border:1px solid #dbe6ef; border-radius:12px; background:#fff;
}
.parent-review-body { flex:1 1 15rem; min-width:0; color:#23364a; }
.parent-review-body strong { color:#155470; }
.parent-review-body p { margin:5px 0 0; white-space:pre-wrap; overflow-wrap:anywhere; }
.parent-review-rating {
    display:flex; align-items:center; gap:8px; white-space:nowrap;
    padding:4px 9px; border-radius:9px; background:#fff6d8; color:#634600;
}
.parent-review-rating .stars { color:#986300; letter-spacing:1px; font-size:18px; }
[class*="st-key-parent_star_rating_"] [role="radiogroup"] { gap:5px; flex-wrap:wrap; }
[class*="st-key-parent_star_rating_"] [role="radiogroup"] > label {
    position:relative; margin:0; padding:0 10px; min-height:44px;
    border:1px solid #cfdae6; border-radius:8px; background:#fff;
}
[class*="st-key-parent_star_rating_"] [role="radiogroup"] > label > div:first-child:not(:last-child) {
    position:absolute; opacity:0;
}
[class*="st-key-parent_star_rating_"] [role="radiogroup"] > label:not(:last-of-type) p {
    font-size:0; line-height:1;
}
[class*="st-key-parent_star_rating_"] [role="radiogroup"] > label:not(:last-of-type) p::before {
    content:'☆'; color:#52677d; font-size:26px;
}
[class*="st-key-parent_star_rating_"] [role="radiogroup"] > label:not(:last-of-type):has(input:checked),
[class*="st-key-parent_star_rating_"] [role="radiogroup"] > label:has(~ label:not(:last-of-type) input:checked) {
    background:#fff6d8; border-color:#e3b24d;
}
[class*="st-key-parent_star_rating_"] [role="radiogroup"] > label:not(:last-of-type):has(input:checked) p::before,
[class*="st-key-parent_star_rating_"] [role="radiogroup"] > label:has(~ label:not(:last-of-type) input:checked) p::before {
    content:'★'; color:#b37800;
}
[class*="st-key-parent_star_rating_"] [role="radiogroup"] > label:hover { border-color:#b37800; }
[class*="st-key-parent_star_rating_"] [role="radiogroup"] > label:has(input:focus-visible) {
    outline:2px solid #176b87; outline-offset:2px;
}
</style>
"""


def parent_star_rating(key):
    st.markdown(PARENT_REVIEW_CSS, unsafe_allow_html=True)
    with st.container(key=f"parent_star_rating_{key}"):
        return st.radio(
            "Parent experience rating (optional)", (1, 2, 3, 4, 5, None),
            index=5, horizontal=True, key=f"{key}_rating",
            format_func=lambda value: ("No rating" if value is None else
                                       f"{value} {'star' if value == 1 else 'stars'}"),
        )


def parent_observation_card(item):
    rating = item.get("rating")
    rating_html = ""
    if type(rating) is int and 1 <= rating <= 5:
        stars = "★" * rating + "☆" * (5 - rating)
        rating_html = (
            f'<div class="parent-review-rating"><span class="stars" aria-hidden="true">{stars}</span>'
            f'<strong aria-label="Parent rating {rating} out of 5">{rating}/5</strong></div>'
        )
    comment = item.get("comment")
    heading = "Parent comment" if comment else "Parent rating"
    comment_html = f"<p>{esc(comment)}</p>" if comment else ""
    st.markdown(
        '<div class="parent-review-card"><div class="parent-review-body">'
        f'<strong>{heading}</strong>{comment_html}</div>{rating_html}</div>',
        unsafe_allow_html=True,
    )


def parent_observations(db, scan):
    import database

    st.subheader("Parent observations")
    st.caption(f"Experiences shared by parents using app version {scan['version']}.")
    st.markdown(PARENT_REVIEW_CSS, unsafe_allow_html=True)
    observations = database.list_observations(db, scan)
    if observations:
        for item in observations:
            parent_observation_card(item)
    else:
        st.info("No parent reviews have been published for this version yet.")
    with st.form(f"parent_observation_{scan['_id']}", clear_on_submit=True):
        st.markdown("#### Share your experience")
        comment = st.text_area("What did you notice while using the app?", max_chars=1000)
        rating = parent_star_rating(f"observation_{scan['_id']}")
        if st.form_submit_button("Submit observation for review", type="primary"):
            try:
                database.submit_observation(db, scan["_id"], comment, rating if isinstance(rating, int) else None)
                st.success("Your observation was submitted for review.")
            except ValueError as exc:
                st.warning(str(exc))
            except Exception as exc:
                st.error(batch_publish_error(exc))


def review_parent_observations(db):
    import database

    st.markdown("#### Parent observations awaiting review")
    pending = {item["_id"]: item for item in database.list_observations(db)}
    if not pending:
        st.caption("No pending observations.")
        return
    key = st.selectbox("Observation", list(pending), format_func=lambda i: (
        f"{pending[i]['name']} · {pending[i]['package']} · version {pending[i]['version']} "
        f"· {i[:8]}"
    ))
    item = pending[key]
    if item.get("rating") is not None:
        st.caption(f"Parent experience rating · {item['rating']} / 5")
    if item.get("comment"):
        st.text(item["comment"])
    approve, reject = st.columns(2)
    if approve.button("Approve observation", key=f"approve_observation_{key}"):
        if database.moderate_observation(db, key, True):
            st.success("Observation published.")
    if reject.button("Reject observation", key=f"reject_observation_{key}"):
        if database.moderate_observation(db, key, False):
            st.info("Observation rejected.")


def request_publication(result):
    import database

    identity = result.get("app_identity", {})
    form_key = f"parent_publication_{result.get('upload_identity', result['app'])}"
    with st.container(border=True):
        st.subheader("Help other parents")
        st.caption("A researcher reviews the assessment before it appears in Parent Search.")
        if identity.get("package") and identity.get("version"):
            st.caption("Package ID and version were read from the uploaded manifest. Check them before submitting.")
        else:
            st.caption("To fill in missing details automatically, upload a ZIP with the decoded AndroidManifest.xml alongside res. You can also enter them here.")
        with st.form(form_key):
            title = st.text_input("App name", value=result["app"], key=f"{form_key}_title")
            package = st.text_input("Android package ID", value=identity.get("package", ""), key=f"{form_key}_package")
            version = st.text_input("APK version or version code", value=identity.get("version", ""), key=f"{form_key}_version")
            comment = st.text_area("What did you notice while using the app? (optional)", max_chars=1000)
            rating = parent_star_rating(form_key)
            consent = st.checkbox("I agree to share this assessment and my contribution for review and possible publication.")
            submitted = st.form_submit_button("Request publication", type="primary")
        if not submitted:
            return
        if not consent:
            st.warning("Please confirm that you agree to share this assessment.")
            return
        try:
            db = database_connection()
            scan_id = database.save_result(db, result, package, version, title, request=True)
            if comment.strip() or isinstance(rating, int):
                try:
                    database.submit_observation(db, scan_id, comment, rating if isinstance(rating, int) else None)
                except Exception as exc:
                    st.warning("Assessment submitted. The observation could not be saved. Retry with the same app details.")
                    st.error(batch_publish_error(exc))
                    return
            st.success("Publication request submitted for review.")
        except Exception as exc:
            st.error(batch_publish_error(exc))


def review_publication_requests():
    import database
    import hmac

    with st.expander("Review parent assessments and observations"):
        try:
            expected = str(st.secrets["RESEARCH_ADMIN_PASSWORD"])
        except Exception:
            st.caption("Research administrator access has not been configured.")
            return
        password = st.text_input("Research administrator password", type="password", key="review_parent_password")
        if not expected or not hmac.compare_digest(password.encode(), expected.encode()):
            return
        try:
            db = database_connection()
            pending = database.pending_requests(db)
            if not pending:
                st.info("No pending publication requests.")
                review_parent_observations(db)
                return
            choices = {scan["_id"]: scan for scan in pending}
            chosen = st.selectbox(
                "Pending assessment", list(choices),
                format_func=lambda key: f"{choices[key]['name']} · {choices[key]['package']} · {choices[key]['version']}",
            )
            result = database.load_result(db, choices[chosen])
            parent_report(result, key_prefix="review_parent")
            if st.button("Approve and publish", key=f"approve_parent_{chosen}"):
                if database.approve_request(db, chosen):
                    st.success("Published to Parent Search.")
                else:
                    st.info("This request is no longer pending.")
            review_parent_observations(db)
        except ValueError as exc:
            st.warning(str(exc))
        except Exception as exc:
            st.error(batch_publish_error(exc))


def main():
    st.markdown(APP_CSS, unsafe_allow_html=True)
    st.markdown('<div class="hero"><h1>Children’s App Safety Audit</h1><p>Static Android XML screening · research prototype</p></div>', unsafe_allow_html=True)
    mode = st.radio("Choose your mode", ["Parent Mode", "Researcher Mode"], horizontal=True)
    parent = mode == "Parent Mode"
    upload_key = "audit_upload_parent" if parent else "audit_upload_researcher"
    result_key = "audit_result_parent" if parent else "audit_result_researcher"
    def clear_result():
        st.session_state.pop(result_key, None)
    if parent:
        st.write("Check one Android app for potential design features that may pressure your child.")
        saved_assessments()
        st.divider()
        parent_guide()
    else:
        st.write("Upload decoded XML archives with separate folders for each application. Preserve layout and values resources; raw APKs are not supported.")
        review_publication_requests()
    uploads = st.file_uploader("Upload decoded XML ZIP" if parent else "Upload decoded XML ZIPs", type=["zip"], accept_multiple_files=not parent, key=upload_key, on_change=clear_result)
    if st.button("Scan application" if parent else "Scan dataset", disabled=not uploads, type="primary"):
        results, messages = audit_uploaded_files([uploads] if parent else uploads, st.progress(0))
        if parent and len(results) != 1:
            messages.append("Parent Mode requires exactly one scan-ready application. Use Researcher Mode for batch archives.")
            results = []
        st.session_state[result_key] = (results, messages)
    stored = st.session_state.get(result_key)
    if isinstance(stored, tuple) and len(stored) == 2:
        results, messages = stored
        if messages and not parent:
            with st.expander("Scan notices and XML parsing issues", expanded=True):
                for msg in messages: st.warning(msg)
        elif messages and not results:
            for msg in messages: st.warning(msg)
        if results:
            if parent:
                parent_report(results[0], key_prefix="new_parent_scan")
                request_publication(results[0])
            else:
                display_results(results)
                publish_assessment(results)
                publish_batch(results)
        else: st.error("No eligible scan result.")

if __name__ == "__main__":
    main()
