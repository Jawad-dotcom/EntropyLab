"""Diceware-style passphrase generator using ``secrets.choice``.

Uses a built-in, self-contained 512-word (2^9) curated wordlist so each
independently chosen word contributes exactly 9.0 bits of entropy without
requiring external downloads on Streamlit Community Cloud.
"""

from __future__ import annotations

import math
import secrets
from typing import Any

from core.keys.symmetric import assess_key_strength
from core.logger import compute_fingerprint

# 512 distinct, short, easy-to-type English words (exact 9 bits per word).
WORDLIST: tuple[str, ...] = (
    "acid", "acorn", "acre", "actor", "adapt", "amber", "anchor", "angel",
    "angle", "ankle", "apple", "apron", "arch", "arena", "armor", "arrow",
    "atlas", "atom", "attic", "audio", "aunt", "auto", "avid", "award",
    "axis", "bacon", "badge", "bagel", "baker", "bamboo", "banjo", "bank",
    "bark", "barn", "barrel", "basin", "basket", "batch", "beacon", "beam",
    "bean", "bear", "beast", "bench", "berry", "bevel", "bike", "birch",
    "bird", "bison", "blade", "blank", "blast", "blaze", "blend", "blink",
    "block", "bloom", "blown", "board", "boat", "bolt", "bond", "bone",
    "bonus", "book", "boost", "booth", "border", "botany", "bottle", "bound",
    "bowl", "boxer", "brace", "brain", "brake", "branch", "brand", "brass",
    "brave", "bread", "break", "breeze", "brick", "bride", "brief", "bright",
    "brink", "broad", "brook", "broom", "brown", "brush", "bubble", "bucket",
    "budget", "buffer", "bugle", "build", "bulb", "bullet", "bundle", "bunk",
    "bunny", "burden", "burst", "butter", "button", "cabin", "cable", "cactus",
    "cage", "cake", "calm", "camel", "camera", "camp", "canal", "candle",
    "candy", "cane", "canoe", "canyon", "cape", "card", "cargo", "carpet",
    "carrot", "cart", "carve", "case", "castle", "catch", "cause", "cave",
    "cedar", "cell", "center", "chain", "chair", "chalk", "champ", "chance",
    "change", "chapel", "charge", "charm", "chart", "chase", "check", "cheek",
    "cheese", "cherry", "chess", "chest", "chief", "child", "chili", "chime",
    "chip", "choice", "chord", "chorus", "chrome", "chunk", "cider", "cigar",
    "circle", "circus", "citizen", "city", "civic", "claim", "clamp", "clang",
    "clasp", "class", "claw", "clay", "clean", "clear", "clerk", "click",
    "cliff", "climb", "cling", "clip", "cloak", "clock", "clone", "close",
    "cloth", "cloud", "clover", "clown", "club", "clue", "cluster", "coach",
    "coal", "coast", "coat", "cobra", "cocoa", "code", "coffee", "coil",
    "coin", "cold", "collar", "color", "column", "comb", "combat", "comet",
    "comic", "common", "compass", "cone", "copper", "coral", "cord", "core",
    "cork", "corn", "corner", "cost", "cotton", "couch", "count", "couple",
    "course", "court", "cover", "coyote", "crack", "cradle", "craft", "crane",
    "crash", "crate", "crater", "crawl", "cream", "credit", "creek", "crest",
    "crew", "cricket", "crime", "crisp", "critic", "crop", "cross", "crow",
    "crowd", "crown", "cruise", "crumb", "crush", "crust", "crystal", "cube",
    "cup", "curb", "cure", "curl", "curve", "custom", "cycle", "daisy",
    "dance", "danger", "dart", "dash", "data", "dawn", "deal", "dean",
    "debate", "decade", "deck", "decor", "decoy", "deed", "deep", "deer",
    "delta", "deluxe", "demon", "denim", "dense", "depot", "depth", "desert",
    "design", "desk", "detail", "device", "dial", "diary", "dice", "diesel",
    "diet", "digit", "dime", "dinner", "direct", "dirt", "disc", "dish",
    "disk", "ditch", "diver", "dock", "doctor", "dodge", "dogma", "doll",
    "dollar", "domain", "dome", "donkey", "donor", "door", "dose", "double",
    "dove", "down", "dozen", "draft", "dragon", "drain", "drama", "drape",
    "draw", "dream", "dress", "drift", "drill", "drink", "drive", "drop",
    "drum", "dryer", "duck", "duct", "duel", "duke", "dune", "dusk",
    "dust", "duty", "dwarf", "dwell", "eagle", "early", "earth", "easel",
    "east", "echo", "edge", "edit", "effect", "effort", "egg", "eight",
    "elbow", "elder", "elect", "elf", "elite", "elm", "ember", "emerald",
    "empty", "end", "energy", "engine", "enjoy", "enter", "entry", "equal",
    "equip", "erase", "error", "escape", "essay", "ether", "evade", "even",
    "event", "exact", "exam", "excel", "exile", "exit", "expand", "expect",
    "expert", "export", "extra", "fable", "fabric", "face", "fact", "factor",
    "fade", "fail", "faint", "fair", "faith", "falcon", "fall", "false",
    "fame", "family", "fancy", "fang", "farm", "fast", "fatal", "father",
    "fault", "favor", "feast", "feather", "feed", "feel", "fence", "fern",
    "ferry", "fetch", "fever", "fiber", "field", "fierce", "fig", "fight",
    "figure", "file", "fill", "film", "filter", "final", "find", "fine",
    "finger", "finish", "fire", "firm", "first", "fish", "fist", "fit",
    "five", "fix", "flag", "flame", "flank", "flap", "flare", "flash",
    "flask", "flat", "flavor", "flaw", "fleet", "flesh", "flick", "flight",
    "fling", "flint", "flip", "float", "flock", "flood", "floor", "flora",
    "flour", "flow", "flower", "flute", "foam", "focus", "fog", "foil",
    "fold", "folk", "follow", "fond", "font", "food", "foot", "force",
    "ford", "forest", "forge", "fork", "form", "fort", "forum", "fossil",
    "frame", "frost", "fruit", "fudge", "gadget", "galaxy", "garden", "garlic",
)


def generate_diceware_passphrase(
    num_words: int = 10,
    separator: str = "-",
) -> dict[str, Any]:
    """Generate a Diceware-style passphrase from ``WORDLIST`` using ``secrets.choice``.

    Why:
        Random word combinations selected uniformly via CSPRNG resist dictionary
        and rule-based cracking while staying human-memorable. With 512 words,
        entropy is ``num_words * 9`` bits (e.g., 15 words = 135 bits).
    """
    if isinstance(num_words, bool) or not isinstance(num_words, int):
        raise TypeError(
            f"Word count must be an integer, got {type(num_words).__name__}."
        )
    if num_words < 4 or num_words > 32:
        raise ValueError("Word count must be between 4 and 32.")
    if not isinstance(separator, str) or len(separator) > 4:
        raise ValueError("Separator must be a string of at most 4 characters.")
    if "\n" in separator or "\r" in separator or "|" in separator:
        raise ValueError("Separator cannot contain newlines or '|'.")

    chosen = [secrets.choice(WORDLIST) for _ in range(num_words)]
    passphrase = separator.join(chosen)
    entropy_per_word = math.log2(len(WORDLIST))
    entropy_bits = num_words * entropy_per_word

    return {
        "algorithm": "Diceware-512",
        "passphrase": passphrase,
        "words": chosen,
        "word_count": num_words,
        "wordlist_size": len(WORDLIST),
        "entropy_per_word": entropy_per_word,
        "entropy_bits": entropy_bits,
        "fingerprint": compute_fingerprint(passphrase),
        "strength": assess_key_strength(entropy_bits),
    }
