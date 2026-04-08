import json
import os
from typing import Dict, Any

CONFIG_PATH = "config.json"

DEFAULT_CONFIG = {
    "engines": {
        "python": True,
        "js": True,
        "java": True,
        "go": True,
        "csharp": True,
        "docker": True,
        "secrets": True,
        "forensics": True
    },
    "exclusions": [
        "node_modules",
        ".venv",
        ".git",
        "__pycache__",
        "dist",
        "target",
        "vendor",
        "build",
        "bin",
        "obj",
        "coverage",
        ".cache"
    ],
    "company_name": "SyntaX Security Inc.",
    "strict_mode": False,
    "noise_filter": False
}

def load_config() -> Dict[str, Any]:
    """Loads config from disk or returns defaults."""
    if not os.path.exists(CONFIG_PATH):
        return DEFAULT_CONFIG.copy()
    try:
        with open(CONFIG_PATH, 'r') as f:
            data = json.load(f)
            # Merge with defaults to ensure all keys exist (e.g. after updates)
            config = DEFAULT_CONFIG.copy()
            # Deep merge for engines dict
            if "engines" in data and isinstance(data["engines"], dict):
                config["engines"].update(data["engines"])
                del data["engines"]
            config.update(data)
            return config
    except Exception as e:
        print(f"Error loading config: {e}")
        return DEFAULT_CONFIG.copy()

def save_config(new_config: Dict[str, Any]) -> Dict[str, Any]:
    """Saves new config to disk."""
    # Ensure structure fits
    final_conf = load_config()
    final_conf.update(new_config)
    
    try:
        with open(CONFIG_PATH, 'w') as f:
            json.dump(final_conf, f, indent=4)
    except Exception as e:
        print(f"Error saving config: {e}")
        
    return final_conf
