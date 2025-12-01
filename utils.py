import os
import sys
from pathlib import Path

def get_app_data_dir():
    """
    Gets the appropriate application data directory based on the OS.
    This ensures that config files and certs are stored in a user-writable
    location, which is crucial when running a packaged executable.
    """
    if sys.platform == "win32":
        # APPDATA is typically C:\Users\<user>\AppData\Roaming
        path = Path(os.getenv('APPDATA')) / "EyesOnly"
    else:
        # For Linux/macOS, use ~/.config/
        path = Path.home() / ".config" / "EyesOnly"
    
    # Create the directory if it doesn't exist
    path.mkdir(exist_ok=True)
    return str(path)
