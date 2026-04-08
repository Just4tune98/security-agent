import tkinter as tk
from tkinter import filedialog
import sys

def open_dialog(mode):
    root = tk.Tk()
    root.withdraw()
    root.attributes('-topmost', True)
    
    try:
        if mode == "file":
            path = filedialog.askopenfilename()
        else:
            path = filedialog.askdirectory()
        
        # Print path to stdout for the caller to read
        if path:
            print(path)
    except Exception:
        pass
    finally:
        root.destroy()

if __name__ == "__main__":
    if len(sys.argv) > 1:
        open_dialog(sys.argv[1])
