import sys
import traceback
import os

print("DEBUG: Starting...")
sys.stdout.flush()  # Force print to show

# Add current directory to path
current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, current_dir)
print(f"DEBUG: Current directory: {current_dir}")

try:
    print("DEBUG: Trying to import customtkinter...")
    import customtkinter as ctk
    print("✓ CustomTkinter imported")
    
    # Set theme BEFORE creating any GUI
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")  # Use blue instead of green
    print("✓ Theme set")
    
    print("DEBUG: Trying to import GUI...")
    from gui import PhishGuardProGUI
    print("✓ GUI imported")
    
    print("DEBUG: Creating application...")
    app = PhishGuardProGUI()
    print("✓ Application created")
    
    print("=" * 50)
    print("SUCCESS! GUI should appear now...")
    print("=" * 50)
    
    app.mainloop()
    
except Exception as e:
    print(f"\n❌ ERROR: {e}")
    print("\nTRACEBACK:")
    traceback.print_exc()
    
    # Keep window open
    input("\nPress Enter to exit...")

print("DEBUG: End of script")